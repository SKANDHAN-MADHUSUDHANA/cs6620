// SecureShip: PR scan endpoint, scan history and reports, all behind API key authentication.
// Scans the changed files of a pull request, compares them with the PR's previous scan,
// saves a summary to DynamoDB and the full report to S3, and returns pass/fail for the GitHub check.
import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, PutCommand, GetCommand, QueryCommand } from '@aws-sdk/lib-dynamodb';
import { S3Client, PutObjectCommand, GetObjectCommand } from '@aws-sdk/client-s3';
import { SSMClient, GetParameterCommand } from '@aws-sdk/client-ssm';
import { randomUUID, createHmac } from 'crypto';
import { scanCode } from './scanner.js';
import { parseIgnore, splitFiles, toSummary, diffFindings, projection, isScanId, ROW_LIST_CAP } from './findings.js';

const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({}));
const s3 = new S3Client({});
const ssm = new SSMClient({});
const TABLE = process.env.TABLE_NAME;
const BUCKET = process.env.BUCKET_NAME;
const SECRET_PARAM = process.env.API_KEY_SECRET_PARAM || '/secureship/api-key-secret';

// The HMAC secret is read once from SSM and kept in memory
let secretPromise;
const getSecret = () => {
  if (!secretPromise) {
    secretPromise = ssm.send(new GetParameterCommand({ Name: SECRET_PARAM, WithDecryption: true }))
      .then(r => r.Parameter.Value)
      .catch(err => { secretPromise = undefined; throw err; });
  }
  return secretPromise;
};

const hashKey = (key, secret) => createHmac('sha256', secret).update(key).digest('hex');

// Only keys whose hash exists in DynamoDB are accepted; the raw key is never stored
const requireApiKey = async (req, res, next) => {
  try {
    const key = req.get('x-api-key');
    if (!key) {
      return res.status(401).json({ error: 'Missing API key', message: 'Send your project key in the X-Api-Key header' });
    }
    const hash = hashKey(key, await getSecret());
    const { Item } = await ddb.send(new GetCommand({ TableName: TABLE, Key: { PK: `APIKEY#${hash}`, SK: 'META' } }));
    if (!Item || Item.revoked) {
      return res.status(401).json({ error: 'Invalid API key' });
    }
    req.projectId = Item.projectId;   // the project comes from the key, not the request body
    next();
  } catch (error) {
    console.error('Auth check failed:', error.message);
    res.status(500).json({ error: 'Auth check failed', message: error.message });
  }
};

// Columns the dashboard table shows; the full new/fixed lists come from /report
const SCAN_COLUMNS = ['SK', 'scanId', 'type', 'status', 'passed', 'high', 'newCount', 'fixedCount',
  'queuedAt', 'finishedAt', 'repo', 'pr', 'targetId', 'rejectReason'];

export const registerPrScan = (app) => {
  app.use(['/scan/pr', '/scan/code', '/scans', '/report'], requireApiKey);

  app.post('/scan/pr', async (req, res) => {
    try {
      const projectId = req.projectId;
      const { repo = '', pr = '', commit = '', files = [], deletedFiles = [], ignore = [] } = req.body || {};
      if (!Array.isArray(files) || !Array.isArray(deletedFiles) || !Array.isArray(ignore)) {
        return res.status(400).json({ error: 'files, deletedFiles and ignore must be arrays' });
      }
      if (files.length === 0 && deletedFiles.length === 0) {
        return res.status(400).json({ error: 'No files provided' });
      }

      // 1. Drop ignored files; deleted files count as scanned with zero findings
      const { toScan, deleted, ignoredFiles, scanned } = splitFiles(files, deletedFiles, parseIgnore(ignore));

      // 2. The PR's previous scan is the baseline for new vs fixed
      const pointerKey = { PK: `PROJECT#${projectId}`, SK: `PR#${repo}#${pr}` };
      const { Item: pointer } = await ddb.send(new GetCommand({ TableName: TABLE, Key: pointerKey }));

      // 3. Scan every remaining file
      const findings = toScan.flatMap(f => scanCode(String(f.code || ''), String(f.filename || 'untitled.js')));
      const count = (sev) => findings.filter(v => v.severity === sev).length;
      const summary = { files: toScan.length, total: findings.length, high: count('HIGH'), medium: count('MEDIUM'), low: count('LOW') };
      const passed = summary.high === 0;               // the gate: any HIGH finding fails the PR

      // 4. New vs fixed, only for files scanned this time
      const { newFindings, fixedFindings, nextBaseline } = diffFindings(
        findings.map(toSummary), pointer?.lastFingerprints ?? [], (s) => scanned.has(s.file));
      const diff = {
        newCount: newFindings.length,
        fixedCount: fixedFindings.length,
        newHigh: newFindings.filter(f => f.severity === 'HIGH').length
      };

      // 5. Redact evidence so leaked secrets are never stored
      const redacted = findings.map(({ evidence, ...rest }) => rest);

      const now = new Date().toISOString();
      const scanId = randomUUID();
      const reportKey = `reports/${projectId}/${scanId}.json`;

      // 6. Full report to S3
      await s3.send(new PutObjectCommand({
        Bucket: BUCKET,
        Key: reportKey,
        ContentType: 'application/json',
        Body: JSON.stringify({
          scanId, projectId, repo, pr, commit, scannedAt: now, summary, ...diff,
          ignoredFiles, deletedFiles: deleted, newFindings, fixedFindings, findings: redacted
        }, null, 2)
      }));

      // 7. Summary to DynamoDB: PK = project, SK starts with the timestamp
      await ddb.send(new PutCommand({
        TableName: TABLE,
        Item: {
          PK: `PROJECT#${projectId}`,
          SK: `SCAN#${now}#${scanId}`,
          scanId, type: 'SAST', status: 'COMPLETED', passed,
          repo, pr: String(pr), commit,
          ...summary, ...diff,
          newFindings: newFindings.slice(0, ROW_LIST_CAP),
          fixedFindings: fixedFindings.slice(0, ROW_LIST_CAP),
          s3ReportKey: reportKey
        }
      }));

      // 8. This scan becomes the PR's baseline
      await ddb.send(new PutCommand({
        TableName: TABLE,
        Item: { ...pointerKey, lastScanId: scanId, lastFingerprints: nextBaseline, updatedAt: now }
      }));

      res.json({ passed, projectId, scanId, summary, ...diff, ignoredFiles, reportKey, findings: redacted.slice(0, 20) });
    } catch (error) {
      console.error('PR scan failed:', error.message);
      res.status(500).json({ error: 'Scan failed', message: error.message });
    }
  });

  // Last 50 scans of the key's project, newest first, in one Query
  app.get('/scans', async (req, res) => {
    try {
      const { ProjectionExpression, ExpressionAttributeNames } = projection(SCAN_COLUMNS);
      const { Items = [] } = await ddb.send(new QueryCommand({
        TableName: TABLE,
        KeyConditionExpression: '#PK = :pk AND begins_with(#SK, :scan)',
        ExpressionAttributeNames: { ...ExpressionAttributeNames, '#PK': 'PK' },
        ExpressionAttributeValues: { ':pk': `PROJECT#${req.projectId}`, ':scan': 'SCAN#' },
        ProjectionExpression,
        ScanIndexForward: false,
        Limit: 50
      }));
      res.json({ scans: Items });
    } catch (error) {
      console.error('Scan list failed:', error.message);
      res.status(500).json({ error: 'Scan list failed', message: error.message });
    }
  });

  // Full report, read only from the key's own project prefix
  app.get('/report/:scanId', async (req, res) => {
    const { scanId } = req.params;
    if (!isScanId(scanId)) {
      return res.status(400).json({ error: 'Invalid scanId' });
    }
    try {
      const { Body } = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: `reports/${req.projectId}/${scanId}.json` }));
      res.json(JSON.parse(await Body.transformToString()));
    } catch (error) {
      if (error.name === 'NoSuchKey') {
        return res.status(404).json({ error: 'Report not found' });
      }
      console.error('Report read failed:', error.message);
      res.status(500).json({ error: 'Report read failed', message: error.message });
    }
  });
};
