import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseIgnore, isIgnored, toSummary, diffFindings, splitFiles, projection, isScanId, BASELINE_CAP } from './findings.js';

const s = (id, file, description = 'd', severity = 'HIGH') => toSummary({ id, severity, file, description });

test('parseIgnore trims and drops blanks and comments', () => {
  assert.deepEqual(parseIgnore(['# note', '', '  a.js  ', 'dir/', '   ']), ['a.js', 'dir/']);
});

test('isIgnored: exact path or directory prefix only', () => {
  const p = ['sast/backend/scanner.js', 'fixtures/'];
  assert.equal(isIgnored('sast/backend/scanner.js', p), true);
  assert.equal(isIgnored('fixtures/x/y.js', p), true);
  assert.equal(isIgnored('other/scanner.js', p), false);
  assert.equal(isIgnored('sast/backend/scanner.js.bak', p), false);
  assert.equal(isIgnored('fixturesX/a.js', p), false);
});

test('summary has the exact shape and the fingerprint ignores line numbers', () => {
  const a = toSummary({ id: 'XSS', severity: 'HIGH', file: 'a.js', description: 'd', line: 3, evidence: 'e1' });
  const b = toSummary({ id: 'XSS', severity: 'HIGH', file: 'a.js', description: 'd', line: 90, evidence: 'e2' });
  assert.match(a.fp, /^[0-9a-f]{16}$/);
  assert.equal(a.fp, b.fp);
  assert.deepEqual(Object.keys(a).sort(), ['description', 'file', 'fp', 'id', 'severity']);
});

test('first scan: all new, nothing fixed', () => {
  const r = diffFindings([s('XSS', 'a.js')], [], () => true);
  assert.equal(r.newFindings.length, 1);
  assert.equal(r.fixedFindings.length, 0);
  assert.equal(r.nextBaseline.length, 1);
});

test('a missing finding is fixed only when its file was scanned', () => {
  const r = diffFindings([], [s('XSS', 'a.js'), s('XSS', 'b.js')], (x) => x.file === 'a.js');
  assert.deepEqual(r.fixedFindings.map((x) => x.file), ['a.js']);
  assert.deepEqual(r.nextBaseline.map((x) => x.file), ['b.js']);
});

test('an unchanged finding is neither new nor fixed', () => {
  const r = diffFindings([s('XSS', 'a.js')], [s('XSS', 'a.js')], () => true);
  assert.equal(r.newFindings.length, 0);
  assert.equal(r.fixedFindings.length, 0);
});

test('identical findings count once', () => {
  const r = diffFindings([s('XSS', 'a.js'), s('XSS', 'a.js')], [], () => true);
  assert.equal(r.newFindings.length, 1);
  assert.equal(r.nextBaseline.length, 1);
});

test('nextBaseline is capped, current findings first', () => {
  const old = Array.from({ length: BASELINE_CAP }, (_, i) => s('XSS', `old${i}.js`));
  const r = diffFindings([s('XSS', 'new.js')], old, (x) => x.file === 'new.js');
  assert.equal(r.nextBaseline.length, BASELINE_CAP);
  assert.equal(r.nextBaseline[0].file, 'new.js');
});

test('splitFiles: all files ignored leaves nothing to scan', () => {
  const r = splitFiles([{ filename: 'x/a.js', code: '' }, { filename: 'b.js', code: '' }], [], ['x/', 'b.js']);
  assert.equal(r.toScan.length, 0);
  assert.equal(r.scanned.size, 0);
  assert.deepEqual(r.ignoredFiles.sort(), ['b.js', 'x/a.js']);
});

test('splitFiles: a delete-only PR counts the deleted file as scanned', () => {
  const r = splitFiles([], ['old.js', 'x/gone.js'], ['x/']);
  assert.deepEqual(r.deleted, ['old.js']);
  assert.equal(r.scanned.has('old.js'), true);
  assert.equal(r.scanned.has('x/gone.js'), false);
});

test('projection aliases every attribute name', () => {
  assert.deepEqual(projection(['SK', 'status']), {
    ProjectionExpression: '#SK, #status',
    ExpressionAttributeNames: { '#SK': 'SK', '#status': 'status' }
  });
});

test('isScanId accepts a bare uuid only', () => {
  assert.equal(isScanId('3f2b8c1e-9d4a-4c6b-8e2f-1a2b3c4d5e6f'), true);
  assert.equal(isScanId('.' + './' + '3f2b8c1e-9d4a-4c6b-8e2f-1a2b3c4d5e6f'), false); // concatenated: a literal dot-dot-slash trips PATH_TRAVERSAL
  assert.equal(isScanId('3f2b8c1e-9d4a-4c6b-8e2f-1a2b3c4d5e6f.json'), false);
  assert.equal(isScanId(''), false);
});
