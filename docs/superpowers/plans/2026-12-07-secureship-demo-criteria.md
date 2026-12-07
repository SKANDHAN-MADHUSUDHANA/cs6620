# SecureShip Demo Criteria Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the nine pieces the demo still needs: ignore list, report link, new vs fixed, new-HIGH-only alerts, key-box dashboard, ALB alarms, DLQ fault test, 20-scan drain test, and the token-file ownership check.

**Architecture:** Each service gets a small `findings.js` of pure functions: fingerprint, diff, ignore matching and token verdict. These are tested with `node --test`. `pr-scan.js` and `worker.js` call them and keep a per-PR or per-target baseline row in DynamoDB. The platform container serves a static dashboard that calls two new keyed routes, `/scans` and `/report/:scanId`. Infra and test scripts follow the existing CloudFormation and bash/AWS CLI patterns.

**Tech Stack:** Node 20 (ES modules), Express 4, AWS SDK v3 (`lib-dynamodb`, S3, SNS, SQS), `node:test`, CloudFormation, bash + AWS CLI, Python 3 stdlib, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-07-secureship-demo-criteria-design.md`. Read it alongside this plan; section numbers below (§N) refer to it.

## Global Constraints

- No new npm dependencies. Use `node:crypto`, `node:test`, `node:assert/strict`, and the global `fetch` / `AbortSignal.timeout`.
- No API key, verify token or secret in the repo, in a URL, in a query string, in the Action summary or in any log line.
- Fingerprint = first 16 hex chars of `sha256(parts.join('|'))`. SAST parts are `id, file, description`. Pentest parts are `testId, targetId, finding.issue`. Line numbers and evidence never go into a fingerprint.
- Finding summary shape is exactly `{ fp, id, severity, file, description }`.
- Caps: `lastFingerprints` ≤ 1000 entries, newest first. `newFindings` / `fixedFindings` on a scan row ≤ 100 each.
- Report S3 key: `reports/<projectId>/<scanId>.json`, where `scanId` is a lowercase uuid.
- Pentest tests that ended `FAIL` or `WARNING` produce findings. Tests that ended `ERROR` are out of scope for "fixed", and their baseline entries are kept.
- Dashboard: values inserted with `textContent` / `createElement` only (no `innerHTML`). The key lives in `sessionStorage` only.
- New `.js` files (tests included) must contain no text that matches a scanner rule. Build fixtures as plain objects. Where code-like text is needed, build it by string concatenation. `scripts/self-scan.mjs` must report 0 HIGH at the end.
- Learner Lab: all roles are `LabRoleArn`. No IAM resources in templates.
- Work on branch `feat/demo-criteria`, never directly on `main`.
- Node isn't on the default PATH on this machine. Before any `npm`/`node` command, run `export PATH="$HOME/.nvm/versions/node/v24.22.1/bin:$PATH"`.

## Review Focus

1. **A PR whose changed files are all in `.secureshipignore`.** It must pass with zero findings and still write a row and a report, not return 400. Pinned by the `splitFiles` "all ignored" test in Task 1 and the 400 rule in Task 2.
2. **A PR that only deletes files.** It must call the API, pass, and show the deleted file's old findings as fixed. Pinned by the `splitFiles` "delete-only" test (Task 1) and the workflow step in Task 3.
3. **Target URLs with a path, and token files with a trailing newline.** The token must be fetched from the origin root (`http://localhost:4000/.well-known/secureship.txt` for `http://localhost:4000/api/users`) and still match after trimming. Pinned by the `tokenUrl` / `tokenVerdict` tests in Task 5.
4. **A second SQS delivery of an already COMPLETED job.** It must not send a second email or overwrite the baseline. Pinned by the step order in Task 6: the conditional `COMPLETED` update runs before the target-row update and before the SNS publish, and its `ConditionalCheckFailedException` aborts both. Verified live in Task 10.
5. **Old scan rows written before this change** (no `scanId`, `newCount` or `fixedCount`). The dashboard must show `–` and no "view" link instead of crashing. Pinned by the manual check in Task 4, step 4.

---

### Task 0: Branch

- [ ] **Step 1:** `git switch -c feat/demo-criteria`. Expected: `Switched to a new branch 'feat/demo-criteria'`.

---

### Task 1: SAST pure functions (`findings.js`)

**Files:**
- Create: `sast/backend/findings.js`
- Create: `sast/backend/findings.test.js`
- Modify: `sast/backend/package.json` (add `"test": "node --test"` to `scripts`)

**Interfaces:**
- Produces (all named exports from `sast/backend/findings.js`):
  - `BASELINE_CAP = 1000`, `ROW_LIST_CAP = 100`
  - `parseIgnore(lines: string[]): string[]`: trimmed, without blank lines and lines starting with `#`
  - `isIgnored(filename: string, patterns: string[]): boolean`: true on an exact match, or when a pattern ends in `/` and `filename` starts with it
  - `fingerprint(...parts: string[]): string`: 16 hex chars
  - `toSummary(f: { id, severity, file, description }): Summary`
  - `diffFindings(current: Summary[], baseline: Summary[], inScope: (s: Summary) => boolean): { newFindings: Summary[], fixedFindings: Summary[], nextBaseline: Summary[] }`
  - `splitFiles(files: {filename, code}[], deletedFiles: string[], patterns: string[]): { toScan: {filename, code}[], deleted: string[], ignoredFiles: string[], scanned: Set<string> }`
  - `projection(names: string[]): { ProjectionExpression: string, ExpressionAttributeNames: Record<string, string> }`: alias `#<name>` for every name, joined with `, `
  - `isScanId(s: string): boolean`: lowercase or uppercase uuid only, nothing before or after it

- [ ] **Step 1: Write the failing tests** in `sast/backend/findings.test.js`

```js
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
```

- [ ] **Step 2: Run it to make sure it fails.** `cd sast/backend && npm test`. Expected: FAIL, `Cannot find module ... findings.js`.

- [ ] **Step 3: Implement `sast/backend/findings.js`** with the exports above.
  - `diffFindings` dedupes `current` by `fp`.
  - `newFindings` = current not in the baseline's fps.
  - `fixedFindings` = baseline entries `inScope` and not in current's fps.
  - `nextBaseline` = `[...dedupedCurrent, ...baseline.filter(b => !inScope(b) && !currentFps.has(b.fp))].slice(0, BASELINE_CAP)`.
  - `splitFiles` puts the ignored names from both lists into `ignoredFiles`. `scanned` is the names of `toScan` plus `deleted`.

- [ ] **Step 4: Run the tests and make sure they pass.** `npm test`. Expected: all 12 pass.

- [ ] **Step 5: Commit.** `git add sast/backend/findings.js sast/backend/findings.test.js sast/backend/package.json && git commit -m "Add SAST fingerprint, diff and ignore helpers with tests"`

---

### Task 2: PR scan: ignore, deleted files, new vs fixed, `/scans`, `/report`

**Files:**
- Modify: `sast/backend/pr-scan.js`
- Modify: `sast/backend/server.js:174` (the description text only)

**Interfaces:**
- Consumes: everything from Task 1.
- Produces:
  - `POST /scan/pr`, body `{ repo, pr, commit, files: {filename, code}[], deletedFiles: string[], ignore: string[] }`. The response adds `newCount`, `fixedCount`, `ignoredFiles` and keeps `scanId`.
  - `GET /scans` → `{ scans: Item[] }`
  - `GET /report/:scanId` → the report JSON
  - The scan row adds `scanId`, `newFindings`, `fixedFindings`, `newCount`, `fixedCount`, `newHigh`.
  - Pointer item `PK=PROJECT#<p>`, `SK=PR#<repo>#<pr>`, holding `{ lastScanId, lastFingerprints, updatedAt }`.

- [ ] **Step 1:** Change the auth line to `app.use(['/scan/pr', '/scan/code', '/scans', '/report'], requireApiKey);`.

- [ ] **Step 2: Update the `/scan/pr` handler.** Follow §1–§3 in this order:
  1. Validate that `files` and `deletedFiles` are arrays. Return 400 `No files provided` only when both are empty.
  2. Compute `patterns = parseIgnore(ignore.map(String))` and `splitFiles(...)`.
  3. `GetCommand` the pointer.
  4. Scan `toScan`. Pass/fail is still `high === 0` over all findings.
  5. Run `diffFindings(findings.map(toSummary), pointer?.lastFingerprints ?? [], x => scanned.has(x.file))`.
  6. Write the report to `reports/${projectId}/${scanId}.json`. Add `ignoredFiles`, `deletedFiles: deleted`, and the full `newFindings` and `fixedFindings`.
  7. Put the scan row with the lists `.slice(0, ROW_LIST_CAP)`. `newHigh` = count of HIGH entries in `newFindings`.
  8. Put the pointer with `lastFingerprints: nextBaseline`.

- [ ] **Step 3: Add `GET /scans`.** `QueryCommand` with `KeyConditionExpression: '#PK = :pk AND begins_with(#SK, :scan)'`, `ScanIndexForward: false`, `Limit: 50`.
  - Use `projection(['SK','scanId','type','status','passed','high','newCount','fixedCount','queuedAt','finishedAt','repo','pr','targetId','rejectReason'])`.
  - `PK` is used only in the key condition, so merge `{ '#PK': 'PK' }` into the names.
  - Respond `{ scans: Items }`.

- [ ] **Step 4: Add `GET /report/:scanId`.**
  - Return 400 `Invalid scanId` unless `isScanId`.
  - `GetObjectCommand` on `reports/${req.projectId}/${scanId}.json`. Send `JSON.parse(await Body.transformToString())`.
  - `NoSuchKey` → 404 `Report not found`. Any other error → 500, the same shape as the existing handler.

- [ ] **Step 5: Reword `server.js:174`** to `'Detects usage of dangerous functions like eval and exec'`. Confirm with `grep -n "eval()" sast/backend/server.js`. Expected: no output.

- [ ] **Step 6: Run the tests and a syntax check.** `npm test && node --check pr-scan.js && node --check server.js`. Expected: tests pass, and no output from `--check`. The live behavior is verified in Task 10.

- [ ] **Step 7: Commit.** `git commit -am "PR scan: ignore list, deleted files, new vs fixed, /scans and /report"`

---

### Task 3: Workflow, ignore file, CODEOWNERS, self-scan

**Files:**
- Modify: `.github/workflows/secureship-pr-gate.yml`
- Create: `.secureshipignore` (exact content from §1)
- Create: `.github/CODEOWNERS`
- Create: `scripts/self-scan.mjs`

**Interfaces:**
- Consumes: the `/scan/pr` body and response from Task 2. `parseIgnore` and `isIgnored` from `sast/backend/findings.js`, and `scanCode` from `sast/backend/scanner.js`.
- Produces: `node scripts/self-scan.mjs`. It prints `<file>: HIGH n MEDIUM n LOW n` for every tracked, non-ignored `.js/.mjs/.cjs/.ts` file and exits 1 if any HIGH is found.

- [ ] **Step 1: Workflow changes.**
  - Add a `--diff-filter=D` list to `deleted.txt` next to `changed.txt`.
  - Add `git show origin/${{ github.base_ref }}:.secureshipignore > ignore.txt 2>/dev/null || true`.
  - Change the `API_URL` env to `${{ vars.SECURESHIP_API_URL }}`.
  - In the Python step, skip the API call only when both lists are empty. Send `deletedFiles` and `ignore` (the lines of `ignore.txt`).
  - Replace the `Report saved to S3` line with `Report: {API_URL}/dashboard#{scanId}`, and add `New: {newCount} | Fixed: {fixedCount}`. If `ignoredFiles` is non-empty, also add `Ignored: <comma list>`.

- [ ] **Step 2:** Write `.secureshipignore` exactly as in §1.

- [ ] **Step 3:** Write `.github/CODEOWNERS`:

```
/.github/            @akashshetty1997 @SKANDHAN-MADHUSUDHANA
/.secureshipignore   @akashshetty1997 @SKANDHAN-MADHUSUDHANA
```

- [ ] **Step 4: Write `scripts/self-scan.mjs`.** Run it from the repo root. Use `git ls-files` through `node:child_process` `execFileSync`. Read `.secureshipignore` if it exists, and import from `../sast/backend/`.

- [ ] **Step 5: Run it.** `node scripts/self-scan.mjs; echo "exit=$?"`. Expected: every listed file shows `HIGH 0`, and `exit=0`. The three ignored files aren't listed. The new `findings.test.js` is listed with HIGH 0.

- [ ] **Step 6: Check the workflow's YAML and Python.** `python3 -c "import sys,re;t=open('.github/workflows/secureship-pr-gate.yml').read();py=re.search(r\"<<'PY'\n(.*?)\n\s*PY\",t,re.S).group(1);import textwrap;compile(textwrap.dedent(py),'gate','exec');print('ok')"`. Expected: `ok`.

- [ ] **Step 7: Commit.** `git add -A .github .secureshipignore scripts/self-scan.mjs && git commit -m "PR gate: base-branch ignore list, deleted files, report link, CODEOWNERS, self-scan"`

---

### Task 4: Dashboard

**Files:**
- Create: `sast/backend/public/dashboard.html`
- Modify: `sast/backend/server.js` (add the route next to `/health`)

**Interfaces:**
- Consumes: `GET /scans` → `{ scans }` and `GET /report/:scanId` from Task 2.
- Produces: `GET /dashboard`, served without a key.

- [ ] **Step 1: Add the route.** `app.get('/dashboard', (req, res) => res.sendFile(fileURLToPath(new URL('./public/dashboard.html', import.meta.url))));` with `import { fileURLToPath } from 'url'`.

- [ ] **Step 2: Write `dashboard.html`.** One file with inline CSS and JS. Behavior, from §5:
  - **Key handling:** a password input with "Load" and "Forget key" buttons. The key is stored in `sessionStorage` under `secureshipKey`. If the key is already there on page load, load straight away.
  - **Fetching:** `fetch('/scans', { headers: { 'X-Api-Key': key } })`. On a 401, from either route, remove the key, show "Key rejected", and show the input again.
  - **Table columns:** Time (local), Type, Result, HIGH, New, Fixed, Report.
    - Time comes from `queuedAt`, or else from the timestamp in `SK` (`SK.split('#')[1]`), shown with `toLocaleString()`.
    - Result is `PASSED`/`FAILED` when `status === 'COMPLETED'`. SAST uses `passed`, and pentest passes when `high === 0`. Otherwise show the raw `status`, adding ` (rejectReason)` when present.
    - A missing number shows `–`.
    - "view" only appears when `scanId` is present.
  - **Report view:** "view" fetches `/report/<scanId>` and renders, below the table: the summary, a "New" list, a "Fixed" list, and all findings (SAST `findings` or pentest `results`). Each list item is `severity · id · file · description`.
  - **Deep link:** with `location.hash` set to a scanId, open that report after the key is available. Also respond to `hashchange`.
  - **Empty project:** show "No scans yet".
  - Use only `textContent`, `createElement` and `append`.

- [ ] **Step 3: Check the page is served.** Run `PORT=3999 node server.js &`, then `curl -s localhost:3999/dashboard | grep -c "sessionStorage"`, then `kill %1`. Expected: a count of at least 1.

- [ ] **Step 4: Check rendering with stubbed data.** Open `sast/backend/public/dashboard.html` straight from disk in a browser. In devtools, override `window.fetch` with a stub that returns three rows:
  1. a COMPLETED SAST row with all fields
  2. a TIMED_OUT pentest row with only `SK`, `type` and `status`
  3. an old SAST row with no `scanId`, `newCount` or `fixedCount`

  Then click Load. Expected: three rows. Row 2 shows `TIMED_OUT` and `–` in the number columns. Row 3 has no "view" link. No console errors. Then `grep -c innerHTML sast/backend/public/dashboard.html`. Expected: `0`.

- [ ] **Step 5: Commit.** `git add sast/backend/public sast/backend/server.js && git commit -m "Add key-box dashboard"`

---

### Task 5: Pentest pure functions (`findings.js`)

**Files:**
- Create: `pentest/backend/findings.js`
- Create: `pentest/backend/findings.test.js`
- Modify: `pentest/backend/package.json` (add `"test": "node --test"`)

**Interfaces:**
- Produces (named exports):
  - `BASELINE_CAP`, `ROW_LIST_CAP`, `fingerprint`, `diffFindings`: same signatures and behavior as in Task 1. This is a deliberate copy, because the two images share no code.
  - `pentestSummaries(results: TestResult[], targetId: string, url: string): Summary[]`. For each result with status `FAIL` or `WARNING`, one summary per entry in `findings`: `{ fp: fingerprint(r.id, targetId, f.issue), id: r.id, severity: r.severity, file: url, description: f.issue }`.
  - `answeredTestIds(results): Set<string>`: ids of results whose status isn't `ERROR`.
  - `newHighs(newFindings: Summary[]): Summary[]`
  - `tokenUrl(targetUrl: string): string`: `new URL('/.well-known/secureship.txt', targetUrl).href`
  - `tokenVerdict({ expected, status, body }): string | null`. Returns `'no token on target'` if `expected` is falsy, `'token file missing'` if `status !== 200`, `'token mismatch'` if `body.trim() !== expected`, and `null` otherwise.

- [ ] **Step 1: Write the failing tests** in `pentest/backend/findings.test.js`

```js
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pentestSummaries, answeredTestIds, diffFindings, newHighs, tokenUrl, tokenVerdict } from './findings.js';

const URL_ = 'http://localhost:4000/api/users';
const run = (rateStatus) => [
  { id: 'SQL_INJECTION', severity: 'HIGH', status: 'FAIL', findings: [{ issue: 'Potential SQL injection vulnerability', payload: 'a' }, { issue: 'Potential SQL injection vulnerability', payload: 'b' }] },
  { id: 'AUTH_MISSING', severity: 'HIGH', status: 'WARNING', findings: [{ issue: 'Endpoint accessible without authentication' }] },
  { id: 'RATE_LIMITING', severity: 'MEDIUM', status: rateStatus, findings: [] },
  { id: 'SECURITY_HEADERS', severity: 'MEDIUM', status: 'PASS', findings: [] }
];
const rateFinding = pentestSummaries([{ id: 'RATE_LIMITING', severity: 'MEDIUM', status: 'FAIL', findings: [{ issue: 'No rate limiting detected' }] }], 't1', URL_);

test('FAIL and WARNING findings count, payloads collapse to one fingerprint', () => {
  const r = diffFindings(pentestSummaries(run('PASS'), 't1', URL_), [], () => true);
  assert.deepEqual(r.newFindings.map((x) => x.id).sort(), ['AUTH_MISSING', 'SQL_INJECTION']);
  assert.equal(r.newFindings[0].file, URL_);
});

test('an ERROR test is not fixed and keeps its baseline', () => {
  const results = run('ERROR');
  const answered = answeredTestIds(results);
  const r = diffFindings(pentestSummaries(results, 't1', URL_), rateFinding, (x) => answered.has(x.id));
  assert.equal(r.fixedFindings.length, 0);
  assert.ok(r.nextBaseline.some((x) => x.id === 'RATE_LIMITING'));
});

test('a PASS test fixes its old finding', () => {
  const results = run('PASS');
  const answered = answeredTestIds(results);
  const r = diffFindings(pentestSummaries(results, 't1', URL_), rateFinding, (x) => answered.has(x.id));
  assert.deepEqual(r.fixedFindings.map((x) => x.id), ['RATE_LIMITING']);
});

test('alert only when a new HIGH exists', () => {
  assert.equal(newHighs(rateFinding).length, 0);
  const all = pentestSummaries(run('PASS'), 't1', URL_);
  assert.equal(newHighs(all).length, all.filter((x) => x.severity === 'HIGH').length);
  assert.equal(newHighs([]).length, 0);
});

test('token file is fetched from the origin root', () => {
  assert.equal(tokenUrl(URL_), 'http://localhost:4000/.well-known/secureship.txt');
});

test('token verdicts', () => {
  const tok = 'ss_verify_' + 'ab'.repeat(24);
  assert.equal(tokenVerdict({ expected: undefined, status: 200, body: tok }), 'no token on target');
  assert.equal(tokenVerdict({ expected: tok, status: 404, body: '' }), 'token file missing');
  assert.equal(tokenVerdict({ expected: tok, status: 200, body: 'other' }), 'token mismatch');
  assert.equal(tokenVerdict({ expected: tok, status: 200, body: tok + '\n' }), null);
});
```

- [ ] **Step 2: Run it to make sure it fails.** `cd pentest/backend && npm test`. Expected: FAIL, `Cannot find module ... findings.js`.

- [ ] **Step 3: Implement `pentest/backend/findings.js`.** Copy `fingerprint` and `diffFindings` from Task 1 unchanged.

- [ ] **Step 4: Run the tests and make sure they pass.** `npm test`. Expected: all 6 pass.

- [ ] **Step 5: Commit.** `git add pentest/backend/findings.js pentest/backend/findings.test.js pentest/backend/package.json && git commit -m "Add pentest fingerprint, diff and token helpers with tests"`

---

### Task 6: Worker and demo target

**Files:**
- Modify: `pentest/backend/worker.js`
- Modify: `pentest/backend/test-target.js` (add the route before `/health`)

**Interfaces:**
- Consumes: Task 5 exports.
- Produces:
  - The scan row gains `scanId`, `newFindings`, `fixedFindings`, `newCount`, `fixedCount`, `newHigh` and, when rejected, `rejectReason`.
  - The target row gains `lastScanId` and `lastFingerprints`.
  - Env: `DASHBOARD_URL` (optional). The demo target reads `SECURESHIP_TOKEN`.

- [ ] **Step 1: Add the token check** in `handle()`, after the allowlist check and before `RUNNING`.
  - If `target.verifyToken` is set, `fetch(tokenUrl(target.url), { signal: AbortSignal.timeout(5000) })`. A network error or timeout throws and is retried.
  - `verdict = tokenVerdict({ expected: target.verifyToken, status, body })`.
  - If there's a verdict: `setStatus(scanKey, 'REJECTED', { finishedAt, rejectReason: verdict }, true)`, log `Rejected job for <targetId>: <verdict>`, and return.
  - Never log the body or the token.

- [ ] **Step 2: Rewrite steps 2 to 5 after the tests run**, in exactly this order (Review Focus 4):
  1. `scanId = job.scanSk.split('#').pop()`.
  2. Build `summaries`, `answered` and `diffFindings(summaries, target.lastFingerprints ?? [], x => answered.has(x.id))`.
  3. Write the S3 report to `reports/${job.projectId}/${scanId}.json` with `results` plus the full new and fixed lists.
  4. `setStatus(... 'COMPLETED', {...})`:
     - `failedTests` = ids with status FAIL or WARNING
     - `high` / `medium` = counts of those tests by severity
     - the capped lists, `newCount`, `fixedCount`, `newHigh`, `scanId`, `s3ReportKey`
  5. Update the target row to `SET lastScanSK, lastSuccessAt, lastScanId, lastFingerprints`.
  6. Publish to SNS only if `newHighs(newFindings).length > 0`.
     - Subject: `SecureShip: <n> new HIGH finding(s) on <targetId>`.
     - Body: project, target URL, time, the new HIGH lines `- <id>: <description>`, `Scan: <scanId>`, then `${DASHBOARD_URL}#${scanId}` if set, otherwise `s3://<bucket>/<key>`.

- [ ] **Step 3: Change the poll loop's error log** to `Job failed, will retry: ${scanSk} ${error.message}`. Parse the message body before `handle()` so `scanSk` is available. If the parse fails, log `unparseable` instead.

- [ ] **Step 4: Add the token file to `test-target.js`.** `app.get('/.well-known/secureship.txt', ...)` returns `process.env.SECURESHIP_TOKEN` with `res.type('text/plain')`, or 404 when the variable is unset.

- [ ] **Step 5: Run the tests and syntax checks.** `npm test && node --check worker.js && node --check test-target.js`. Expected: pass, and no output from `--check`.

- [ ] **Step 6: Check the token route locally.** Run `SECURESHIP_TOKEN=abc node test-target.js &`, then `curl -s localhost:4000/.well-known/secureship.txt`, then `kill %1`. Expected: `abc`. Running without the variable must give an HTTP 404 (`curl -s -o /dev/null -w '%{http_code}'`).

- [ ] **Step 7: Commit.** `git commit -am "Worker: token-file check, new vs fixed, alert only on new HIGHs"`

---

### Task 7: Infra

**Files:**
- Modify: `infra/pentest-stack.yaml`
- Modify: `infra/platform-stack.yaml`

**Interfaces:**
- Produces:
  - pentest-stack parameters: `DemoTargetToken` (String, `NoEcho: true`, no default) and `DashboardUrl` (String, default `""`).
  - platform-stack parameter: `AlertsTopicArn` (String, default `""`).

- [ ] **Step 1: pentest-stack changes.**
  - Add the two parameters.
  - Add the env `SECURESHIP_TOKEN: !Ref DemoTargetToken` to the `demo-target` container and `DASHBOARD_URL: !Ref DashboardUrl` to `worker`.

- [ ] **Step 2: platform-stack changes.**
  - Add the `AlertsTopicArn` parameter.
  - Add `Conditions: HasAlertsTopic: !Not [!Equals [!Ref AlertsTopicArn, ""]]`.
  - Add `Alb5xxAlarm` and `UnhealthyTargetsAlarm`, both with `Condition: HasAlertsTopic`, using exactly the metric, dimensions, statistic, period, threshold and `TreatMissingData` values in §6.
  - `AlarmName`s: `${ProjectName}-alb-5xx` and `${ProjectName}-unhealthy-targets`.

- [ ] **Step 3: Validate both templates.** `aws cloudformation validate-template --template-body file://infra/pentest-stack.yaml >/dev/null && aws cloudformation validate-template --template-body file://infra/platform-stack.yaml >/dev/null && echo valid`. Expected: `valid`. If the Learner Lab credentials have expired, refresh them and re-run.

- [ ] **Step 4: Commit.** `git commit -am "Infra: optional ALB alarms, demo target token, dashboard URL"`

---

### Task 8: Operational scripts

**Files:**
- Create: `scripts/register-target.sh`, `scripts/dlq-fault-test.sh`, `scripts/drain-test.sh` (all `chmod +x`, `set -euo pipefail`, same style as `scripts/create-api-key.sh`)
- Modify: `scripts/measure.py`

**Interfaces:**
- Consumes: the row shapes from Tasks 2 and 6, the stack outputs `QueueUrl`/`TopicArn`, log groups `/ecs/secureship-pentest` and `/aws/lambda/secureship-dlq-handler`.
- Produces:
  - `register-target.sh <project> <targetId> <url>`: prints the token once.
  - `dlq-fault-test.sh`: needs env `QUEUE_URL` and `DLQ_URL`. `TABLE` defaults to `secureship-table` and `PROJECT` to `demo`. Exits 0 only if every check passes.
  - `drain-test.sh`: needs `QUEUE_URL` and `TARGET_ID`. `TABLE` and `PROJECT` as above. Exits 0 on PASS.
  - `measure.py <API URL>`: needs `SECURESHIP_API_KEY`.

- [ ] **Step 1: `register-target.sh`.**
  - Token = `ss_verify_$(openssl rand -hex 24)`.
  - `aws dynamodb update-item` on `PROJECT#<project>` / `TARGET#<targetId>` with `SET #url = :u, verified = :v, verifyToken = :t`.
  - Print: the token, and a reminder to pass it as `DemoTargetToken`.

- [ ] **Step 2: `dlq-fault-test.sh`.** Implement steps 1–5 of §7 exactly.
  - `NOW` uses the JS ISO format `date -u +%Y-%m-%dT%H:%M:%S.000Z`. The uuid is `uuidgen | tr A-Z a-z`.
  - Poll with `get-item` every 30 s, at most 40 times.
  - Checks, each printed as `PASS`/`FAIL`:
    - status is `FAILED`
    - `failedAt` is present and `openFlag` absent
    - the worker log count of `"$SCAN_SK"` is exactly 3, via `--filter-pattern "\"$SCAN_SK\""` and `--start-time` in ms
    - the DLQ Lambda log contains `Marked FAILED: $SCAN_SK`
  - Print both queues' depths as info.
  - Delete `TARGET#dlq-test` with a `trap ... EXIT`, so cleanup runs on failure too.

- [ ] **Step 3: `drain-test.sh`.**
  - `get-item` the target for its `url`. Exit with a message if it's missing or not verified.
  - Write 20 QUEUED rows and send 20 messages, the same shapes as the scheduler Lambda in `infra/pentest-stack.yaml`. Start the clock after the first send.
  - Every 10 s, run `batch-get-item` on the 20 keys and print counts by status.
  - Stop when all 20 are COMPLETED or after 600 s. Print the elapsed seconds, then `PASS` if under 300 s and all are COMPLETED, otherwise `FAIL`.

- [ ] **Step 4: `measure.py`.**
  - Read `SECURESHIP_API_KEY` at startup. If it's unset, `sys.exit("Set SECURESHIP_API_KEY (use the 'metrics' project key)")`.
  - Add `X-Api-Key` to the headers in `post()`. Drop the ignored `projectId` from the body.

- [ ] **Step 5: Syntax checks.** `for f in scripts/*.sh; do bash -n "$f"; done && python3 -m py_compile scripts/measure.py && echo ok`. Expected: `ok`.

- [ ] **Step 6: Commit.** `git add scripts && git commit -m "Add target registration, DLQ fault test and drain test; send API key from measure.py"`

---

### Task 9: Runbook and final local checks

**Files:**
- Create: `docs/runbooks/secureship-ops.md`
- Modify: `docs/superpowers/specs/2026-12-07-secureship-demo-criteria-design.md`. Delete the "Whether `/scans` trims attributes" line under "Left to the builder", because §2 now decides it.

- [ ] **Step 1: Write the runbook.** Cover:
  - deploy order (§11)
  - the repo settings: `vars.SECURESHIP_API_URL`, delete the old URL secret, branch protection with "Require review from Code Owners"
  - keys for `demo` and `metrics` (§13)
  - `register-target.sh` and token rotation (§9)
  - how to run `node scripts/self-scan.mjs`, both `npm test`s, `dlq-fault-test.sh` and `drain-test.sh`
  - "Before recording the demo" (§12)
  - the Q&A known limit for workflow edits (§1)

- [ ] **Step 2: Final local checks.** `(cd sast/backend && npm test) && (cd pentest/backend && npm test) && node scripts/self-scan.mjs`. Expected: all tests pass, every listed file shows `HIGH 0`, exit 0.

- [ ] **Step 3: Commit.** `git add docs && git commit -m "Add SecureShip ops runbook"`

---

### Task 10: Deploy and verify live (run with the user; needs AWS and GitHub access)

Every step here changes shared state: pushing, deploying, repo settings. Confirm each with the user before running it.

- [ ] **Step 1:** Land `.secureshipignore` on `main` first (§1, §11). Then push `feat/demo-criteria` and open the PR. Skandhan approves it as code owner.

- [ ] **Step 2:** Build and push both images with the existing tags (`latest` and `pentest`). Then:
  1. `register-target.sh demo <targetId> http://localhost:4000/api/users`
  2. Deploy the pentest stack with `DemoTargetToken` and `DashboardUrl=<ApiUrl>/dashboard`.
  3. Deploy the platform stack with `AlertsTopicArn=<TopicArn>`.

- [ ] **Step 3:** Set `vars.SECURESHIP_API_URL`. Re-issue the GitHub key for `demo` if needed.

- [ ] **Step 4: Check the PR gate.**
  - Push a commit that touches a non-ignored file with a planted finding built for the test. Expected: the check fails, and the summary shows a working `…/dashboard#<scanId>` link plus `New: N | Fixed: 0`.
  - Remove the finding. Expected: the check passes with `Fixed: N`.
  - Open the link, paste the key, and confirm the report opens.

- [ ] **Step 5: Check the pentest flow.**
  - Invoke the scheduler Lambda twice. Expected: the first scan emails once, and its new list includes `AUTH_MISSING`. The second shows `New 0` and sends no email.
  - Edit the target row's `verifyToken` to a wrong value and invoke again. Expected: `REJECTED (token mismatch)`, no scan. Then restore the token.

- [ ] **Step 6: Check duplicate delivery (Review Focus 4).** Re-send one already COMPLETED job's message to the queue. Expected: no second email, and the target's `lastScanId` is unchanged.

- [ ] **Step 7: Run the load tests.** `drain-test.sh` (expected: PASS, under 300 s), then `dlq-fault-test.sh` (expected: every check PASS after about 15 min).

- [ ] **Step 8: Check the alarms, one trigger each.**
  - **Unhealthy targets:** `aws elbv2 modify-target-group --health-check-path /nope` on the platform target group. Wait about 2 minutes. Expected: the `secureship-unhealthy-targets` email arrives. Restore the path to `/health`. ECS may replace the task in the meantime, which is fine.
  - **ALB 5xx:** set the platform service's desired count to 0. With no registered targets the ALB returns 503. Call any route a few times. Expected: the `secureship-alb-5xx` email arrives. Restore the count to 1.
  - Don't try to trigger 5xx with failing health checks: when every target is unhealthy the ALB routes to all of them anyway, so no 5xx comes back.
