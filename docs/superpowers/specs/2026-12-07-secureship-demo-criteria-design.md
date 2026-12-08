# SecureShip: closing the demo criteria (design)

Date: 2026-12-07

## Intent

The proposal's success criteria list several items that aren't done yet:

- a failing PR gets a report link (01)
- a new HIGH finding triggers an email (04)
- a dashboard at a public HTTPS URL shows history and new vs fixed findings (05)
- SecureShip passes its own scan (06)
- 0 jobs lost in a fault-injection test
- 20 queued scans drain in 5 minutes
- the "biggest risk" mitigation: the owner proves control of a target with a token file before any scan runs

This work adds the nine pieces behind those items. They have to hold up in a live demo and in Q&A. The theme for Q&A is that **API keys protect everything, and no key or secret ever ends up in a URL, a log, or the repo.**

## Goals

1. **Ignore list.** The PR gate skips files listed in `.secureshipignore`, so SecureShip's own PRs pass.
2. **Report link.** The PR summary links to the report, and opening the report requires the project's API key.
3. **New vs fixed.** Each SAST and pentest scan row records `newFindings` and `fixedFindings` compared with the right earlier scan.
4. **Alert only on new HIGHs.** The pentest worker emails only when `newFindings` contains a HIGH finding.
5. **Dashboard.** `GET /dashboard` shows the last 50 scans for the key's project, loaded with one DynamoDB Query.
6. **ALB alarms.** Two alarms (ALB 5xx > 0, unhealthy targets > 0) send to the SNS topic.
7. **DLQ fault test.** A script shows that a poisoned job retries 3 times, lands in the DLQ, and is marked FAILED, with nothing lost.
8. **Drain test.** A script queues 20 jobs and measures the time until all are COMPLETED.
9. **Token-file ownership.** The worker checks `<target origin>/.well-known/secureship.txt` against the token on the target row before it scans.

## Non-goals

- No user accounts, sessions or cookies. The dashboard uses the existing API key.
- No React or build step. The dashboard is one static HTML file with plain JavaScript.
- No change to how the scheduler, sweeper or DLQ Lambda decide status, except where this doc says so.
- No new network stack, NAT or VPC changes.

## Anti-goals (a failure even if it technically works)

- An API key appears in a URL, a query string, the Action summary, CloudWatch logs or the repo.
- Scan history is readable without a key.
- A PR can make the gate ignore its own newly added file through `.secureshipignore`. Known limit, decided: a `pull_request` run uses the PR's copy of the workflow, so a PR that edits the workflow could still skip the gate. Required review of `.github/` and `.secureshipignore` covers that (see §1).
- "Fixed" is reported for a finding in a file that wasn't scanned this time.
- The alert emails on every hourly scan of an unchanged target.
- The dashboard renders scan data with `innerHTML`. That's an XSS risk, and our own scanner flags it.

## Constraints

- Learner Lab: everything runs as LabRole, so we can't create IAM roles. Credentials expire every 4 hours.
- Single-table DynamoDB `secureship-table` (PK/SK, plus the sparse `OpenScans` GSI on `openFlag`/`queuedAt`).
- Scan rows: `PK=PROJECT#<projectId>`, `SK=SCAN#<iso time>#<uuid>`.
- API Gateway HTTP API sends `ANY /{proxy+}` to the internal ALB and then the platform container (port 3000). So `/dashboard`, `/scans` and `/report/:id` need no new routes.
- The SQS visibility timeout is 300 s and `maxReceiveCount` is 3. A poisoned job therefore reaches the DLQ about 15 minutes after its first receive. The sweeper times out open scans after 20 minutes, which leaves about 5 minutes of margin.
- The worker runs with `DesiredCount: 1`, and the demo target is a sidecar on `localhost:4000`.
- Node 20, ES modules, AWS SDK v3. The platform image comes from `sast/backend`, the pentest image from `pentest/backend`.

## Approaches considered (browser access to the dashboard and reports)

- **A. Key box (chosen).** `/dashboard` is a static page. The user pastes their key, the page keeps it in `sessionStorage` and calls `GET /scans` and `GET /report/:scanId` with the `X-Api-Key` header. The page and the API share an origin, so there's no CORS work. The PR summary links to `/dashboard#<scanId>`. The fragment never reaches the server, so nothing sensitive is logged.
- **B. Public page for one fixed project.** Simplest to build, but anyone with the URL could read scan history. Rejected.
- **C. Key in the query string.** Easy to build, but keys would land in browser history and API Gateway or ALB logs, and the key couldn't go in the PR summary. Rejected.

## Design

### 1. Ignore list (`.github/workflows/secureship-pr-gate.yml`, `sast/backend/pr-scan.js`)

- **Action:** reads the base branch's copy with `git show origin/${{ github.base_ref }}:.secureshipignore 2>/dev/null`. An empty or missing file means an empty list. It sends the list's lines in the request body as `ignore: [..]`. It never reads the PR's own copy.
- **`pr-scan.js`:** parses `ignore`. It trims each line and drops blank lines and lines starting with `#`. A file is skipped if its `filename` equals a line exactly, or starts with a line that ends in `/` (a directory prefix).
- **Deleted files:** the Action also collects `git diff --name-only --diff-filter=D origin/<base>...HEAD` and sends it as `deletedFiles: [..]`. `pr-scan.js` counts each deleted file (minus ignored ones) as scanned this time with zero findings. Its old findings therefore show as fixed and leave the baseline. Otherwise `--diff-filter=AM` would never send them and they would stay in the baseline forever. A PR that only deletes files still calls the API, and passes.
- Skipped files are not scanned and don't count as "scanned this time" for the diff. The response and the S3 report list them in `ignoredFiles`.
- If every file is ignored, the scan passes with zero findings. It still writes a row and a report.
- **New `.secureshipignore` at the repo root:**
  ```
  # Deliberately vulnerable fixtures and the scanner's own rule patterns
  sast/backend/test-vulnerable.js
  sast/backend/scanner.js
  pentest/backend/test-target.js
  ```
- **Reword `sast/backend/server.js:174`** to `'Detects usage of dangerous functions like eval and exec'` (no `()`). That clears the 2 HIGH false positives without ignoring a real source file. Checked: with this list and this rewording, every other tracked `.js` file has 0 HIGH findings.
- **New `.github/CODEOWNERS`:** lists `/.github/` and `/.secureshipignore`, owned by both team members' GitHub logins. Turn on "Require review from Code Owners" in branch protection for `main`.
- A PR author can't approve their own PR, so **the other teammate approves** any PR that touches these paths. That matches "we review each other's work" from the progress report. Admin bypass is not used, because it would make the control meaningless. This includes the PR that lands this work, since it touches `.github/`.
- Whole-file ignore of `sast/backend/scanner.js` is accepted. Its rule regexes trip every rule, so changes to it are reviewed by people, not by the gate.
- This is the first PR that adds `.secureshipignore`, and the base branch doesn't have the file yet, so that PR's own gate run won't ignore anything. Expected: merge it once, or push the ignore file to `main` first.

### 2. Report link (`pr-scan.js`, worker, workflow)

- **Report location:** new reports go to `reports/<projectId>/<scanId>.json` for both SAST and pentest. Here `scanId` is the uuid. For pentest it's the uuid at the end of `scanSk`.
- `scanId` and `s3ReportKey` are stored on every scan row. Older rows without `scanId` simply get no link on the dashboard.
- **`GET /report/:scanId`** (API key required):
  - Returns 400 unless `scanId` matches the uuid format.
  - Reads `reports/<req.projectId>/<scanId>.json` from S3, so the key's project bounds the lookup.
  - Returns the JSON, or 404 when the object doesn't exist.
- **`GET /scans`** (API key required): one Query on `PK=PROJECT#<req.projectId>`, `begins_with(SK, 'SCAN#')`, `ScanIndexForward: false`, `Limit: 50`. A `ProjectionExpression` returns only the columns the table shows: `SK, scanId, type, status, passed, high, newCount, fixedCount, queuedAt, finishedAt, repo, pr, targetId, rejectReason`. **Every** name is aliased through `ExpressionAttributeNames` (`#sk`, `#type`, `#status`, `#repo` and so on). DynamoDB's reserved-word list is long, and aliasing every name avoids a surprise `ValidationException`. Build the alias map from the list of names in code. The full new and fixed lists come from `/report`, which keeps every row small and well under DynamoDB's 1 MB per Query.
- **Auth:** `requireApiKey` is extended to cover `/scans` and `/report`. `/dashboard` itself is public, because it's a static page that holds no data.
- **API URL:** the workflow reads it from the repository variable `vars.SECURESHIP_API_URL` instead of `secrets.SECURESHIP_API_URL`. A secret would be masked as `***` and break the link. The URL is the public HTTPS front door, so it isn't secret. Only `SECURESHIP_API_KEY` stays a secret. Owner action: create the variable and delete the old secret.
- **Action summary:** adds `Report: ${API_URL}/dashboard#${scanId}` and a line `New: N | Fixed: M`. The `reportKey` line is removed.

### 3. New vs fixed (`pr-scan.js`, `worker.js`)

**Fingerprint.**

- SAST: `sha256(id|file|description)`, truncated to 16 hex characters.
- Pentest: one fingerprint per finding inside each test that ended `FAIL` or `WARNING`, `sha256(testId|targetId|finding.issue)`. Its severity is the test's severity. Decided: WARNING counts, so Missing Authentication (HIGH), which only ever returns WARNING, shows up as a finding and emails once on its first appearance.
- Pentest `passed` (dashboard) and the scan row's `high` count now include HIGH WARNING findings, to match.
- Line numbers and evidence are never part of a fingerprint.
- The comparison treats fingerprints as a set, so two identical findings in one file count once. This is my call: simple, and good enough for the demo.

**Stored finding summary.** `{ fp, id, severity, file, description }`. For pentest, `file` is the target URL and `description` is `finding.issue`.

**Baseline pointer rows.** Each holds `lastScanId` and `lastFingerprints` (a list of finding summaries), so the previous scan costs one GetItem.

- SAST: a new item `PK=PROJECT#<p>`, `SK=PR#<repo>#<pr>`, one per pull request. The first scan of a PR has no pointer, so every finding is new and nothing is fixed.
- Pentest: the existing target row `TARGET#<targetId>`. Its `lastScanSK` is kept, and `lastFingerprints` and `lastScanId` are added. The first scan of a target treats every finding as new.

**Diff.**

- `newFindings` = current findings whose `fp` was not in the baseline.
- `fixedFindings` = baseline findings whose `fp` is not in the current scan.
  - SAST: only baseline findings whose `file` is among the files scanned this time count (changed files, minus ignored ones).
  - Pentest: only baseline findings from tests that ended PASS, FAIL or WARNING this time count. A test that ended `ERROR` (for example, a 10 s request timeout) gave no answer, so its baseline entries are kept unchanged and are not reported as fixed. Otherwise one flaky hour would mark an old HIGH as fixed, and the next hour would email it as new.
- When the scan finishes, the pointer gets this scan's full fingerprint list:
  - SAST replaces the entries for the files it scanned and keeps the rest. Otherwise a later push that touches other files would lose them.
  - Pentest replaces the entries for tests that ended PASS, FAIL or WARNING and keeps the entries for `ERROR` tests.
- The pointer row's `lastFingerprints` is capped at 1,000 entries, keeping the most recent, to stay well under DynamoDB's 400 KB item limit.
- The diff is a small pure function (current findings, baseline, scope) → `{ newFindings, fixedFindings, nextBaseline }`, with no AWS calls, so it can be tested on its own.

**Stored on the scan row.** `newFindings` and `fixedFindings` (each capped at 100 entries) plus `newCount`, `fixedCount` and `newHigh`. The full lists also go in the S3 report.

**Order in `pr-scan.js`.** Get the pointer → scan → diff → put the S3 report → put the scan row → put the pointer. The PR gate still passes or fails on `high === 0` over all findings, not just new ones. That's unchanged.

### 4. Alert only on new HIGHs (`worker.js`)

- Publish to SNS only when `newFindings` contains a HIGH finding.
- The message lists only the new HIGH findings, then the scanId, then `${DASHBOARD_URL}#${scanId}` if the optional `DASHBOARD_URL` env var is set (otherwise the S3 key).
- Add `DASHBOARD_URL` to the pentest-stack worker env as an optional parameter. It defaults to empty.

### 5. Dashboard (`sast/backend/public/dashboard.html`, `server.js`)

- `GET /dashboard` serves the file.
- **First view:** a password-type input for the key and a "Load" button. The key goes into `sessionStorage` (not `localStorage`). A "Forget key" button clears it.
- **After Load:** `fetch('/scans', { headers: { 'X-Api-Key': key } })`, rendered as a table:
  ```
  Time (local)       | Type    | Result  | HIGH | New | Fixed | Report
  2026-12-07 14:02   | SAST    | FAILED  |  3   |  1  |   2   | view
  2026-12-07 13:00   | PENTEST | PASSED  |  0   |  0   |   1   | view
  2026-12-07 12:00   | PENTEST | TIMED_OUT |  –  |  –  |   –   |
  ```
- **Result column:**
  - `PASSED` or `FAILED` when the status is COMPLETED. SAST uses the `passed` field. Pentest passes when `high === 0`.
  - Otherwise the raw status (QUEUED, RUNNING, FAILED, TIMED_OUT, REJECTED). That keeps "no findings" and "never ran" visibly different, as the progress report promised.
- **Report view:** "view" (shown when the row has a `scanId`) fetches `/report/<scanId>` with the key and shows it below the table: the summary, the new and fixed lists, then all findings. If the page loads with `#<scanId>`, it opens that report as soon as a key is available.
- On a 401, the page clears the key and asks again.
- All values are inserted with `textContent` or `createElement`, never `innerHTML`.

### 6. ALB alarms (`infra/platform-stack.yaml`)

- **New parameter:** `AlertsTopicArn` (String, default `""`), the pentest-stack `TopicArn` output.
- **Condition `HasAlertsTopic`:** `!Not [!Equals [!Ref AlertsTopicArn, ""]]`. Both alarms are created only when it's true, so the platform stack still deploys while the on-demand pentest stack is down.
- The topic name is fixed (`secureship-alerts`), so its ARN stays the same each time the pentest stack is recreated. Alarms created earlier keep working without a platform-stack update. The ARN is `arn:aws:sns:<region>:<account>:secureship-alerts`.
- **`Alb5xxAlarm`:**
  - `AWS/ApplicationELB` `HTTPCode_ELB_5XX_Count`, dimension `LoadBalancer = !GetAtt Alb.LoadBalancerFullName`
  - `Sum`, period 60, 1 evaluation, threshold 0, `GreaterThanThreshold`
  - `TreatMissingData: notBreaching`
  - `AlarmActions: [!Ref AlertsTopicArn]`
- **`UnhealthyTargetsAlarm`:**
  - `UnHealthyHostCount`, dimensions `LoadBalancer` and `TargetGroup = !GetAtt TargetGroup.TargetGroupFullName`
  - `Maximum`, period 60, 1 evaluation, threshold 0, `GreaterThanThreshold`
  - `TreatMissingData: notBreaching`
  - same action
- My call: 5xx uses the ELB-generated count, because that's what fires when the task is down. App-level 500s are `HTTPCode_Target_5XX_Count` and are not alarmed.

### 7. DLQ fault test (`scripts/dlq-fault-test.sh`)

Bash and the AWS CLI, like `create-api-key.sh`. Configured by env vars `TABLE`, `QUEUE_URL` and `DLQ_URL`, plus `PROJECT` (default `demo`).

1. **Register a poisoned target:** `TARGET#dlq-test` with `url: "not a url"` and `verified: false`. `verified: false` keeps the hourly scheduler away from it. The worker still throws, because `new URL()` runs before the verified check.
2. **Write a QUEUED scan row:** `SCAN#<now>#<uuid>` with `type PENTEST`, `openFlag OPEN` and `queuedAt`, the same shape the scheduler writes. Then send `{projectId, targetId: 'dlq-test', scanSk}` to the jobs queue.
3. **Poll the scan row** every 30 s, for up to 20 minutes, until its status is FAILED. Expect about 15 minutes. Print elapsed time and status changes.
4. **Show the evidence:**
   - **3 attempts:** `aws logs filter-log-events` on `/ecs/secureship-pentest` with `--filter-pattern "\"$SCAN_SK\""` shows 3 "Job failed" lines. The scanSk contains `#` and `:`, so it has to be quoted as an exact phrase. Small worker change: the failure log line includes `job.scanSk`.
   - **DLQ:** the DLQ Lambda log shows `Marked FAILED: <scanSk>`.
   - **Final state:** the scan row has `status FAILED`, `failedAt`, and no `openFlag`.
   - **Nothing lost:** PASS means this scanSk is FAILED and the DLQ Lambda logged `Marked FAILED` for it. The two queue depths (`ApproximateNumberOfMessages` and `ApproximateNumberOfMessagesNotVisible`) are printed for information only, because an hourly scheduler job can legitimately be in flight at the time.
5. **Clean up:** delete the poisoned target row. The FAILED scan row stays as evidence.

The script prints PASS or FAIL for each check.

### 8. Drain test (`scripts/drain-test.sh`)

Same style and env vars, plus `TARGET_ID` (default the demo target's id).

- Writes 20 QUEUED scan rows and sends 20 jobs, the way the scheduler does. It records the start time when the first send completes.
- Polls the 20 rows with `batch-get-item` every 10 s until all are COMPLETED, or until a 10-minute cap.
- Prints the elapsed time, the per-status counts on every poll, and PASS when it's under 5 minutes.
- Side effect: only the first job can produce new findings, so at most one email goes out.

### 9. Token-file ownership (`worker.js`, `test-target.js`, `pentest-stack.yaml`, new `scripts/register-target.sh`)

- **Target row:** gains `verifyToken` (a random string, `ss_verify_<48 hex>`).
- **Worker order:** allowlist check (unchanged) → fetch `new URL('/.well-known/secureship.txt', target.url)` with a 5 s timeout → trim the body and compare it to `target.verifyToken` → scan.
  - Missing `verifyToken`, a non-200 response, or a mismatch: mark the scan `REJECTED` with `rejectReason` (`no token on target`, `token file missing`, or `token mismatch`). It is not retried.
  - Network error or timeout: throw, so SQS retries. Repeated failure ends in the DLQ and FAILED. My call: it's transient, unlike a mismatch.
  - The fetched content and the token never go into logs.
- **`test-target.js`:** `GET /.well-known/secureship.txt` returns `process.env.SECURESHIP_TOKEN` as `text/plain`, or 404 when it's unset. The token is not hardcoded.
- The verify token isn't a secret by design, because the target serves it publicly. It must still never appear in the repo.
- **`pentest-stack.yaml`:** new `DemoTargetToken` parameter (`NoEcho: true`; optional, kept to avoid printing it in console output), passed as `SECURESHIP_TOKEN` to the `demo-target` container.
- **`scripts/register-target.sh <project> <targetId> <url>`:** generates a token and writes the target row with `update-item`, setting only `url`, `verified: true` and `verifyToken`. It prints the token once, to pass as `DemoTargetToken`. Re-running it rotates the token without wiping `lastFingerprints` or `lastScanSK`. A `put-item` would replace the whole row, and the next scan would then email every HIGH as new.
- **Rotation order:** run the script, then update the pentest stack with the new `DemoTargetToken`. Scans in between are REJECTED with `token mismatch`, which is the intended behavior.

### 10. Tests

Use Node's built-in runner (`node --test`), so no new dependency. One file per service:

- **`sast/backend/findings.test.js`** (pure helpers in `findings.js`) and **`dashboard-format.test.js`** (row formatting in `public/dashboard-format.js`):
  - ignore matching: exact path, directory prefix, comments and blank lines
  - the diff: first scan is all new; a removed finding is fixed only if its file was scanned; findings in unscanned files are kept in the next baseline
  - the line number has no effect on the fingerprint
- **`pentest/backend/findings.test.js`** (pure helpers in `findings.js`):
  - the diff with an `ERROR` test, so nothing from that test is fixed and its baseline is kept
  - the new-HIGH alert decision

This needs the ignore parser and the diff exported as pure functions. Add `"test": "node --test *.test.js"` to both `package.json` files. The bare default pattern also matches `test-*.js`, which would run the fixtures.

**The test files are scanned by the gate, and are not ignored.** Fixtures must not match any scanner rule:

- Build findings as plain objects (`{ id: 'SQL_INJECTION', file: 'a.js', description: 'x' }`). Don't feed real vulnerable code through the scanner.
- Where real code text is needed, build it by concatenation (`'pass' + 'word = ...'`), so no literal secret, `eval(` or similar appears in the file.
- Done means: after all new code is written, re-run the self-scan (`node sast/backend/self-scan.js`) over every tracked `.js` file that isn't ignored. It must show 0 HIGH. Run it again before the demo; the earlier check (§1) only covered the old code.

### 11. Deploy order

- The pentest stack goes first. Its `TopicArn` output is passed to the platform stack as `AlertsTopicArn`, and `DemoTargetToken` comes from `register-target.sh`.
- Then the platform stack.
- The first PR that adds `.secureshipignore` runs without it (see §1), so land it on `main` first.

### 12. Before recording the demo

- After deploy, existing target rows have no `lastFingerprints` yet, so the first pentest scan emails every HIGH once. Run one scan before recording. The recorded hourly scan then shows "no new findings, no email". To show demo item 04 (a new HIGH emails), use a fresh target or reset the target's `lastFingerprints`.
- Re-run the self-scan (§10).

### 13. Projects and keys (decided)

- Everything runs in project `demo`: the GitHub Action key (re-issue it with `create-api-key.sh demo` if it belongs to another project), the scheduler's `ScanProjectId`, the drain test and the DLQ test. SAST and pentest therefore share one dashboard table, and the tests' 21 rows are visible evidence.
- `measure.py` uses a separate key made with `create-api-key.sh metrics`, so its 100 latency scans don't push real scans off the 50-row page.

### 14. `scripts/measure.py`

Sends `X-Api-Key` from the `SECURESHIP_API_KEY` env var on every call (set it to the `metrics` key), and exits with a clear message when the variable is unset.

## Left to the builder

- How the code is split into helpers (for example, a shared fingerprint/diff function inside each service; the two images don't share code, so duplicating about 20 lines is fine).
- Dashboard styling, as long as it's plain and readable.
- Exact log wording, the script output format, and poll intervals within the bounds above.
- README updates describing the new routes, scripts and deploy parameters.
- Optional: `app.use(cors())` in `server.js` is wide open. It's harmless, because every data route needs the key and the dashboard is same-origin. Tightening or removing it is the builder's call, and not required.
