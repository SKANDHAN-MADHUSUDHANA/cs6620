# SecureShip operations runbook

How to deploy, run the tests, and prepare the demo. Design: `docs/superpowers/specs/2026-12-07-secureship-demo-criteria-design.md`.

Values in `<angle brackets>` are specific to your Learner Lab session. Refresh the lab credentials before you start: they expire every 4 hours.

## 1. One-time repo settings (GitHub, repo owner)

- **Variable** `SECURESHIP_API_URL` = the data stack's `ApiUrl` output. Settings → Secrets and variables → Actions → **Variables**. Then delete the old `SECURESHIP_API_URL` *secret*: a secret is masked as `***` and breaks the report link.
- **Secret** `SECURESHIP_API_KEY` = a key for project `demo` (see §3).
- **Branch protection** on `main`: turn on "Require review from Code Owners". `.github/CODEOWNERS` lists both of us for `.github/` and `.secureshipignore`. The other teammate approves any PR touching those paths. Don't use admin bypass.
- `.secureshipignore` must be on `main` before it takes effect. The gate always reads the base branch's copy.

## 2. Deploy order

The data stack is always on. The other two are on-demand.

1. **Build and push both images** (`--platform linux/amd64`) to the `secureship-platform` repo, with tags `latest` (from `sast/backend`) and `pentest` (from `pentest/backend`).
2. **Register the demo target.** It prints the verify token once:
   ```bash
   scripts/register-target.sh demo <targetId> http://localhost:4000/api/users
   ```
3. **Pentest stack first.** Note its `TopicArn` and `QueueUrl` outputs.
   ```bash
   aws cloudformation validate-template --template-body file://infra/pentest-stack.yaml
   aws cloudformation deploy --stack-name secureship-pentest --template-file infra/pentest-stack.yaml \
     --parameter-overrides SubnetIds=<a,b> VpcId=<vpc> LabRoleArn=<LabRole ARN> AlertEmail=<email> \
       DemoTargetToken=<token from step 2> DashboardUrl=<ApiUrl>/dashboard
   ```
4. **Platform stack.** `AlertsTopicArn` is optional: without it, the two ALB alarms are simply not created. The topic name is fixed, so the ARN `arn:aws:sns:<region>:<account>:secureship-alerts` stays the same each time the pentest stack is recreated.
   ```bash
   aws cloudformation validate-template --template-body file://infra/platform-stack.yaml
   aws cloudformation deploy --stack-name secureship-platform --template-file infra/platform-stack.yaml \
     --parameter-overrides VpcId=<vpc> SubnetIds=<a,b> LabRoleArn=<LabRole ARN> AlertsTopicArn=<TopicArn>
   ```

## 3. Keys and projects

- `scripts/create-api-key.sh demo`: the GitHub Action's key. PR scans, scheduled pentests, the drain test and the DLQ test all share project `demo`, so they all appear in one dashboard table.
- `scripts/create-api-key.sh metrics`: for `scripts/measure.py` only. Its 100 latency scans would otherwise push the real scans off the 50-row dashboard.

## 4. Token rotation

Run `scripts/register-target.sh` again with the same arguments, then redeploy the pentest stack with the new `DemoTargetToken`. Scans in between are REJECTED with `token mismatch`, which is intended. The script uses `update-item`, so the target's baseline (`lastFingerprints`) survives a rotation.

## 5. Checks

Local checks, no AWS needed. Node isn't on the default PATH here: `export PATH="$HOME/.nvm/versions/node/v24.22.1/bin:$PATH"`.

```bash
(cd sast/backend && npm test)          # ignore list, diff, projection, dashboard formatting
(cd pentest/backend && npm test)       # pentest diff, ERROR scoping, token verdicts
node sast/backend/self-scan.js         # SecureShip passes its own scan: must end "0 HIGH"
```

Live checks:

```bash
QUEUE_URL=<QueueUrl> TARGET_ID=<targetId> scripts/drain-test.sh        # PASS = 20 scans COMPLETED in under 300 s
QUEUE_URL=<QueueUrl> DLQ_URL=<DLQ url> scripts/dlq-fault-test.sh      # about 15 min; every line PASS
SECURESHIP_API_KEY=<metrics key> python3 scripts/measure.py <ApiUrl>  # latency p50/p95 and detection
```

## 6. Before recording the demo

- Existing targets have no `lastFingerprints` until their first scan after this deploy, so that first scan emails every HIGH once. Run one scan first (invoke the `secureship-scheduler` Lambda). The recorded scan then shows "New 0" and sends no email.
- To show demo item 04 (a new HIGH sends an email), register a fresh target id, or remove `lastFingerprints` from the target row, then invoke the scheduler.
- Run `node sast/backend/self-scan.js` again.

## 7. Q&A: known limits

- **Ignore list:** a PR can't ignore its own file through `.secureshipignore`, because the gate reads `main`'s copy. A `pull_request` run uses the PR's copy of the workflow, though, so a PR that edits the workflow could skip the gate. Required Code Owner review of `.github/` covers that.
- `sast/backend/scanner.js` is ignored as a whole file, because its rule regexes match every rule. Changes to it get reviewed by people, not by the gate.
- The scanner's weak-crypto rule matches the letters "des" in any case, so every word "description" counts as a MEDIUM finding. MEDIUM doesn't fail the gate.
