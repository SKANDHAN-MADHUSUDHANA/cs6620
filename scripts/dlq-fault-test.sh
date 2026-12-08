#!/usr/bin/env bash
# DLQ fault test: a poisoned job must retry 3 times, land in the DLQ and be marked FAILED,
# with nothing lost. Takes about 15 minutes (3 receives x 300 s visibility timeout).
# Usage: QUEUE_URL=... DLQ_URL=... scripts/dlq-fault-test.sh
set -euo pipefail
: "${QUEUE_URL:?Set QUEUE_URL to the QueueUrl output of the pentest stack}"
: "${DLQ_URL:?Set DLQ_URL to the secureship-jobs-dlq queue URL}"
TABLE=${TABLE:-secureship-table}
PROJECT=${PROJECT:-demo}
WORKER_LOGS=${WORKER_LOGS:-/ecs/secureship-pentest}
DLQ_LOGS=${DLQ_LOGS:-/aws/lambda/secureship-dlq-handler}
PK="PROJECT#$PROJECT"
NOW=$(date -u +%Y-%m-%dT%H:%M:%S.000Z)
SCAN_SK="SCAN#$NOW#$(uuidgen | tr '[:upper:]' '[:lower:]')"
START_MS=$(( $(date +%s) * 1000 ))
key() { echo "{\"PK\":{\"S\":\"$PK\"},\"SK\":{\"S\":\"$1\"}}"; }
attr() { aws dynamodb get-item --table-name "$TABLE" --key "$(key "$SCAN_SK")" --query "Item.$1.S" --output text; }

# The poisoned target row is removed however the script ends; the FAILED scan row stays as evidence
trap 'aws dynamodb delete-item --table-name "$TABLE" --key "$(key TARGET#dlq-test)" >/dev/null 2>&1 || true' EXIT

# 1. A target whose URL makes the worker's new URL() throw on every try.
#    verified=false keeps the hourly scheduler away from it.
aws dynamodb put-item --table-name "$TABLE" --item \
  "{\"PK\":{\"S\":\"$PK\"},\"SK\":{\"S\":\"TARGET#dlq-test\"},\"url\":{\"S\":\"not a url\"},\"verified\":{\"BOOL\":false}}"

# 2. A real QUEUED scan, the same shape the scheduler writes, and its job
aws dynamodb put-item --table-name "$TABLE" --item \
  "{\"PK\":{\"S\":\"$PK\"},\"SK\":{\"S\":\"$SCAN_SK\"},\"type\":{\"S\":\"PENTEST\"},\"status\":{\"S\":\"QUEUED\"},\"targetId\":{\"S\":\"dlq-test\"},\"url\":{\"S\":\"not a url\"},\"queuedAt\":{\"S\":\"$NOW\"},\"openFlag\":{\"S\":\"OPEN\"}}"
aws sqs send-message --queue-url "$QUEUE_URL" \
  --message-body "{\"projectId\":\"$PROJECT\",\"targetId\":\"dlq-test\",\"scanSk\":\"$SCAN_SK\"}" >/dev/null
echo "Queued poisoned job $SCAN_SK"

# 3. Wait for the DLQ Lambda to mark it FAILED (up to 20 minutes)
LAST=""
for i in $(seq 1 40); do
  STATUS=$(attr status)
  [ "$STATUS" != "$LAST" ] && echo "$(( i * 30 - 30 ))s: status $STATUS" && LAST=$STATUS
  [ "$STATUS" = FAILED ] && break
  sleep 30
done

# 4. Evidence
FAILED=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; FAILED=1; }
# filter-log-events applies --query to each page, so --output text prints one count per page ("3\n0"): add them up
count() { awk '{ for (i = 1; i <= NF; i++) n += $i } END { print n + 0 }'; }
[ "$STATUS" = FAILED ] && pass "scan marked FAILED" || fail "scan marked FAILED (status is $STATUS)"
[ "$(attr failedAt)" != None ] && [ "$(attr openFlag)" = None ] \
  && pass "failedAt set, openFlag removed" || fail "failedAt set, openFlag removed"
ATTEMPTS=$(aws logs filter-log-events --log-group-name "$WORKER_LOGS" --start-time "$START_MS" \
  --filter-pattern "\"$SCAN_SK\"" --query 'length(events[?contains(message, `Job failed`)])' --output text | count)
[ "$ATTEMPTS" = 3 ] && pass "worker tried 3 times" || fail "worker tried 3 times (saw $ATTEMPTS)"
MARKED=$(aws logs filter-log-events --log-group-name "$DLQ_LOGS" --start-time "$START_MS" \
  --filter-pattern "\"Marked FAILED: $SCAN_SK\"" --query 'length(events)' --output text | count)
[ "$MARKED" -ge 1 ] && pass "job reached the DLQ and the DLQ Lambda marked it" || fail "DLQ Lambda log line not found"
for Q in "$QUEUE_URL" "$DLQ_URL"; do
  echo "info  $(basename "$Q"): $(aws sqs get-queue-attributes --queue-url "$Q" \
    --attribute-names ApproximateNumberOfMessages ApproximateNumberOfMessagesNotVisible \
    --query 'join(`, `, [`visible `, Attributes.ApproximateNumberOfMessages, `in flight `, Attributes.ApproximateNumberOfMessagesNotVisible])' --output text)"
done
[ "$FAILED" = 0 ] && echo "Nothing lost: the job was retried, dead-lettered and accounted for." 
exit "$FAILED"
