#!/usr/bin/env bash
# Drain test: queue 20 scans of one verified target and time how long until all are COMPLETED.
# Usage: QUEUE_URL=... TARGET_ID=... scripts/drain-test.sh   (PASS under 300 s)
set -euo pipefail
: "${QUEUE_URL:?Set QUEUE_URL to the QueueUrl output of the pentest stack}"
: "${TARGET_ID:?Set TARGET_ID to a verified target id (aws dynamodb query ... begins_with(SK, TARGET#))}"
TABLE=${TABLE:-secureship-table}
PROJECT=${PROJECT:-demo}
PK="PROJECT#$PROJECT"
COUNT=20
TARGET=$(aws dynamodb get-item --table-name "$TABLE" \
  --key "{\"PK\":{\"S\":\"$PK\"},\"SK\":{\"S\":\"TARGET#$TARGET_ID\"}}" \
  --query '[Item.url.S, Item.verified.BOOL]' --output text)
URL=$(echo "$TARGET" | cut -f1)
VERIFIED=$(echo "$TARGET" | cut -f2)
[ "$URL" != None ] && [ "$VERIFIED" = True ] || { echo "Target $TARGET_ID is missing or not verified"; exit 1; }

# Queue 20 scans the way the scheduler does: a QUEUED row first, then the job
KEYS=""
START=""
for i in $(seq 1 $COUNT); do
  NOW=$(date -u +%Y-%m-%dT%H:%M:%S.000Z)
  SK="SCAN#$NOW#$(uuidgen | tr '[:upper:]' '[:lower:]')"
  aws dynamodb put-item --table-name "$TABLE" --item \
    "{\"PK\":{\"S\":\"$PK\"},\"SK\":{\"S\":\"$SK\"},\"type\":{\"S\":\"PENTEST\"},\"status\":{\"S\":\"QUEUED\"},\"targetId\":{\"S\":\"$TARGET_ID\"},\"url\":{\"S\":\"$URL\"},\"queuedAt\":{\"S\":\"$NOW\"},\"openFlag\":{\"S\":\"OPEN\"}}"
  aws sqs send-message --queue-url "$QUEUE_URL" \
    --message-body "{\"projectId\":\"$PROJECT\",\"targetId\":\"$TARGET_ID\",\"scanSk\":\"$SK\"}" >/dev/null
  [ -z "$START" ] && START=$(date +%s)
  KEYS="$KEYS${KEYS:+,}{\"PK\":{\"S\":\"$PK\"},\"SK\":{\"S\":\"$SK\"}}"
done
echo "Queued $COUNT scans of $TARGET_ID"

REQUEST="{\"$TABLE\":{\"Keys\":[$KEYS],\"ProjectionExpression\":\"#s\",\"ExpressionAttributeNames\":{\"#s\":\"status\"}}}"
while true; do
  ELAPSED=$(( $(date +%s) - START ))
  STATUSES=$(aws dynamodb batch-get-item --request-items "$REQUEST" \
    --query "Responses.\"$TABLE\"[].status.S" --output text | tr '\t' '\n')
  DONE=$(echo "$STATUSES" | grep -c '^COMPLETED$' || true)
  echo "${ELAPSED}s: $(echo "$STATUSES" | sort | uniq -c | awk '{printf "%s %s  ", $2, $1}')"
  [ "$DONE" -eq $COUNT ] && break
  [ "$ELAPSED" -ge 600 ] && break
  sleep 10
done

ELAPSED=$(( $(date +%s) - START ))
echo "$DONE of $COUNT COMPLETED in ${ELAPSED}s"
if [ "$DONE" -eq $COUNT ] && [ "$ELAPSED" -lt 300 ]; then echo "PASS (target: under 300 s)"; else echo "FAIL (target: all $COUNT under 300 s)"; exit 1; fi
