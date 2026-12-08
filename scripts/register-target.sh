#!/usr/bin/env bash
# Registers (or re-registers) a pentest target and gives it a fresh verify token.
# Usage: scripts/register-target.sh <project> <targetId> <url>
# update-item only sets url, verified and verifyToken, so the target's scan baseline
# (lastFingerprints, lastScanSK) survives a token rotation.
set -euo pipefail
PROJECT=${1:?usage: register-target.sh <project> <targetId> <url>}
TARGET_ID=${2:?usage: register-target.sh <project> <targetId> <url>}
URL=${3:?usage: register-target.sh <project> <targetId> <url>}
TABLE=${TABLE:-secureship-table}
TOKEN="ss_verify_$(openssl rand -hex 24)"
aws dynamodb update-item --table-name "$TABLE" \
  --key "{\"PK\":{\"S\":\"PROJECT#$PROJECT\"},\"SK\":{\"S\":\"TARGET#$TARGET_ID\"}}" \
  --update-expression 'SET #u = :u, #v = :v, #t = :t' \
  --expression-attribute-names '{"#u":"url","#v":"verified","#t":"verifyToken"}' \
  --expression-attribute-values "{\":u\":{\"S\":\"$URL\"},\":v\":{\"BOOL\":true},\":t\":{\"S\":\"$TOKEN\"}}"
echo "Target '$TARGET_ID' registered for project '$PROJECT' at $URL"
echo "Verify token (shown once; pass it to the pentest stack as DemoTargetToken):"
echo "$TOKEN"
