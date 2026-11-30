#!/usr/bin/env bash
# Creates a SecureShip API key for a project. Only the HMAC hash is stored in DynamoDB.
set -euo pipefail
PROJECT=${1:-demo}
TABLE=${TABLE:-secureship-table}
KEY="ss_$(openssl rand -hex 24)"
SECRET=$(aws ssm get-parameter --name /secureship/api-key-secret --with-decryption --query Parameter.Value --output text)
HASH=$(printf '%s' "$KEY" | openssl dgst -sha256 -hmac "$SECRET" | awk '{print $NF}')
aws dynamodb put-item --table-name "$TABLE" --item \
  "{\"PK\":{\"S\":\"APIKEY#$HASH\"},\"SK\":{\"S\":\"META\"},\"projectId\":{\"S\":\"$PROJECT\"},\"createdAt\":{\"S\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}}"
echo "API key for project '$PROJECT' (shown once; save it as a GitHub secret):"
echo "$KEY"