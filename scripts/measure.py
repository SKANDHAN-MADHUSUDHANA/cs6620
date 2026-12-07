"""SecureShip metrics: API latency and SAST detection.
Usage: SECURESHIP_API_KEY=<metrics project key> python3 scripts/measure.py <API URL>
Use a key for the separate "metrics" project (scripts/create-api-key.sh metrics), so the
100 latency scans do not push real scans off the demo dashboard.
"""
import json
import os
import statistics
import sys
import time
import urllib.request
from collections import Counter

API = sys.argv[1].rstrip("/")
KEY = os.environ.get("SECURESHIP_API_KEY")
if not KEY:
    sys.exit("Set SECURESHIP_API_KEY (use the 'metrics' project key)")
CALLS = 100
TEST_FILE = "sast/backend/test-vulnerable.js"


def post(path, body):
    req = urllib.request.Request(
        API + path,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "X-Api-Key": KEY},
    )
    start = time.perf_counter()
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.load(resp)
    return (time.perf_counter() - start) * 1000, data


def pct(values, p):
    values = sorted(values)
    k = max(0, min(len(values) - 1, round(p / 100 * len(values)) - 1))
    return values[k]


code = open(TEST_FILE).read()

# 1. Latency of a full PR scan: API Gateway -> VPC Link -> ALB -> Fargate -> DynamoDB + S3
times = []
for i in range(CALLS):
    ms, _ = post("/scan/pr", {
        "repo": "latency-test",
        "files": [{"filename": "test-vulnerable.js", "code": code}],
    })
    times.append(ms)
    print(f"\rPR scan {i + 1}/{CALLS}: {ms:.0f} ms", end="", flush=True)
print()

print("\n=== /scan/pr latency over", CALLS, "calls (includes DynamoDB + S3 writes) ===")
print(f"p50  {pct(times, 50):7.0f} ms")
print(f"p95  {pct(times, 95):7.0f} ms")
print(f"max  {max(times):7.0f} ms")
print(f"mean {statistics.mean(times):7.0f} ms")

# 2. Detection: every finding in the planted test file, by rule
_, result = post("/scan/code", {"code": code, "filename": "test-vulnerable.js"})
s = result["summary"]
print(f"\n=== Detection on {TEST_FILE} ===")
print(f"total {s['totalVulnerabilities']}  |  HIGH {s['high']}  MEDIUM {s['medium']}  LOW {s['low']}")
counts = Counter(v["id"] for v in result["vulnerabilities"])
rules = sorted(counts)
print(f"{len(rules)} of 11 rule categories triggered:")
for rule in rules:
    print(f"  {rule:20s} {counts[rule]}")
