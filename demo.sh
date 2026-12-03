#!/usr/bin/env bash
# API Sentinel demo — starts the vulnerable lab (127.0.0.1 only),
# runs the auditor against it, and writes sample reports to examples/.
# The lab is vulnerable BY DESIGN. Never expose it. Ctrl-C stops it.
set -euo pipefail
cd "$(dirname "$0")"
PY="${PY:-.venv/bin/python}"
if [ ! -x "$PY" ]; then PY="python3"; fi
echo "⚠️  Starting vulnerable-by-design lab on 127.0.0.1:8000 (fake data only)…"
"$PY" -m uvicorn lab.app:app --host 127.0.0.1 --port 8000 --log-level warning &
LAB_PID=$!
trap 'kill $LAB_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 30); do
  if curl -s http://127.0.0.1:8000/api/health >/dev/null 2>&1; then break; fi
  sleep 0.5
done
echo "Lab is up. Running api-sentinel (dry-run first, then full scan)…"
API_SENTINEL_TOKEN_A=alice-token API_SENTINEL_TOKEN_B=bob-token \
  "$PY" -m api_sentinel --target http://127.0.0.1:8000 \
  --spec examples/sample-openapi.json --i-own-this-lab --dry-run
API_SENTINEL_TOKEN_A=alice-token API_SENTINEL_TOKEN_B=bob-token \
  "$PY" -m api_sentinel --target http://127.0.0.1:8000 \
  --spec examples/sample-openapi.json --i-own-this-lab \
  --output examples/sample-report || true
echo ""
echo "Done. Sample reports:"
ls -l examples/sample-report.*
echo "Stop the lab with Ctrl-C (or: kill $LAB_PID)."
wait $LAB_PID
