#!/usr/bin/env bash
# One-command bootstrap: init DB -> load demo data (first run only) -> start API (8000) and dashboard (8501).
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="${PYTHONPATH:-}:$(pwd)/src"
PY="${PYTHON:-python}"
API_PORT="${API_PORT:-8000}"; UI_PORT="${UI_PORT:-8501}"
export VOICEGUARD_API_URL="${VOICEGUARD_API_URL:-http://127.0.0.1:${API_PORT}}"

echo "[voiceguard] initialising database and loading demonstration data (skipped if already present)..."
"$PY" scripts/seed.py --if-empty --workers "${VOICEGUARD_SEED_WORKERS:-1}"

echo "[voiceguard] starting API on :${API_PORT}"
"$PY" -m uvicorn --factory voiceguard.api.app:app_factory --host 0.0.0.0 --port "$API_PORT" --log-level warning &
API_PID=$!
trap 'kill $API_PID 2>/dev/null || true' EXIT INT TERM

for i in $(seq 1 60); do
  if "$PY" -c "import httpx,sys; sys.exit(0 if httpx.get('http://127.0.0.1:${API_PORT}/ready', timeout=1).status_code==200 else 1)" 2>/dev/null; then
    echo "[voiceguard] API ready"; break
  fi
  sleep 0.5
done

echo "[voiceguard] dashboard:   http://localhost:${UI_PORT}"
echo "[voiceguard] API docs:    http://localhost:${API_PORT}/docs"
"$PY" -m streamlit run frontend/app.py --server.port "$UI_PORT" --server.address 0.0.0.0 \
     --server.headless true --browser.gatherUsageStats false
