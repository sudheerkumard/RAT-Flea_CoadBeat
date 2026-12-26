#!/usr/bin/env bash
# RAT Flea CoadBeat — local installer for Linux and macOS.
# Creates a Python virtual environment, installs backend and frontend dependencies and builds the console.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

command -v python3 >/dev/null || { echo "python3 is required (3.11 or newer)."; exit 1; }
command -v node >/dev/null || { echo "node is required (20 or newer)."; exit 1; }
command -v npm >/dev/null || { echo "npm is required."; exit 1; }

python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
pip install -r backend/requirements.txt

pushd frontend >/dev/null
npm ci
popd >/dev/null

if [ "${SKIP_FRONTEND_BUILD:-0}" != "1" ]; then
  pushd frontend >/dev/null
  npx tsc -b && npx vite build --configLoader runner
  popd >/dev/null
fi

echo ""
echo "Install complete."
echo "Start the API:      cd backend && ../.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000"
echo "Start the console:  cd frontend && npm run preview   (after a build)"
echo "Open:               http://127.0.0.1:4173"
echo "Demo mode is on only when COADBEAT_ENV=development. Never enable it for real tenant data."
