#!/usr/bin/env bash
# Single command launcher for XEPTA
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "============================================================"
echo "  XEPTA - Explainable AI Penetration Testing Assistant"
echo "  Team OrbitX (FAST NUCES)"
echo "============================================================"

# Start backend
cd "$SCRIPT_DIR/xepta-project/backend"
python3 main.py &
BACKEND_PID=$!

# Start frontend
cd "$SCRIPT_DIR/frontend"
npm run dev &
FRONTEND_PID=$!

cleanup() {
    echo -e "\n[*] Stopping XEPTA services..."
    kill "$BACKEND_PID" 2>/dev/null || true
    kill "$FRONTEND_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo ""
echo "[*] Backend:  http://127.0.0.1:8737"
echo "[*] Frontend: http://localhost:3002"
echo "[*] Press Ctrl+C to terminate both servers."
wait
