@echo off
title XEPTA - XAI Exploit Planner & Target Assistant
echo ============================================================
echo   XEPTA - Explainable AI Penetration Testing Assistant
echo   Team OrbitX (FAST NUCES)
echo ============================================================
echo.
echo [*] Using WSL Ubuntu execution sandbox for security tools...
echo [*] Starting XEPTA Backend on http://127.0.0.1:8737...
start "XEPTA Backend Server" cmd /k "cd /d %~dp0xepta-project\backend && python main.py"

echo [*] Starting XEPTA Frontend on http://localhost:3002...
start "XEPTA Frontend UI" cmd /k "cd /d %~dp0frontend && npm run dev"

echo.
echo [!] Both services launched in separate windows:
echo     - Backend:  http://127.0.0.1:8737
echo     - Frontend: http://localhost:3002
echo.
echo Press any key to exit this launcher window...
pause >nul
