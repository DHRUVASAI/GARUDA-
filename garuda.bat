@echo off
setlocal
set "GARUDA_DIR=%~dp0"
set "PORT=8000"

cd /d "%GARUDA_DIR%"

echo.
echo =================================================================
echo   GARUDA v10 Zenith -- Autonomous Network Guardian (TypeScript)
echo =================================================================
echo   [*] Starting Sentinel Core on http://localhost:8000 ...
echo   [*] Press Ctrl+C in this window to stop the server.
echo =================================================================
echo.

start "" "http://localhost:8000"
call npm.cmd start

endlocal
