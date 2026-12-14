@echo off
title TriGuard-Sec Security Dashboard
cd /d "%~dp0"
echo Stopping any previous server on port 8787...
powershell -NoProfile -Command "Get-NetTCPConnection -LocalPort 8787 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }"
echo Starting TriGuard-Sec Web UI on http://127.0.0.1:8787 ...
start "" http://127.0.0.1:8787
python ui\app.py
pause
