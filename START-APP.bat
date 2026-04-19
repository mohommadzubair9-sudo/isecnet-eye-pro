@echo off
echo ================================================
echo    iSecNet EYE Pro - Starting Application...
echo ================================================
echo.

cd /d "%~dp0"

echo [1/3] Stopping any old containers...
docker compose down

echo.
echo [2/3] Building and starting all services...
echo This will take 5-10 minutes on first run. Please wait...
echo.
docker compose up --build

pause
