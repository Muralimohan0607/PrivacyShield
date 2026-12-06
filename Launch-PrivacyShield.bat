@echo off
title PrivacyShield Launcher
echo Starting PrivacyShield...

where node >nul 2>nul
if errorlevel 1 (
  echo Node.js is not installed. Please install Node.js LTS from https://nodejs.org
  pause
  exit /b 1
)

if not exist "node_modules" (
  echo Installing dependencies for first run...
  call npm install
)

start "" cmd /c "timeout /t 4 /nobreak >nul && start http://localhost:3000"
call npm run dev
