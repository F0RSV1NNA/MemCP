@echo off
setlocal

cd /d "%~dp0"

echo [memcp] Installing dependencies...
call npm install
if errorlevel 1 goto :fail

echo [memcp] Building MemCP server...
call npm run build
if errorlevel 1 goto :fail

echo [memcp] Updating Copilot MCP config...
if "%~1"=="" (
  call npm run install:copilot
) else (
  node scripts\install-copilot-mcp.mjs "%~1"
)
if errorlevel 1 goto :fail

echo [memcp] Setup complete.
echo [memcp] If Copilot is already running, restart/reconnect to load MemCP.
exit /b 0

:fail
echo [memcp] Setup failed with exit code %errorlevel%.
exit /b %errorlevel%
