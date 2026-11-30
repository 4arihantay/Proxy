@echo off
setlocal
title ATProxy
cd /d "%~dp0"

rem Prefer the bundled runtime. Development also works with Node.js on PATH.
set "NODE_EXE="
if exist "%~dp0node.exe" (
  set "NODE_EXE=%~dp0node.exe"
) else (
  for /f "delims=" %%I in ('where node.exe 2^>nul') do (
    if not defined NODE_EXE set "NODE_EXE=%%I"
  )
)

if not defined NODE_EXE (
  echo Node.js 22.13 or later was not found.
  echo Install Node.js or place node.exe beside this script, then try again.
  pause
  exit /b 1
)

echo Starting ATProxy...
echo The panel prints its active URL. The default is http://127.0.0.1:8090
echo Keep this window open. Press Ctrl+C to stop the panel.
echo.
"%NODE_EXE%" "%~dp0server.js"
set "EXIT_CODE=%ERRORLEVEL%"
if not "%EXIT_CODE%"=="0" echo ATProxy stopped with exit code %EXIT_CODE%.
pause
exit /b %EXIT_CODE%
