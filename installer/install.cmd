@echo off
setlocal EnableExtensions DisableDelayedExpansion
title ATProxy Setup

set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "SCRIPT=%~dp0install.ps1"
set "ARGS=%*"
set "QUIET="
if not "%ARGS%"=="%ARGS:/quiet=%" set "QUIET=1"
if not "%ARGS%"=="%ARGS:/QUIET=%" set "QUIET=1"
if not "%ARGS%"=="%ARGS:-quiet=%" set "QUIET=1"
if not "%ARGS%"=="%ARGS:-Quiet=%" set "QUIET=1"
if not "%ARGS%"=="%ARGS:-QUIET=%" set "QUIET=1"
if defined QUIET set "ARGS=%ARGS:/quiet=-Quiet%"
if defined QUIET set "ARGS=%ARGS:/QUIET=-Quiet%"
if defined QUIET set "ARGS=%ARGS:-quiet=-Quiet%"
if defined QUIET set "ARGS=%ARGS:-QUIET=-Quiet%"

net session >nul 2>&1
if not errorlevel 1 goto elevated

echo Requesting administrator rights...
set "ATP_SETUP_PS=%PS%"
set "ATP_SETUP_SCRIPT=%SCRIPT%"
set "ATP_SETUP_ARGS=%ARGS%"
"%PS%" -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; function Q([string]$s){ if($s -notmatch '[\s]'){return $s}; $n=0; for($i=$s.Length-1;$i -ge 0 -and $s[$i] -eq '\';$i--){$n++}; $core=$s.Substring(0,$s.Length-$n); return '"'+$core+('\'*$n)+'"' }; $line='-NoProfile -ExecutionPolicy Bypass -File '+(Q $env:ATP_SETUP_SCRIPT); if($env:ATP_SETUP_ARGS){$line+=' '+$env:ATP_SETUP_ARGS}; $p=Start-Process -FilePath $env:ATP_SETUP_PS -ArgumentList $line -Verb RunAs -Wait -PassThru; exit [int]$p.ExitCode"
set "CODE=%ERRORLEVEL%"
if defined QUIET goto noPause
if not "%CODE%"=="0" echo Setup did not finish successfully ^(exit code %CODE%^).
pause
exit /b %CODE%

:elevated
"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" %ARGS%
set "CODE=%ERRORLEVEL%"
if defined QUIET goto noPause
echo.
if not "%CODE%"=="0" (
  echo Setup did not finish successfully ^(exit code %CODE%^).
) else (
  echo Setup finished.
)
pause
exit /b %CODE%

:noPause
exit /b %CODE%
