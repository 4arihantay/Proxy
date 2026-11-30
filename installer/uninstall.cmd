@echo off
setlocal EnableExtensions DisableDelayedExpansion
title Uninstall ATProxy

set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "SCRIPT=%~dp0uninstall.ps1"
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
set "ATP_UNINSTALL_PS=%PS%"
set "ATP_UNINSTALL_SCRIPT=%SCRIPT%"
set "ATP_UNINSTALL_ARGS=%ARGS%"
"%PS%" -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; function Q([string]$s){ if($s -notmatch '[\s]'){return $s}; $n=0; for($i=$s.Length-1;$i -ge 0 -and $s[$i] -eq '\';$i--){$n++}; $core=$s.Substring(0,$s.Length-$n); return '"'+$core+('\'*$n)+'"' }; $line='-NoProfile -ExecutionPolicy Bypass -File '+(Q $env:ATP_UNINSTALL_SCRIPT); if($env:ATP_UNINSTALL_ARGS){$line+=' '+$env:ATP_UNINSTALL_ARGS}; $p=Start-Process -FilePath $env:ATP_UNINSTALL_PS -ArgumentList $line -Verb RunAs -Wait -PassThru; exit [int]$p.ExitCode"
set "CODE=%ERRORLEVEL%"
if defined QUIET goto noPause
if not "%CODE%"=="0" echo Uninstall did not finish successfully ^(exit code %CODE%^).
pause
exit /b %CODE%

:elevated
"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" %ARGS%
set "CODE=%ERRORLEVEL%"
if defined QUIET goto noPause
echo.
if not "%CODE%"=="0" (
  echo Uninstall did not finish successfully ^(exit code %CODE%^).
) else (
  echo Uninstall staged. Owned files are removed by the temporary worker; data is preserved.
)
pause
exit /b %CODE%

:noPause
exit /b %CODE%
