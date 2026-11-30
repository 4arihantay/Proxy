#Requires -Version 5.1
<#
  ATProxy uninstall launcher/worker. The installed copy stages both scripts in
  a safe temporary directory, so the executing wrapper and its current
  directory cannot keep owned files locked during removal.
#>
[CmdletBinding()]
param(
  [string]$TargetDir = $PSScriptRoot,
  [string]$DataDir = '',
  [string]$ExportPath = '',
  [switch]$KeepData,
  [switch]$Quiet,
  [switch]$Uninstall,
  [switch]$Worker,
  [string]$StageDir = ''
)

$ErrorActionPreference = 'Stop'
$powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

function Quote-NativeArgument([string]$Value) {
  if ($null -eq $Value) { return '' }
  if ($Value -notmatch '[\s"]') { return $Value }
  $quoted = '"' + [regex]::Replace($Value, '(\\*)"', '${1}${1}\"') + '"'
  return [regex]::Replace($quoted, '(\\+)$', '${1}${1}')
}

function Enter-SafeTempDirectory {
  $temp = [IO.Path]::GetTempPath()
  if (-not (Test-Path -LiteralPath $temp -PathType Container)) { throw "Safe temporary directory is missing: $temp" }
  Set-Location -LiteralPath $temp -ErrorAction Stop
}

Enter-SafeTempDirectory

if (-not $Worker) {
  $installer = Join-Path $PSScriptRoot 'install.ps1'
  $wrapper = Join-Path $PSScriptRoot 'uninstall.ps1'
  if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) { throw "Installer is missing: $installer" }
  $stage = Join-Path ([IO.Path]::GetTempPath()) ('ATProxy-uninstall-' + [Guid]::NewGuid().ToString('N'))
  [void][IO.Directory]::CreateDirectory($stage)
  Copy-Item -LiteralPath $installer -Destination (Join-Path $stage 'install.ps1') -ErrorAction Stop
  Copy-Item -LiteralPath $wrapper -Destination (Join-Path $stage 'uninstall.ps1') -ErrorAction Stop

  $arguments = @(
    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Quote-NativeArgument (Join-Path $stage 'uninstall.ps1')),
    '-Worker', '-StageDir', (Quote-NativeArgument $stage),
    '-TargetDir', (Quote-NativeArgument $TargetDir)
  )
  if ($DataDir) { $arguments += @('-DataDir', (Quote-NativeArgument $DataDir)) }
  if ($ExportPath) { $arguments += @('-ExportPath', (Quote-NativeArgument $ExportPath)) }
  if ($KeepData) { $arguments += '-KeepData' }
  if ($Quiet) { $arguments += '-Quiet' }
  $process = Start-Process -FilePath $powerShell -ArgumentList ($arguments -join ' ') -WindowStyle Hidden -Wait -PassThru -ErrorAction Stop
  if ($process.ExitCode -eq 0) {
    if (-not $Quiet) { Write-Host '  Uninstall completed from a safe temporary directory.' -ForegroundColor Cyan }
  } elseif (-not $Quiet) {
    Write-Host "  Uninstall failed (exit $($process.ExitCode)); review the errors above." -ForegroundColor Red
  }
  exit [int]$process.ExitCode
}

if (-not $StageDir -or -not (Test-Path -LiteralPath (Join-Path $StageDir 'install.ps1') -PathType Leaf)) {
  throw 'The staged uninstall worker is incomplete.'
}

$code = 1
try {
  # PowerShell array splatting is positional; it cannot carry switch/parameter
  # names. Use a hashtable so every value binds to its declared installer
  # parameter instead of shifting TargetDir into Port.
  $installerArgs = @{
    Uninstall = $true
    TargetDir = $TargetDir
    KeepData = [bool]$KeepData
    Quiet = [bool]$Quiet
  }
  if ($DataDir) { $installerArgs.DataDir = $DataDir }
  if ($ExportPath) { $installerArgs.ExportPath = $ExportPath }
  & (Join-Path $StageDir 'install.ps1') @installerArgs
  $code = $LASTEXITCODE
} catch {
  if (-not $Quiet) { Write-Host "  Uninstall failed: $($_.Exception.Message)" -ForegroundColor Red }
  $code = 1
}

# A separate, short-lived process waits for this worker to exit, then removes
# the staged copies (including this executing wrapper) from the temp directory.
$escapedStage = "'" + $StageDir.Replace("'", "''") + "'"
$cleanup = "`$deadline=(Get-Date).AddSeconds(30); while((Get-Process -Id $PID -ErrorAction SilentlyContinue) -and (Get-Date) -lt `$deadline){Start-Sleep -Milliseconds 100}; if(-not (Get-Process -Id $PID -ErrorAction SilentlyContinue)){Set-Location -LiteralPath ([IO.Path]::GetTempPath()); Remove-Item -LiteralPath $escapedStage -Recurse -Force -ErrorAction SilentlyContinue}"
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cleanup))
try { Start-Process -FilePath $powerShell -ArgumentList @('-NoProfile', '-EncodedCommand', $encoded) -WindowStyle Hidden -ErrorAction Stop | Out-Null } catch { if (-not $Quiet) { Write-Warn "Could not stage temporary self-cleanup: $($_.Exception.Message)" } }
exit $code
