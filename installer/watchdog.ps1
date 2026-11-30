# ATProxy external supervisor. Runs every minute as NT AUTHORITY\SYSTEM from a
# dedicated scheduled task, independent of the panel process, so a panel crash,
# OOM kill, or bad upgrade is healed without anyone opening the UI.
#
# Responsibilities (kept deliberately small):
#   1. Panel liveness: HTTP GET /api/ping on the configured loopback port.
#      Any HTTP status (even 401) proves the process is serving.
#   2. If the panel is down: ensure the main ATProxy scheduled task starts it;
#      if the task reports Running but the panel stays dead across two
#      consecutive checks, end and restart the task instance.
#   3. Engine liveness is owned by the panel's health-aware watchdog (the panel
#      knows desiredRunning and the authenticated admin API); this script only
#      reports it. It never starts or stops the engine directly, because an
#      operator may have intentionally stopped it.
# Every recovery action is written to the Windows Application event log so
# outages are visible in Event Viewer and to any RMM agent.
[CmdletBinding()]
param(
  [string]$TargetDir = 'C:\Program Files\ATProxy',
  [string]$ConfigPath = '',
  [int]$TimeoutSec = 6,
  [switch]$Once
)

$ErrorActionPreference = 'Stop'
$StateFile = Join-Path $env:ProgramData 'ATProxy\watchdog-state.json'

function Read-Strikes {
  try {
    if (Test-Path -LiteralPath $StateFile) {
      $state = Get-Content -LiteralPath $StateFile -Raw | ConvertFrom-Json
      return [int]$state.panelDownStrikes
    }
  } catch { }
  return 0
}

function Write-Strikes([int]$Count) {
  try {
    $dir = Split-Path -Parent $StateFile
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Set-Content -LiteralPath $StateFile -Value ({ panelDownStrikes = $Count; atUtc = (Get-Date).ToUniversalTime().ToString('o') } | ConvertTo-Json -Compress) -Encoding UTF8 -ErrorAction Stop
  } catch { }
}

function Write-SupervisorLog([string]$Message, [string]$EntryType = 'Information') {
  try {
    if (-not [System.Diagnostics.EventLog]::SourceExists('ATProxy')) {
      New-EventLog -LogName Application -Source ATProxy -ErrorAction Stop
    }
    $clean = ($Message -replace '[\r\n]+', ' ')
    if ($clean.Length -gt 800) { $clean = $clean.Substring(0, 800) }
    Write-EventLog -LogName Application -Source ATProxy -EntryType $EntryType -EventId 1002 -Message ('ATProxy supervisor: ' + $clean)
  } catch {
    Write-Output ('ATProxy supervisor: ' + $Message)
  }
}

function Get-PanelEndpoint {
  param([string]$ConfigPathArg)
  $path = if ($ConfigPathArg) { $ConfigPathArg } else { Join-Path $TargetDir 'panel.config.json' }
  $port = 8090
  if (Test-Path -LiteralPath $path) {
    try {
      $cfg = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json
      if ($cfg.port) { $port = [int]$cfg.port }
      # The panel may sit behind TLS on loopback.
      if ($cfg.tlsCert -and ([string]$cfg.tlsCert).Trim()) { return @{ Url = ('https://127.0.0.1:' + $port + '/api/ping'); SelfSigned = $true } }
    } catch { }
  }
  return @{ Url = ('http://127.0.0.1:' + $port + '/api/ping'); SelfSigned = $false }
}

function Find-MainTask {
  $prefix = 'ATProxy'
  try {
    $tasks = @(& schtasks.exe /Query /FO CSV /NH 2>$null | ForEach-Object {
      try { ($_ | ConvertFrom-CsvObject).TaskName } catch { $null }
    }) | Where-Object { $_ }
    $candidates = @($tasks | Where-Object { $_ -match ('^\\?' + $prefix + '(-[0-9A-Za-z]+)?$') -and $_ -notmatch 'Watchdog$' })
    if (-not $candidates) { $candidates = @($tasks | Where-Object { $_ -match ('^\\?' + $prefix) -and $_ -notmatch 'Watchdog$' }) }
    return ($candidates | Select-Object -First 1)
  } catch { return $null }
}

function ConvertFrom-CsvObject([string]$Line) {
  # schtasks CSV rows are quoted; only the task name (first column) matters.
  if ($Line -match '^\s*"([^"]*)"') { return [pscustomobject]@{ TaskName = $Matches[1] } }
  return [pscustomobject]@{ TaskName = '' }
}

function Invoke-PanelProbe([string]$Url, [int]$Seconds) {
  try {
    [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
    $resp = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec $Seconds -ErrorAction Stop
    return @{ Ok = $true; Status = [int]$resp.StatusCode }
  } catch {
    $status = 0
    if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
      try { $status = [int]$_.Exception.Response.StatusCode } catch { }
      # Any HTTP response means the panel process is alive and serving.
      return @{ Ok = $true; Status = $status }
    }
    return @{ Ok = $false; Status = $status; Error = $_.Exception.Message }
  } finally {
    [Net.ServicePointManager]::ServerCertificateValidationCallback = $null
  }
}

function Invoke-SupervisionCycle {
  $PanelDownStrikes = Read-Strikes
  $endpoint = Get-PanelEndpoint $ConfigPath
  $probe = Invoke-PanelProbe $endpoint.Url $TimeoutSec
  $taskName = Find-MainTask

  if ($probe.Ok) {
    if ($PanelDownStrikes -gt 0) {
      Write-SupervisorLog ("panel responded again after $PanelDownStrikes failed check(s) (HTTP $($probe.Status))")
    }
    Write-Strikes 0
    # Report-only engine liveness through the panel's own view of the world.
    return
  }

  $PanelDownStrikes += 1
  Write-Strikes $PanelDownStrikes
  Write-SupervisorLog ("panel unreachable at $($endpoint.Url) ($($probe.Error)); strike $PanelDownStrikes") 'Warning'

  if (-not $taskName) {
    Write-SupervisorLog 'no ATProxy startup task found; cannot recover automatically - reinstall or re-register the task' 'Error'
    return
  }

  $taskState = ''
  try { $taskState = [string](Get-ScheduledTask -TaskName $taskName -ErrorAction Stop).State } catch { }
  if ($taskState -eq 'Running' -and $PanelDownStrikes -ge 2) {
    # The task instance claims to be alive but the panel does not answer: the
    # process is wedged or its port was stolen. End the instance and start a
    # fresh one.
    try {
      Stop-ScheduledTask -TaskName $taskName -ErrorAction Stop
      Write-SupervisorLog "ended wedged task instance $taskName" 'Warning'
      Start-Sleep -Seconds 2
    } catch {
      Write-SupervisorLog ("could not stop task ${taskName}: " + $_.Exception.Message) 'Error'
    }
  }
  if ($taskState -ne 'Disabled') {
    try {
      Start-ScheduledTask -TaskName $taskName -ErrorAction Stop
      Write-SupervisorLog "issued start for task $taskName" 'Warning'
    } catch {
      Write-SupervisorLog ("task start failed for ${taskName}: " + $_.Exception.Message + '; trying direct node start') 'Error'
      $node = Join-Path $TargetDir 'node.exe'
      $server = Join-Path $TargetDir 'server.js'
      if ((Test-Path -LiteralPath $node) -and (Test-Path -LiteralPath $server)) {
        try { Start-Process -FilePath $node -ArgumentList ('"' + $server + '"') -WorkingDirectory $TargetDir -WindowStyle Hidden -ErrorAction Stop } catch {
          Write-SupervisorLog ('direct panel start also failed: ' + $_.Exception.Message) 'Error'
        }
      }
    }
  } else {
    Write-SupervisorLog "task $taskName is disabled; not starting (operator intent respected)"
  }
}

try {
  if ($Once) { Invoke-SupervisionCycle; exit 0 }
  while ($true) {
    try { Invoke-SupervisionCycle } catch { Write-SupervisorLog ('cycle error: ' + $_.Exception.Message) 'Error' }
    Start-Sleep -Seconds 55
  }
} catch {
  Write-SupervisorLog ('supervisor fatal: ' + $_.Exception.Message) 'Error'
  exit 1
}
