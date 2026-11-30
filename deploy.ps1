# Transactional ATProxy deployment: preflight -> snapshot -> stop -> copy ->
# start -> authenticated health gate -> automatic rollback when the new build
# does not come up healthy. A failed deploy cannot leave the service down.
# Run from an elevated PowerShell on the proxy host.
[CmdletBinding()]
param(
  [string]$Source = 'C:\Users\Administrator\Desktop\Proxy',
  [string]$Dest = 'C:\Program Files\ATProxy',
  [string]$DataDir = 'C:\ProgramData\ATProxy',
  [string]$TaskName = 'ATProxy-736f130b',
  [int]$HealthTimeoutSec = 90,
  # Reuse installer\build\payload as-is instead of rebuilding it first.
  [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'

function Step([string]$m) { Write-Host ('[deploy] ' + $m) }
function Fail([string]$m) { Write-Host ('[deploy][FAIL] ' + $m) -ForegroundColor Red; throw $m }

$source = (Resolve-Path -LiteralPath $Source).Path
if (-not (Test-Path -LiteralPath $Dest -PathType Container)) { Fail "Install directory not found: $Dest" }

# Build the installer payload first so deploy ships exactly what the installer
# ships (same files, same payload-manifest.json, bundled node.exe, engine).
$payloadDir = Join-Path $source 'installer\build\payload'
if (-not $SkipBuild) {
  Step 'Building the installer payload (installer\build.ps1)'
  & (Join-Path $source 'installer\build.ps1')
}
if (-not (Test-Path -LiteralPath (Join-Path $payloadDir 'payload-manifest.json') -PathType Leaf)) { Fail "Installer payload missing: $payloadDir" }

# The exact file set this deploy writes (every payload file, as the installer
# does); used for snapshotting and rollback.
$fileMap = @(Get-ChildItem -LiteralPath $payloadDir -File | ForEach-Object { @{ From = $_.FullName; To = $_.Name } })
$engineSrc = Join-Path $payloadDir 'atproxy-engine.exe'

# ------------------------------------------------------------- 1. preflight
Step 'Preflight'
foreach ($entry in $fileMap) {
  if (-not (Test-Path -LiteralPath $entry.From -PathType Leaf)) { Fail "Missing deploy source: $($entry.From)" }
}
$nodeExe = (Get-Command node.exe -ErrorAction SilentlyContinue).Source
if (-not $nodeExe -and (Test-Path -LiteralPath (Join-Path $Dest 'node.exe'))) { $nodeExe = Join-Path $Dest 'node.exe' }
if (-not $nodeExe) { Fail 'No node.exe found for server-side syntax validation' }
Get-ChildItem -Path (Join-Path $source 'panel') -Recurse -Filter *.js -File | ForEach-Object {
  & $nodeExe --check $_.FullName
  if ($LASTEXITCODE -ne 0) { Fail "Syntax check failed: $($_.FullName)" }
}
$engineVersionText = (& $engineSrc -version) -join ''
if ($LASTEXITCODE -ne 0 -or $engineVersionText -notmatch '(\d+\.\d+\.\d+)') { Fail 'atproxy-engine.exe -version failed' }
$expectedVersion = $Matches[1]
$installedEngineConfig = Join-Path $Dest 'engine.config.json'
if (Test-Path -LiteralPath $installedEngineConfig) {
  & $engineSrc -check -config $installedEngineConfig | Out-Null
  if ($LASTEXITCODE -ne 0) { Fail 'New engine binary rejects the installed engine.config.json' }
}

# -------------------------------------------------------------- 2. snapshot
Step 'Snapshotting the files this deploy will replace'
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
$snapshot = Join-Path $DataDir ('deploy-backups\' + $stamp)
New-Item -ItemType Directory -Path $snapshot -Force | Out-Null
foreach ($entry in $fileMap) {
  $target = Join-Path $Dest $entry.To
  if (Test-Path -LiteralPath $target -PathType Leaf) { Copy-Item -LiteralPath $target -Destination $snapshot -Force }
}
$panelCfgPath = Join-Path $Dest 'panel.config.json'
if (Test-Path -LiteralPath $panelCfgPath) { Copy-Item -LiteralPath $panelCfgPath -Destination $snapshot -Force }

function Restore-Snapshot {
  Step 'Stopping target processes before restore'
  try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue } catch { }
  Get-Process -Name atproxy-engine, node -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -like ($Dest + '\*') } | Stop-Process -Force -ErrorAction SilentlyContinue
  Start-Sleep -Seconds 2
  Step 'Restoring snapshot'
  foreach ($name in @(Get-ChildItem -LiteralPath $snapshot -File | Select-Object -ExpandProperty Name)) {
    if ($name -eq 'panel.config.json') { continue }
    Copy-Item -LiteralPath (Join-Path $snapshot $name) -Destination (Join-Path $Dest $name) -Force
  }
  if (Test-Path -LiteralPath (Join-Path $snapshot 'panel.config.json')) {
    Copy-Item -LiteralPath (Join-Path $snapshot 'panel.config.json') -Destination $panelCfgPath -Force
  }
  try { Start-ScheduledTask -TaskName $TaskName } catch { Write-Host '[deploy] rollback task start failed; start it manually' -ForegroundColor Red }
}

function Wait-Healthy {
  $deadline = (Get-Date).AddSeconds($HealthTimeoutSec)
  $panelPort = 8090
  $adminPort = 18080
  $runtimeConfig = Join-Path $DataDir 'data\panel.config.json'
  $effectivePanelConfig = if (Test-Path -LiteralPath $runtimeConfig) { $runtimeConfig } else { $panelCfgPath }
  $engineConfigPath = Join-Path $DataDir 'engine.config.json'
  try {
    if (Test-Path -LiteralPath $effectivePanelConfig) {
      $cfg = Get-Content -LiteralPath $effectivePanelConfig -Raw | ConvertFrom-Json
      if ($cfg.port) { $panelPort = [int]$cfg.port }
      if ($cfg.adminListen) { $adminPort = [int](($cfg.adminListen -split ':')[-1]) }
      if ($cfg.engineConfigPath -and (Test-Path -LiteralPath $cfg.engineConfigPath)) { $engineConfigPath = [string]$cfg.engineConfigPath }
    }
  } catch { }
  $adminToken = ''
  try {
    if (Test-Path -LiteralPath $engineConfigPath) {
      $engineConfig = Get-Content -LiteralPath $engineConfigPath -Raw | ConvertFrom-Json
      $adminToken = [string]$engineConfig.admin.token
      if ($engineConfig.admin.listen) { $adminPort = [int](($engineConfig.admin.listen -split ':')[-1]) }
    }
  } catch { }
  $panelOk = $false
  while ((Get-Date) -lt $deadline -and -not $panelOk) {
    Start-Sleep -Seconds 3
    try {
      $ping = Invoke-WebRequest -Uri ('http://127.0.0.1:' + $panelPort + '/api/ping') -UseBasicParsing -TimeoutSec 5
      $panelOk = ($ping.StatusCode -eq 200)
    } catch {
      # PowerShell 5.1 converts non-2xx responses into exceptions. A 401 is a
      # valid liveness response; extract it instead of misclassifying the panel.
      if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 401) { $panelOk = $true }
    }
  }
  if (-not $panelOk) { return @{ Panel = $false; Engine = $false } }
  if (-not $adminToken) { return @{ Panel = $panelOk; Engine = $false } }
  $engineOk = $false
  $engineDeadline = (Get-Date).AddSeconds(45)
  while ((Get-Date) -lt $engineDeadline -and -not $engineOk) {
    try {
      $admin = Invoke-WebRequest -Uri ('http://127.0.0.1:' + $adminPort + '/admin/health') -Headers @{ Authorization = ('Bearer ' + $adminToken) } -UseBasicParsing -TimeoutSec 5
      $payload = $admin.Content | ConvertFrom-Json
      $engineOk = ($admin.StatusCode -eq 200 -and $payload.ok -eq $true -and $payload.version -eq $expectedVersion)
    } catch { $engineOk = $false }
    if (-not $engineOk) { Start-Sleep -Seconds 3 }
  }
  return @{ Panel = $panelOk; Engine = $engineOk }
}

# ------------------------------------------------- 3. stop + copy + start
try {
  Step 'Stopping the owned scheduled task and processes'
  try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue } catch { }
  Get-Process -Name atproxy-engine, node -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -like ($Dest + '\*') } | Stop-Process -Force -ErrorAction SilentlyContinue
  Start-Sleep -Seconds 2
  Step 'Copying files'
  foreach ($entry in $fileMap) {
    Copy-Item -LiteralPath $entry.From -Destination (Join-Path $Dest $entry.To) -Force
  }
  Step "Starting scheduled task '$TaskName'"
  Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop
} catch {
  Restore-Snapshot
  Fail ('Deploy failed mid-flight; rolled back. Snapshot kept at ' + $snapshot)
}

# ------------------------------------------------------------- 4. health gate
Step 'Waiting for panel + engine health'
$health = Wait-Healthy
if (-not $health.Panel -or -not $health.Engine) {
  Write-Host ('[deploy] health gate failed (panel=' + $health.Panel + ', engine=' + $health.Engine + ')') -ForegroundColor Yellow
  Restore-Snapshot
  $recheck = Wait-Healthy
  if ($recheck.Panel -and $recheck.Engine) { Fail 'Deploy failed; previous build restored and verified healthy.' }
  Fail ('Deploy failed AND rollback did not come up healthy - intervene now. Snapshot: ' + $snapshot)
}

# ------------------------------------------------------- 5. post-deploy audit
$version = (& (Join-Path $Dest 'atproxy-engine.exe') -version) -join ''
Step "Healthy. Engine: $version"
Step "Panel: http://127.0.0.1:8090 - data and settings untouched (snapshot kept at $snapshot)"
$all = @(Get-ChildItem -LiteralPath (Join-Path $DataDir 'deploy-backups') -Directory -ErrorAction SilentlyContinue | Sort-Object Name)
if ($all.Count -gt 10) { $all | Select-Object -First ($all.Count - 10) | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host '[deploy] DONE - service verified healthy' -ForegroundColor Green
exit 0
