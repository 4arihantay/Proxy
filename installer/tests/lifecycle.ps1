#Requires -Version 5.1
<#
  Disposable-VM lifecycle coverage. This intentionally changes a real startup
  task and firewall, so CI runs it only on an elevated, clean Windows VM.
  It never performs a credentialed login and never prints credentials/hashes.
#>
[CmdletBinding()]
param(
  [string]$SetupPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist/ATProxy-Setup.exe'),
  [string]$PortableZip = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist/ATProxy-Portable.zip')
)

$ErrorActionPreference = 'Stop'
$script:Checked = 0
function Assert-True($Condition, [string]$Message) {
  if (-not $Condition) { throw "LIFECYCLE FAILURE: $Message" }
  $script:Checked++
}
function Assert-Same($Actual, $Expected, [string]$Message) {
  Assert-True ($Actual -ceq $Expected) $Message
}
function Get-RawHash([string]$Path) {
  return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}
function Get-Config([string]$Path) {
  Assert-True (Test-Path -LiteralPath $Path -PathType Leaf) "panel config exists: $([IO.Path]::GetFileName($Path))"
  return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop)
}
function Get-ConfigFingerprint([string]$Path) {
  $config = Get-Config $Path
  $passwordProperty = $config.PSObject.Properties['passwordHash']
  if (-not $passwordProperty -or $passwordProperty.Value -isnot [string] -or [string]::IsNullOrWhiteSpace($passwordProperty.Value)) {
    throw 'LIFECYCLE FAILURE: the panel password hash was not bootstrapped.'
  }
  $state = [ordered]@{
    port = [int]$config.port
    bind = [string]$config.bind
    dataDir = [string]$config.dataDir
    filterDir = [string]$config.filterDir
    engineConfigPath = [string]$config.engineConfigPath
    autostartTask = [string]$config.autostartTask
    adminListen = [string]$config.adminListen
    httpEnabled = [bool]($config.PSObject.Properties['httpEnabled'] -and $config.httpEnabled -ne $false)
    httpListen = [string]$config.httpListen
    socksEnabled = [bool]($config.PSObject.Properties['socksEnabled'] -and $config.socksEnabled -ne $false)
    socksListen = [string]$config.socksListen
    autoStartEngineOnBoot = [bool]($config.PSObject.Properties['autoStartEngineOnBoot'] -and $config.autoStartEngineOnBoot -ne $false)
    forcePasswordChange = [bool]$config.forcePasswordChange
    allowInsecureRemote = [bool]$config.allowInsecureRemote
  }
  $stateJson = $state | ConvertTo-Json -Depth 4 -Compress
  $sha = [Security.Cryptography.SHA256]::Create()
  try { $stateHash = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($stateJson)))).Replace('-', '') }
  finally { $sha.Dispose() }
  return [pscustomobject]@{
    RawHash = Get-RawHash $Path
    StateHash = $stateHash.ToLowerInvariant()
    PasswordHash = [string]$passwordProperty.Value
  }
}
function Get-OwnedInventory($Marker) {
  $property = $Marker.PSObject.Properties['ownedFiles']
  if (-not $property) { $property = $Marker.PSObject.Properties['files'] }
  if (-not $property -or $property.Value -isnot [array] -or @($property.Value).Count -eq 0) {
    throw 'LIFECYCLE FAILURE: ownership marker has no owned-file inventory.'
  }
  $paths = New-Object 'System.Collections.Generic.List[string]'
  foreach ($entry in @($property.Value)) {
    if ($entry -is [string]) { $path = $entry }
    elseif ($null -ne $entry -and $entry -is [PSCustomObject] -and $entry.path -is [string]) { $path = [string]$entry.path }
    else { throw 'LIFECYCLE FAILURE: ownership inventory contains a non-path entry.' }
    [void]$paths.Add((Assert-CanonicalRelativePath $path))
  }
  return @($paths | Sort-Object -Unique)
}
function Assert-Inventory($Marker, [string]$TargetDir, [string]$UnknownRelative) {
  $inventory = @(Get-OwnedInventory $Marker)
  $manifest = Get-Content -LiteralPath (Join-Path $TargetDir 'payload-manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
  $required = @($manifest.files | ForEach-Object { [string]$_.path }) + 'payload-manifest.json'
  if (Test-Path -LiteralPath (Join-Path $TargetDir 'release-metadata.ps1') -PathType Leaf) { $required += 'release-metadata.ps1' }
  foreach ($path in $required) { Assert-True ($inventory -contains $path) "ownership inventory contains $path" }
  Assert-True ($inventory -notcontains $UnknownRelative) 'ownership inventory excludes an unknown user file'
}
function Invoke-Setup([switch]$ExpectFailure) {
  $runId = [Guid]::NewGuid().ToString('N')
  $stdoutPath = Join-Path $TestRoot "setup-$runId.out.log"
  $stderrPath = Join-Path $TestRoot "setup-$runId.err.log"
  # Capture installer output without echoing it: fresh bootstrap implementations
  # may still print a one-time credential before hashing it. The protected,
  # transient files are deleted immediately and are never displayed or uploaded.
  try {
    $process = Start-Process -FilePath $SetupPath -ArgumentList '/Q' -Wait -PassThru -NoNewWindow -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath -ErrorAction Stop
    Assert-True $process.HasExited 'quiet IExpress setup completed without an interactive wait'
    if ($ExpectFailure) { Assert-True ($process.ExitCode -ne 0) 'injected setup failure returned a nonzero exit code' }
    else { Assert-True ($process.ExitCode -eq 0) "quiet setup returned exit code $($process.ExitCode)" }
  } finally {
    Remove-Item -LiteralPath $stdoutPath, $stderrPath -Force -ErrorAction SilentlyContinue
  }
}
function Invoke-Uninstall([string]$DataDir = '', [string]$ExportPath = '', [switch]$KeepData) {
  $arguments = '-Quiet'
  if ($DataDir) { $arguments += " -DataDir `"$DataDir`"" }
  if ($KeepData) { $arguments += ' -KeepData' }
  if ($ExportPath) { $arguments += " -ExportPath `"$ExportPath`"" }
  $process = Start-Process -FilePath (Join-Path $TargetDir 'uninstall.cmd') -ArgumentList $arguments -Wait -PassThru -NoNewWindow -ErrorAction Stop
  Assert-True $process.HasExited 'quiet uninstall completed without an interactive wait'
  Assert-True ($process.ExitCode -eq 0) "quiet uninstall returned exit code $($process.ExitCode)"
}
function Invoke-Verify([string]$DataDir = '') {
  $verifyArgs = @{
    TargetDir = $TargetDir
    Quiet = $true
  }
  if ($DataDir) { $verifyArgs.DataDir = $DataDir }
  & (Join-Path $TargetDir 'verify.ps1') @verifyArgs
  Assert-True ($LASTEXITCODE -eq 0) "post-install verification returned exit code $LASTEXITCODE"
}
function Invoke-DatabaseState([string]$DatabasePath, [string]$Mode, [string]$Name, [string]$File = '') {
  $output = & $SqliteNode --no-warnings $SqliteScript $DatabasePath $Mode $Name $File 2>&1
  if ($LASTEXITCODE -ne 0) { throw "SQLite state helper failed: $($output -join ' ')" }
  return (($output -join "`n") | ConvertFrom-Json -ErrorAction Stop)
}
function Get-DatabaseJson([string]$DatabasePath, [string]$Name) {
  return ((Invoke-DatabaseState $DatabasePath 'snapshot' $Name) | ConvertTo-Json -Depth 5 -Compress)
}
function Initialize-IsolatedState([string]$DataDir, [string]$Name, [string]$File) {
  $config = Get-Config (Join-Path $TargetDir 'panel.config.json')
  $configuredRoot = ConvertTo-CanonicalPath (Split-Path -Parent ([string]$config.dataDir))
  Assert-True ([string]::Equals($configuredRoot, (ConvertTo-CanonicalPath $DataDir), [StringComparison]::OrdinalIgnoreCase)) 'isolated SQLite state uses the expected test-owned data root'
  $databasePath = Join-Path ([string]$config.dataDir) 'atproxy.db'
  $null = Invoke-DatabaseState $databasePath 'seed' $Name $File
  $sitesPath = Join-Path ([string]$config.filterDir) $File
  [IO.File]::WriteAllText($sitesPath, "ci-rollback-one.invalid`r`nci-rollback-two.invalid`r`nci-rollback-three.invalid`r`n", (New-Object Text.UTF8Encoding($false)))
  return [pscustomobject]@{ DatabasePath = $databasePath; SitesPath = $sitesPath; Snapshot = Get-DatabaseJson $databasePath $Name }
}
function Get-TaskSnapshot([string]$TaskName) {
  if (-not $TaskName) { return '{"present":false}' }
  $xml = Get-TaskXml $TaskName
  if ($null -eq $xml) { return '{"present":false}' }
  $principal = @($xml.GetElementsByTagName('Principal')) | Select-Object -First 1
  $action = @($xml.GetElementsByTagName('Exec')) | Select-Object -First 1
  $snapshot = [ordered]@{
    present = $true
    enabled = [string]$xml.Task.Settings.Enabled
    principal = [string]$principal.UserId
    runLevel = [string]$principal.RunLevel
    command = [string]$action.Command
    arguments = [string]$action.Arguments
    workingDirectory = [string]$action.WorkingDirectory
  }
  return ($snapshot | ConvertTo-Json -Compress)
}
function Get-OwnedFirewallRules($Marker) {
  # The installation-specific prefix owns both listener names. Enumerate every
  # matching rule regardless of Enabled/profile/marker membership so stale or
  # disabled-listener rules cannot hide behind an otherwise correct marker.
  $prefix = [string]$Marker.rulePrefix + '-'
  return @(Get-NetFirewallRule -ErrorAction Stop | Where-Object {
    ([string]$_.DisplayName).StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
  } | Sort-Object DisplayName)
}
function Get-FirewallRuleDetails($Rule) {
  $portFilter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $Rule -ErrorAction Stop
  $applicationFilter = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $Rule -ErrorAction Stop
  return [pscustomobject]@{
    DisplayName = [string]$Rule.DisplayName
    Direction = [string]$Rule.Direction
    Action = [string]$Rule.Action
    Protocol = [string]$Rule.Protocol
    Enabled = [string]$Rule.Enabled
    LocalPort = [string]$portFilter.LocalPort
    Profile = [string]$Rule.Profile
    Program = [string]$applicationFilter.Program
  }
}
function Get-FirewallSnapshot($Marker) {
  $rules = @(Get-OwnedFirewallRules $Marker)
  if ($rules.Count -eq 0) { return '[]' }
  $selected = @($rules | ForEach-Object { Get-FirewallRuleDetails $_ } | Sort-Object DisplayName)
  return ($selected | ConvertTo-Json -Depth 4 -Compress)
}
function Get-RuntimeSnapshot($Config) {
  $nodeExe = Join-Path $TargetDir 'node.exe'
  $serverPath = Join-Path $TargetDir 'server.js'
  $engineExe = Join-Path $TargetDir 'atproxy-engine.exe'
  $processes = @(Get-CimInstance Win32_Process -ErrorAction Stop)
  $panel = @($processes | Where-Object { Test-OwnedPanelProcess $_ $nodeExe $serverPath })
  $engine = @($processes | Where-Object { Test-OwnedEngineProcess $_ $engineExe })
  $panelPids = @($panel | ForEach-Object { [int]$_.ProcessId })
  $enginePids = @($engine | ForEach-Object { [int]$_.ProcessId })
  $connections = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)
  $panelPort = [int]$Config.port
  $adminPort = Get-ListenPort ([string]$Config.adminListen) 18080
  $httpPort = Get-ListenPort ([string]$Config.httpListen) 0
  $socksPort = Get-ListenPort ([string]$Config.socksListen) 0
  return [pscustomobject]@{
    PanelProcesses = $panel.Count
    EngineProcesses = $engine.Count
    PanelListening = (@($connections | Where-Object { [int]$_.LocalPort -eq $panelPort -and $panelPids -contains [int]$_.OwningProcess }).Count -gt 0)
    AdminListening = (@($connections | Where-Object { [int]$_.LocalPort -eq $adminPort -and $enginePids -contains [int]$_.OwningProcess }).Count -gt 0)
    HttpListening = (@($connections | Where-Object { [int]$_.LocalPort -eq $httpPort -and $enginePids -contains [int]$_.OwningProcess }).Count -gt 0)
    SocksListening = (@($connections | Where-Object { [int]$_.LocalPort -eq $socksPort -and $enginePids -contains [int]$_.OwningProcess }).Count -gt 0)
  }
}
function Wait-ForRuntime($Expected, [int]$Seconds = 60) {
  $expectedJson = $Expected | ConvertTo-Json -Compress
  for ($i = 0; $i -lt ($Seconds * 4); $i++) {
    $config = Get-Config (Join-Path $TargetDir 'panel.config.json')
    $actual = Get-RuntimeSnapshot $config
    if (($actual | ConvertTo-Json -Compress) -ceq $expectedJson) { return $actual }
    Start-Sleep -Milliseconds 250
  }
  throw 'LIFECYCLE FAILURE: owned processes/listeners did not return to the expected running state.'
}
function Assert-NoOwnedRuntime($Config) {
  $runtime = Get-RuntimeSnapshot $Config
  Assert-True ($runtime.PanelProcesses -eq 0 -and $runtime.EngineProcesses -eq 0) 'uninstall stopped all path-exact owned processes'
  Assert-True (-not $runtime.PanelListening -and -not $runtime.AdminListening -and -not $runtime.HttpListening -and -not $runtime.SocksListening) 'uninstall stopped all owned listeners'
}
function Assert-TaskAbsent([string]$TaskName) {
  Assert-True ($null -eq (Get-TaskXml $TaskName)) "owned startup task was removed: $TaskName"
}
function Assert-FirewallAbsent($Marker) {
  $rules = @(Get-OwnedFirewallRules $Marker)
  Assert-True ($rules.Count -eq 0) "all firewall rules with the owned engine prefix were removed: $($Marker.rulePrefix)"
}
function Assert-Bootstrap([string]$DataDir) {
  $bootstrap = Join-Path $DataDir 'INITIAL-PASSWORD.txt'
  Assert-True (Test-Path -LiteralPath $bootstrap -PathType Leaf) 'quiet fresh install created the bootstrap credential file at the data root'
  $credential = [IO.File]::ReadAllText($bootstrap)
  Assert-True (-not [string]::IsNullOrWhiteSpace($credential)) 'bootstrap credential file is nonempty (content not logged)'
  $credential = $null
  $acl = Get-Acl -LiteralPath $bootstrap -ErrorAction Stop
  Assert-True ($acl.AreAccessRulesProtected) 'bootstrap credential ACL does not inherit public access'
  Assert-True (Test-AclEssentials $bootstrap -Sensitive) 'bootstrap credential ACL grants only trusted service/system/administrator access'
  Assert-True (-not (Test-AclHasPublicRead $acl)) 'bootstrap credential is not readable by Users/Authenticated Users/Everyone'
}
function Assert-UnknownState([string]$TargetFile, [string]$DataFile, [string]$SitesPath) {
  Assert-True ([IO.File]::ReadAllText($TargetFile) -ceq 'unknown-target-state') 'unknown target file survived installer operations'
  Assert-True ([IO.File]::ReadAllText($DataFile) -ceq 'unknown-data-state') 'unknown data file survived installer operations'
  Assert-True ((Get-RawHash $SitesPath) -ceq $SitesHash) 'isolated generated Sites state survived installer operations'
}
function Set-ListenerModes([string]$ConfigPath, [bool]$HttpEnabled, [bool]$SocksEnabled) {
  $config = Get-Config $ConfigPath
  $config | Add-Member -NotePropertyName 'httpEnabled' -NotePropertyValue $HttpEnabled -Force
  $config | Add-Member -NotePropertyName 'socksEnabled' -NotePropertyValue $SocksEnabled -Force
  [IO.File]::WriteAllText($ConfigPath, (($config | ConvertTo-Json -Depth 8) + "`r`n"), (New-Object Text.UTF8Encoding($false)))
}
function Assert-FirewallState([bool]$HttpEnabled, [bool]$SocksEnabled) {
  $config = Get-Config (Join-Path $TargetDir 'panel.config.json')
  Assert-True ($config.httpEnabled -eq $HttpEnabled -and $config.socksEnabled -eq $SocksEnabled) 'configured listener enable flags were preserved'
  $marker = Read-OwnershipMarker $TargetDir (Split-Path -Parent ([string]$config.dataDir))
  $expectedKinds = @()
  if ($HttpEnabled) { $expectedKinds += 'HTTP' }
  if ($SocksEnabled) { $expectedKinds += 'SOCKS5' }
  $actualKinds = @($marker.firewallRules | ForEach-Object { [string]$_.kind } | Sort-Object)
  Assert-Same (($actualKinds -join ',')) ((@($expectedKinds | Sort-Object) -join ',')) 'firewall marker contains exactly the enabled configured proxy listeners'
  $expectedNames = @($marker.firewallRules | ForEach-Object { [string]$_.name } | Sort-Object)
  $actualRules = @(Get-OwnedFirewallRules $marker)
  $actualNames = @($actualRules | ForEach-Object { [string]$_.DisplayName } | Sort-Object)
  Assert-True ($actualRules.Count -eq $expectedNames.Count) 'all owned engine firewall rules have the exact expected count'
  Assert-Same (($actualNames -join ',')) (($expectedNames -join ',')) 'all owned engine firewall rules exactly match the enabled listener set'
  $engineExe = Join-Path $TargetDir 'atproxy-engine.exe'
  foreach ($owned in @($marker.firewallRules)) {
    $matches = @($actualRules | Where-Object { $_.DisplayName -eq ([string]$owned.name) })
    Assert-True ($matches.Count -eq 1) "enabled-listener firewall rule is unique: $($owned.name)"
    Assert-True (Test-FirewallRuleOwnership $matches[0] ([string]$owned.name) ([int]$owned.port) $engineExe ([string]$marker.firewallProfile)) "firewall rule matches enabled listener $($owned.kind)"
  }
  $engineState = Get-Content -LiteralPath (Join-Path (Split-Path -Parent ([string]$config.dataDir)) 'engine.config.json') -Raw -Encoding UTF8 | ConvertFrom-Json
  Assert-True ($engineState.listeners.http.enabled -eq $HttpEnabled -and $engineState.listeners.socks.enabled -eq $SocksEnabled) 'engine config mirrors enabled listener flags'
  Assert-True ((Get-ListenPort ([string]$engineState.listeners.http.listen) 0) -eq (Get-ListenPort ([string]$config.httpListen) 0)) 'engine HTTP listener port matches panel config'
  Assert-True ((Get-ListenPort ([string]$engineState.listeners.socks.listen) 0) -eq (Get-ListenPort ([string]$config.socksListen) 0)) 'engine SOCKS listener port matches panel config'
  $inboundAllow = @(Get-NetFirewallRule -Direction Inbound -Action Allow -ErrorAction Stop)
  $nodeExe = ConvertTo-CanonicalPath (Join-Path $TargetDir 'node.exe')
  $panelPort = [int]$config.port
  $panelRules = New-Object 'System.Collections.Generic.List[object]'
  foreach ($candidate in $inboundAllow) {
    $portFilter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $candidate -ErrorAction Stop
    $applicationFilter = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $candidate -ErrorAction Stop
    $program = [string]$applicationFilter.Program
    $targetsNode = $program -and $program.Equals($nodeExe, [StringComparison]::OrdinalIgnoreCase)
    $targetsNamedPanelPort = [string]$portFilter.LocalPort -eq [string]$panelPort -and
      ([string]$candidate.DisplayName).StartsWith('ATProxy', [StringComparison]::OrdinalIgnoreCase)
    if ($targetsNode -or $targetsNamedPanelPort) { $panelRules.Add($candidate) }
  }
  Assert-True ($panelRules.Count -eq 0) 'no inbound panel firewall rule targets the exact panel program or an ATProxy-named panel port'
  $runtime = Get-RuntimeSnapshot $config
  Assert-True ($runtime.HttpListening -eq $HttpEnabled -and $runtime.SocksListening -eq $SocksEnabled) 'running engine listeners match enabled config'
  Assert-True ($runtime.PanelListening -and $runtime.AdminListening) 'panel and loopback engine admin remain running'
  return $runtime
}
function Stop-TestOwnedProcesses {
  $nodeExe = Join-Path $TargetDir 'node.exe'
  $serverPath = Join-Path $TargetDir 'server.js'
  $engineExe = Join-Path $TargetDir 'atproxy-engine.exe'
  foreach ($process in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
    if (-not ((Test-OwnedPanelProcess $process $nodeExe $serverPath) -or (Test-OwnedEngineProcess $process $engineExe))) { continue }
    $current = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$process.ProcessId)" -ErrorAction SilentlyContinue
    if ($current -and ((Test-OwnedPanelProcess $current $nodeExe $serverPath) -or (Test-OwnedEngineProcess $current $engineExe))) {
      Stop-Process -Id ([int]$current.ProcessId) -Force -ErrorAction SilentlyContinue
    }
  }
}

$installerPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'install.ps1'
. $installerPath -DefinitionsOnly
$SetupPath = [IO.Path]::GetFullPath($SetupPath)
$PortableZip = [IO.Path]::GetFullPath($PortableZip)
$TargetDir = [IO.Path]::GetFullPath((Join-Path $env:ProgramFiles 'ATProxy'))
$DefaultDataDir = [IO.Path]::GetFullPath((Join-Path $env:ProgramData 'ATProxy'))
$TestId = [Guid]::NewGuid().ToString('N')
$CustomDataDir = Join-Path $env:ProgramData ("ATProxy-keepdata-$TestId")
$TestRoot = Join-Path $env:TEMP ("ATProxy-lifecycle-$TestId")
$PortableRoot = Join-Path $TestRoot 'portable'
$ExportPath = Join-Path $TestRoot 'default-export.zip'
$SqliteScript = Join-Path $TestRoot 'sqlite-state.js'
$cleanupRoots = New-Object 'System.Collections.Generic.List[string]'

Assert-True (Test-Path -LiteralPath $SetupPath -PathType Leaf) 'IExpress setup artifact exists'
Assert-True (Test-Path -LiteralPath $PortableZip -PathType Leaf) 'portable ZIP artifact exists'
$admin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Assert-True $admin 'lifecycle VM agent is elevated'
Assert-True (-not (Test-Path -LiteralPath $TargetDir)) 'disposable-VM precondition: default ATProxy target is absent'
Assert-True (-not (Test-Path -LiteralPath $DefaultDataDir)) 'disposable-VM precondition: default ATProxy data is absent'
Assert-True (-not (Test-Path -LiteralPath $CustomDataDir)) 'custom KeepData path is absent'
Assert-True (-not (Test-Path Env:ATP_INSTALL_TEST_FAIL_AFTER)) 'failure injection environment variable is initially clear'
[void]$cleanupRoots.Add($TargetDir)
[void]$cleanupRoots.Add($DefaultDataDir)
[void]$cleanupRoots.Add($CustomDataDir)
[void][IO.Directory]::CreateDirectory($TestRoot)
[void]$cleanupRoots.Add($TestRoot)

try {
  # Setup output can contain a one-time bootstrap credential; keep transient
  # capture files and extracted payloads inaccessible to untrusted local users.
  Set-SensitiveAcl $TestRoot
$sqliteSource = @'
'use strict';
const { DatabaseSync } = require('node:sqlite');
const dbPath = process.argv[2];
const mode = process.argv[3];
const name = process.argv[4];
const file = process.argv[5] || '';
const db = new DatabaseSync(dbPath);
db.exec('PRAGMA busy_timeout = 10000');
function count(table) {
  return Number(db.prepare('SELECT COUNT(*) AS c FROM ' + table).get().c);
}
function snapshot() {
  const list = db.prepare('SELECT id, name, file FROM lists WHERE name = ? COLLATE NOCASE').get(name);
  const domains = list ? db.prepare('SELECT normalized FROM entries WHERE list_id = ? ORDER BY normalized').all(Number(list.id)).map((row) => row.normalized) : [];
  return {
    lists: count('lists'), entries: count('entries'), accounts: count('accounts'), settings: count('settings'),
    sentinel: list ? { id: Number(list.id), name: list.name, file: list.file, domains } : null
  };
}
try {
  if (mode === 'seed') {
    const stamp = new Date().toISOString();
    db.exec('BEGIN IMMEDIATE');
    let list = db.prepare('SELECT id FROM lists WHERE name = ? COLLATE NOCASE').get(name);
    if (!list) {
      const info = db.prepare('INSERT INTO lists (name, file, created_at, updated_at) VALUES (?, ?, ?, ?)').run(name, file, stamp, stamp);
      list = { id: Number(info.lastInsertRowid) };
    }
    const insert = db.prepare('INSERT OR IGNORE INTO entries (list_id, value, normalized, kind, created_at) VALUES (?, ?, ?, ?, ?)');
    for (const domain of ['ci-rollback-one.invalid', 'ci-rollback-two.invalid', 'ci-rollback-three.invalid']) {
      insert.run(Number(list.id), domain, domain, 'domain', stamp);
    }
    db.exec('COMMIT');
  } else if (mode !== 'snapshot') {
    throw new Error('Unsupported SQLite helper mode.');
  }
  process.stdout.write(JSON.stringify(snapshot()));
} finally {
  db.close();
}
'@
[IO.File]::WriteAllText($SqliteScript, $sqliteSource, (New-Object Text.UTF8Encoding($false)))
Expand-Archive -LiteralPath $PortableZip -DestinationPath $PortableRoot -Force -ErrorAction Stop
$SqliteNode = Join-Path $PortableRoot 'node.exe'
Assert-True (Test-Path -LiteralPath $SqliteNode -PathType Leaf) 'portable ZIP contains the real bundled Node runtime'

$unknownTargetName = '.ci-lifecycle-unknown-' + $TestId + '.txt'
$unknownTargetPath = Join-Path $TargetDir $unknownTargetName
$unknownDataName = 'ci-lifecycle-unknown-' + $TestId + '.txt'
$unknownDataPath = Join-Path $DefaultDataDir $unknownDataName
$sentinelName = 'CI lifecycle ' + $TestId
$sentinelFile = 'ci-lifecycle-' + $TestId + '.txt'

  Invoke-Setup
  Invoke-Verify
  $freshConfig = Get-Config (Join-Path $TargetDir 'panel.config.json')
  Assert-True ($freshConfig.passwordHash -is [string] -and $freshConfig.passwordHash -match '^scrypt\$') 'fresh quiet boot produced a password hash without a login probe'
  Assert-True (-not $freshConfig.PSObject.Properties['password']) 'fresh boot removed the plaintext bootstrap config property'
  Assert-Bootstrap $DefaultDataDir
  $marker = Read-OwnershipMarker $TargetDir $DefaultDataDir
  Assert-Inventory $marker $TargetDir $unknownTargetName
  Assert-FirewallState $freshConfig.httpEnabled $freshConfig.socksEnabled | Out-Null

  [IO.File]::WriteAllText($unknownTargetPath, 'unknown-target-state', (New-Object Text.UTF8Encoding($false)))
  [IO.File]::WriteAllText($unknownDataPath, 'unknown-data-state', (New-Object Text.UTF8Encoding($false)))
  $isolated = Initialize-IsolatedState $DefaultDataDir $sentinelName $sentinelFile
  $SitesHash = Get-RawHash $isolated.SitesPath
  Assert-True ($null -ne $isolated.Snapshot.sentinel -and $isolated.Snapshot.sentinel.domains.Count -eq 3) 'isolated SQLite list and three entry rows were created'
  $marker = Read-OwnershipMarker $TargetDir $DefaultDataDir
  Assert-Inventory $marker $TargetDir $unknownTargetName

  $beforeUpgrade = Get-ConfigFingerprint (Join-Path $TargetDir 'panel.config.json')
  $runtimeBeforeUpgrade = Get-RuntimeSnapshot $freshConfig
  Invoke-Setup
  Wait-ForRuntime $runtimeBeforeUpgrade | Out-Null
  Invoke-Verify
  $afterUpgrade = Get-ConfigFingerprint (Join-Path $TargetDir 'panel.config.json')
  Assert-Same $afterUpgrade.StateHash $beforeUpgrade.StateHash 'stateful upgrade preserved noncredential config state'
  Assert-Same $afterUpgrade.PasswordHash $beforeUpgrade.PasswordHash 'stateful upgrade preserved the password hash (not logged)'
  Assert-Same (Get-DatabaseJson $isolated.DatabasePath $sentinelName) $isolated.Snapshot 'stateful upgrade preserved SQLite counts and sentinel list/rows'
  Assert-UnknownState $unknownTargetPath $unknownDataPath $isolated.SitesPath
  $marker = Read-OwnershipMarker $TargetDir $DefaultDataDir
  Assert-Inventory $marker $TargetDir $unknownTargetName
  Assert-FirewallState $freshConfig.httpEnabled $freshConfig.socksEnabled | Out-Null

  foreach ($mode in @(
    @{ Http = $false; Socks = $false },
    @{ Http = $false; Socks = $true },
    @{ Http = $true; Socks = $false },
    @{ Http = $true; Socks = $true }
  )) {
    Set-ListenerModes (Join-Path $TargetDir 'panel.config.json') $mode.Http $mode.Socks
    Invoke-Setup
    Invoke-Verify
    Assert-FirewallState $mode.Http $mode.Socks | Out-Null
    Assert-Inventory (Read-OwnershipMarker $TargetDir $DefaultDataDir) $TargetDir $unknownTargetName
    Assert-UnknownState $unknownTargetPath $unknownDataPath $isolated.SitesPath
  }

  $baselineConfigPath = Join-Path $TargetDir 'panel.config.json'
  $baselineMarkerPath = Join-Path $TargetDir '.atproxy-owner.json'
  $baselineConfig = Get-ConfigFingerprint $baselineConfigPath
  $baselineConfigObject = Get-Config $baselineConfigPath
  $baselineMarkerHash = Get-RawHash $baselineMarkerPath
  $baselineDatabase = Get-DatabaseJson $isolated.DatabasePath $sentinelName
  $baselineMarker = Read-OwnershipMarker $TargetDir $DefaultDataDir
  $baselineTask = Get-TaskSnapshot ([string]$baselineMarker.taskName)
  $baselineFirewall = Get-FirewallSnapshot $baselineMarker
  $baselineRuntime = Get-RuntimeSnapshot $baselineConfigObject

  foreach ($stage in @('copy', 'task', 'start', 'verify')) {
    $env:ATP_INSTALL_TEST_FAIL_AFTER = $stage
    try { Invoke-Setup -ExpectFailure }
    finally { Remove-Item Env:ATP_INSTALL_TEST_FAIL_AFTER -ErrorAction SilentlyContinue }
    Wait-ForRuntime $baselineRuntime | Out-Null
    $restoredConfig = Get-ConfigFingerprint $baselineConfigPath
    Assert-Same $restoredConfig.RawHash $baselineConfig.RawHash "rollback after $stage restored the exact config bytes"
    Assert-Same $restoredConfig.PasswordHash $baselineConfig.PasswordHash "rollback after $stage preserved the password hash"
    Assert-Same (Get-RawHash $baselineMarkerPath) $baselineMarkerHash "rollback after $stage restored the exact ownership marker"
    Assert-Same (Get-DatabaseJson $isolated.DatabasePath $sentinelName) $baselineDatabase "rollback after $stage preserved SQLite counts and sentinel rows"
    Assert-Same (Get-TaskSnapshot ([string]$baselineMarker.taskName)) $baselineTask "rollback after $stage restored the startup task"
    Assert-Same (Get-FirewallSnapshot $baselineMarker) $baselineFirewall "rollback after $stage restored firewall rules"
    Assert-FirewallState $baselineConfigObject.httpEnabled $baselineConfigObject.socksEnabled | Out-Null
    Assert-Same ((Get-RuntimeSnapshot $baselineConfigObject | ConvertTo-Json -Compress)) ($baselineRuntime | ConvertTo-Json -Compress) "rollback after $stage restored running state"
    Invoke-Verify
    Assert-UnknownState $unknownTargetPath $unknownDataPath $isolated.SitesPath
  }

  Invoke-Uninstall -ExportPath $ExportPath
  Assert-True (Test-Path -LiteralPath $ExportPath -PathType Leaf) 'default uninstall created the requested data export'
  Assert-Same (Get-DatabaseJson $isolated.DatabasePath $sentinelName) $baselineDatabase 'default data-preserving uninstall kept SQLite counts and sentinel rows'
  Assert-UnknownState $unknownTargetPath $unknownDataPath $isolated.SitesPath
  Assert-True (-not (Test-Path -LiteralPath (Join-Path $TargetDir 'server.js') -PathType Leaf)) 'uninstall removed owned application files'
  Assert-True (-not (Test-Path -LiteralPath $baselineMarkerPath -PathType Leaf)) 'uninstall removed the ownership marker'
  Assert-True (-not (Test-Path -LiteralPath $baselineConfigPath -PathType Leaf)) 'uninstall removed the owned panel config'
  Assert-True (@(Get-ChildItem -LiteralPath $TargetDir -Force -ErrorAction SilentlyContinue).Count -eq 1) 'uninstall preserved only the unknown target file'
  Assert-TaskAbsent ([string]$baselineMarker.taskName)
  Assert-FirewallAbsent $baselineMarker
  Assert-NoOwnedRuntime $baselineConfigObject
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $exportZip = [IO.Compression.ZipFile]::OpenRead($ExportPath)
  try {
    $entryNames = @($exportZip.Entries | ForEach-Object { $_.FullName })
    Assert-True ($entryNames -contains 'panel.config.json') 'default export contains the panel config'
    Assert-True ($entryNames -contains 'data/atproxy.db') 'default export contains the SQLite database'
    Assert-True ($entryNames -contains $unknownDataName) 'default export contains unknown preserved data'
  } finally { $exportZip.Dispose() }

  Remove-Item -LiteralPath $unknownTargetPath -Force
  Assert-True (@(Get-ChildItem -LiteralPath $TargetDir -Force -ErrorAction SilentlyContinue).Count -eq 0) 'only the test-owned unknown target file remained before portable setup'
  Remove-Item -LiteralPath $TargetDir -Force

  $portableRunId = [Guid]::NewGuid().ToString('N')
  $portableStdout = Join-Path $TestRoot "portable-$portableRunId.out.log"
  $portableStderr = Join-Path $TestRoot "portable-$portableRunId.err.log"
  # Invoke batch files through cmd.exe so redirected output works under Windows
  # PowerShell 5.1; quoting keeps the Program Files target path intact.
  $portableArguments = '/d /s /c ""' + (Join-Path $PortableRoot 'install.cmd') + '" -Quiet -TargetDir "' + $TargetDir + '" -DataDir "' + $CustomDataDir + '" -NoShortcut"'
  try {
    $portableInstall = Start-Process -FilePath $env:ComSpec -ArgumentList $portableArguments -Wait -PassThru -NoNewWindow -RedirectStandardOutput $portableStdout -RedirectStandardError $portableStderr -ErrorAction Stop
    Assert-True ($portableInstall.HasExited -and $portableInstall.ExitCode -eq 0) "portable custom-DataDir install returned exit code $($portableInstall.ExitCode)"
  } finally {
    Remove-Item -LiteralPath $portableStdout, $portableStderr -Force -ErrorAction SilentlyContinue
  }
  Invoke-Verify $CustomDataDir
  Assert-Bootstrap $CustomDataDir
  $customUnknownTarget = Join-Path $TargetDir $unknownTargetName
  $customUnknownData = Join-Path $CustomDataDir $unknownDataName
  [IO.File]::WriteAllText($customUnknownTarget, 'unknown-target-state', (New-Object Text.UTF8Encoding($false)))
  [IO.File]::WriteAllText($customUnknownData, 'unknown-data-state', (New-Object Text.UTF8Encoding($false)))
  $customSentinelName = 'CI KeepData ' + $TestId
  $customSentinelFile = 'ci-keepdata-' + $TestId + '.txt'
  $customState = Initialize-IsolatedState $CustomDataDir $customSentinelName $customSentinelFile
  $SitesHash = Get-RawHash $customState.SitesPath
  $customConfigPath = Join-Path $TargetDir 'panel.config.json'
  $customConfigObject = Get-Config $customConfigPath
  $customMarker = Read-OwnershipMarker $TargetDir $CustomDataDir
  Assert-Inventory $customMarker $TargetDir $unknownTargetName
  Invoke-Uninstall -DataDir $CustomDataDir -KeepData
  Assert-Same (Get-DatabaseJson $customState.DatabasePath $customSentinelName) $customState.Snapshot 'KeepData uninstall preserved SQLite counts and sentinel rows'
  Assert-UnknownState $customUnknownTarget $customUnknownData $customState.SitesPath
  Assert-True (-not (Test-Path -LiteralPath $customConfigPath -PathType Leaf)) 'KeepData uninstall removed the owned panel config'
  Assert-True (-not (Test-Path -LiteralPath (Join-Path $TargetDir '.atproxy-owner.json') -PathType Leaf)) 'KeepData uninstall removed the ownership marker'
  Assert-TaskAbsent ([string]$customMarker.taskName)
  Assert-FirewallAbsent $customMarker
  Assert-NoOwnedRuntime $customConfigObject

  Write-Host "PASS: $script:Checked disposable-VM lifecycle assertions (quiet bootstrap/ACL, stateful upgrade, enabled-listener firewall, four rollback stages, export, and KeepData)." -ForegroundColor Green
} finally {
  Remove-Item Env:ATP_INSTALL_TEST_FAIL_AFTER -ErrorAction SilentlyContinue
  if (Test-Path -LiteralPath (Join-Path $TargetDir '.atproxy-owner.json') -PathType Leaf) {
    try {
      $cleanupProcess = Start-Process -FilePath (Join-Path $TargetDir 'uninstall.cmd') -ArgumentList '-Quiet -KeepData' -Wait -PassThru -NoNewWindow -ErrorAction Stop
      if ($cleanupProcess.ExitCode -ne 0) { Write-Warning "Lifecycle cleanup uninstall failed: $($cleanupProcess.ExitCode)" }
    } catch { Write-Warning "Lifecycle cleanup uninstall failed: $($_.Exception.Message)" }
  }
  Stop-TestOwnedProcesses
  if (Test-Path -LiteralPath (Join-Path $TargetDir '.atproxy-owner.json') -PathType Leaf) {
    try {
      $cleanupMarker = Read-OwnershipMarker $TargetDir
      if ($cleanupMarker.taskName) { Remove-OwnedTask ([string]$cleanupMarker.taskName) $TargetDir ([string]$cleanupMarker.installId) }
      Remove-OwnedFirewallRules $cleanupMarker.firewallRules (Join-Path $TargetDir 'atproxy-engine.exe')
      Remove-Shortcut (Join-Path ([Environment]::GetFolderPath('Programs')) ([string]$cleanupMarker.shortcutName)) ([string]$cleanupMarker.shortcutUrl)
    } catch { Write-Warning "Lifecycle ownership cleanup failed: $($_.Exception.Message)" }
  }
  foreach ($root in @($cleanupRoots | Sort-Object -Unique)) {
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
  }
}

exit 0
