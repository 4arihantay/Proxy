#Requires -Version 5.1
<#
  Fail-closed post-install verification. This script never repairs an install.
#>
[CmdletBinding()]
param(
  [string]$TargetDir = "$env:ProgramFiles\ATProxy",
  [string]$DataDir = '',
  [int]$Port = 0,
  [string]$TaskName = '',
  [string]$RulePrefix = '',
  [switch]$SkipHttp,
  [switch]$SkipTask,
  [switch]$SkipFirewall,
  [switch]$SkipPorts,
  [switch]$Quiet,
  [switch]$Release
)

$ErrorActionPreference = 'Stop'
$installerPath = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'install.ps1'))
$manifestPath = [IO.Path]::GetFullPath((Join-Path $TargetDir 'payload-manifest.json'))

function Assert-InstallerManifest([string]$InstallerPath, [string]$ManifestPath) {
  foreach ($path in @($InstallerPath, $ManifestPath)) {
    $root = [IO.Path]::GetPathRoot($path)
    if (-not $root -or $root -notmatch '^[A-Za-z]:[\\/]$' -or $path -match '^(?:\\\\|//)') {
      throw "Installer authentication requires a canonical local drive path: $path"
    }
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Installer authentication file is missing: $path" }
    $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Installer authentication refuses a reparse point: $path" }
  }
  try {
    $manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
  } catch { throw "Installer authentication manifest is not valid JSON: $($_.Exception.Message)" }
  if ($null -eq $manifest -or -not ($manifest -is [PSCustomObject]) -or
      ($manifest.schemaVersion -isnot [int] -and $manifest.schemaVersion -isnot [long]) -or [int]$manifest.schemaVersion -ne 1 -or
      $manifest.name -isnot [string] -or $manifest.name -ne 'ATProxy' -or
      $manifest.files -isnot [Array] -or @($manifest.files).Count -eq 0) {
    throw 'Installer authentication manifest has an unsupported schema or file inventory.'
  }
  $entries = @($manifest.files | Where-Object { $null -ne $_ -and $_.path -is [string] -and $_.path -ieq 'install.ps1' })
  if ($entries.Count -ne 1) { throw 'Installer authentication requires exactly one install.ps1 manifest entry.' }
  $entry = $entries[0]
  if ($entry.sha256 -isnot [string] -or $entry.sha256 -notmatch '^[0-9a-fA-F]{64}$' -or
      ($entry.size -isnot [int] -and $entry.size -isnot [long]) -or [long]$entry.size -lt 0) {
    throw 'Installer authentication manifest entry has an invalid hash or size.'
  }
  $item = Get-Item -LiteralPath $InstallerPath -Force -ErrorAction Stop
  if ($item.Length -ne [long]$entry.size) { throw 'Installer authentication size mismatch: install.ps1' }
  $actualHash = (Get-FileHash -LiteralPath $InstallerPath -Algorithm SHA256).Hash
  if ($actualHash -ine ([string]$entry.sha256)) { throw 'Installer authentication checksum mismatch: install.ps1' }
}

# Do not execute installer code until its exact bytes are bound to the target
# manifest using only PowerShell's built-in JSON and SHA-256 functionality.
Assert-InstallerManifest $installerPath $manifestPath
. $installerPath -DefinitionsOnly -TargetDir $TargetDir -DataDir $DataDir -Port $Port -TaskName $TaskName -RulePrefix $RulePrefix -Quiet:$Quiet
$script:Failures = 0
$script:Checks = 0

function Report($ok, $message) {
  $script:Checks++
  if ($ok) {
    if (-not $Quiet) { Write-Host "  [ok] $message" -ForegroundColor Green }
  } else {
    $script:Failures++
    Write-Host "  [!!] $message" -ForegroundColor Red
  }
}

function Info($message) { if (-not $Quiet) { Write-Host "  [--] $message" -ForegroundColor DarkGray } }

function Get-ManagementBindHost([string]$Bind, [string]$Default = '127.0.0.1') {
  if ([string]::IsNullOrWhiteSpace($Bind)) { return $Default }
  return $Bind.Trim().Trim('[', ']')
}

function Test-ListenerAddress([string]$Actual, [string]$Expected) {
  if ([string]::IsNullOrWhiteSpace($Expected)) { return $false }
  $expectedAddresses = @()
  $expectedLiteral = $null
  if ([Net.IPAddress]::TryParse($Expected.Trim(), [ref]$expectedLiteral)) {
    $expectedAddresses = @($expectedLiteral)
  } else {
    try { $expectedAddresses = @([Net.Dns]::GetHostAddresses($Expected)) } catch { }
  }
  $actualAddress = $null
  if ([Net.IPAddress]::TryParse($Actual, [ref]$actualAddress)) {
    $actualIsWildcard = $actualAddress.Equals([Net.IPAddress]::Any) -or $actualAddress.Equals([Net.IPAddress]::IPv6Any)
    foreach ($expectedAddress in @($expectedAddresses)) {
      if ($actualAddress.Equals($expectedAddress)) { return $true }
      if ($actualIsWildcard -and ($expectedAddress.Equals([Net.IPAddress]::Any) -or $expectedAddress.Equals([Net.IPAddress]::IPv6Any))) { return $true }
      if ($actualAddress.IsIPv4MappedToIPv6 -and $actualAddress.MapToIPv4().Equals($expectedAddress)) { return $true }
    }
  }
  return $false
}

function Test-FirewallPortIncludes($Rule, [int]$Port) {
  $filter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $Rule -ErrorAction Stop
  if (-not $filter) { throw 'Firewall port filter could not be inspected.' }
  if ($filter.Protocol -ne 'TCP') { return $false }
  foreach ($token in @($filter.LocalPort | ForEach-Object { [string]$_ })) {
    foreach ($part in ($token -split ',')) {
      $value = $part.Trim()
      if ($value -eq 'Any') { return $true }
      if ($value -match '^(\d+)-(\d+)$' -and [int]$Matches[1] -le $Port -and $Port -le [int]$Matches[2]) { return $true }
      $candidate = 0
      if ([int]::TryParse($value, [ref]$candidate) -and $candidate -eq $Port) { return $true }
    }
  }
  return $false
}

function Get-HttpStatus([string]$Uri) {
  try {
    $response = Invoke-WebRequest -Uri $Uri -UseBasicParsing -TimeoutSec 4
    return [int]$response.StatusCode
  } catch {
    if ($_.Exception.Response) { return [int]$_.Exception.Response.StatusCode }
    return -1
  }
}

function Test-HttpsTimestamp($Signature, [string]$Url) {
  if ($Url -ine 'https://timestamp.digicert.com') { return $false }
  $timestampCertificate = $Signature.TimeStamperCertificate
  if ($null -eq $timestampCertificate) { return $false }
  foreach ($extension in @($timestampCertificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' })) {
    if ($extension -isnot [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) { continue }
    foreach ($usage in $extension.EnhancedKeyUsages) {
      if ($usage.Value -eq '1.3.6.1.5.5.7.3.8') { return $true }
    }
  }
  return $false
}

if (-not $Quiet) {
  Write-Host ''
  Write-Host '  Verifying the ATProxy installation' -ForegroundColor White
  Write-Host '  --------------------------------------' -ForegroundColor DarkGray
}

try { $TargetDir = Assert-SafeStatePath $TargetDir 'target' } catch { Report $false $_.Exception.Message; exit 1 }
$marker = $null
try { $marker = Read-OwnershipMarker $TargetDir $DataDir; Report $true 'ATProxy ownership marker and canonical paths' } catch { Report $false $_.Exception.Message }
if ($null -eq $marker) { exit 1 }
$DataDir = Assert-SafeStatePath ([string]$marker.dataDir) 'data'
if (-not $TaskName) { $TaskName = [string]$marker.taskName }
if (-not $RulePrefix) { $RulePrefix = [string]$marker.rulePrefix }
$nodeExe = Join-Path $TargetDir 'node.exe'
$engineExe = Join-Path $TargetDir 'atproxy-engine.exe'
$serverPath = Join-Path $TargetDir 'server.js'
$configPath = Join-Path $TargetDir 'panel.config.json'
$runtimeConfigPath = Join-Path $DataDir 'data\panel.config.json'
$manifestPath = Join-Path $TargetDir 'payload-manifest.json'

# ------------------------------------------------------------------ files and integrity
$required = @(
  'server.js', 'package.json', 'index.html', 'app.js', 'styles.css',
  'atproxy-engine.exe', 'node.exe', 'manifest.webmanifest', 'sw.js', 'icon.svg',
  'icon-192.png', 'icon-512.png', 'install.ps1', 'install.cmd', 'uninstall.ps1',
  'uninstall.cmd', 'verify.ps1', 'atproxy-db.js', 'atproxy-normalize.js', 'atproxy-engine.js',
  'Block.txt', 'Generate-ProxyPac.ps1', 'proxy.pac'
)
foreach ($relative in $required) { Report (Test-Path -LiteralPath (ConvertTo-FileSystemPath (Join-Path $TargetDir $relative)) -PathType Leaf) "file $relative" }
foreach ($module in @('db', 'normalize', 'engine')) {
  $present = (Test-Path -LiteralPath (ConvertTo-FileSystemPath (Join-Path $TargetDir ('lib\' + $module + '.js')))) -or
             (Test-Path -LiteralPath (ConvertTo-FileSystemPath (Join-Path $TargetDir ('atproxy-' + $module + '.js'))))
  Report $present "module $module.js"
}
$manifest = $null
try {
  $manifest = Assert-PayloadManifest $manifestPath $TargetDir $required
  Report $true "integrity manifest ($(@($manifest.files).Count) files, canonical paths, sizes, SHA-256)"
} catch { Report $false "integrity manifest failed closed: $($_.Exception.Message)" }
try {
  $inventory = @(Get-OwnedFileInventory $marker $TargetDir)
  if ($marker.PSObject.Properties['ownedFiles']) {
    Report ($marker.ownedFiles -is [Array] -and @($marker.ownedFiles).Count -gt 0 -and @($marker.ownedFiles).Count -le 10000) 'ownership marker records a nonempty bounded owned-file inventory'
  } else {
    Report ($inventory.Count -gt 0) 'legacy marker safely derives a nonempty inventory from the verified manifest'
  }
  $requiredInventory = @(Get-VerifiedPackageInventory $TargetDir $manifest)
  $seenInventory = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  foreach ($relative in $inventory) { [void]$seenInventory.Add([string]$relative) }
  $missingOwned = @($requiredInventory | Where-Object { -not $seenInventory.Contains([string]$_) })
  Report ($missingOwned.Count -eq 0) 'owned-file inventory covers every verified manifest/package file'
  foreach ($relative in $inventory) {
    $ownedPath = Get-OwnedFilePath $TargetDir ([string]$relative)
    Report (-not (Test-Path -LiteralPath (ConvertTo-FileSystemPath $ownedPath) -PathType Container)) "owned path is a file or absent, never a directory: $relative"
  }
} catch { Report $false "owned-file inventory failed closed: $($_.Exception.Message)" }

# ------------------------------------------------------------------ runtime
try {
  $nodeVersion = Get-NodeVersion $nodeExe
  Report $true "bundled Node.js $($nodeVersion.Text) (>= 22.13)"
} catch { Report $false $_.Exception.Message }
if (Test-Path -LiteralPath $nodeExe) {
  $sqlite = (& $nodeExe --no-warnings -e "require('node:sqlite');process.stdout.write('ok')" 2>&1 | Out-String).Trim()
  Report ($LASTEXITCODE -eq 0 -and $sqlite -eq 'ok') 'node:sqlite loads'
}

# ------------------------------------------------------------------ release signatures
$releaseMode = $Release -or ($null -ne $manifest -and $manifest.mode -eq 'release')
if ($releaseMode) {
  if ($null -eq $manifest -or $manifest.mode -ne 'release') { Report $false 'release verification requires a release-mode payload manifest' }
  try {
    $metadata = Read-ReleaseMetadata (Join-Path $TargetDir 'release-metadata.ps1')
    Report ($metadata.schemaVersion -eq 1 -and $metadata.product -eq $ProductName -and $metadata.mode -eq 'release' -and
            $metadata.version -eq $manifest.version -and $metadata.thumbprint -match '^[0-9A-Fa-f]{40}$' -and
            $metadata.timestampUrl -ieq 'https://timestamp.digicert.com') 'signed portable release metadata schema/version/signer/trusted HTTPS timestamp'
    Report ($metadata.payloadManifestSha256 -eq (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()) 'release metadata binds the payload manifest'
    Report ($metadata.engineSha256 -eq (Get-FileHash -LiteralPath $engineExe -Algorithm SHA256).Hash.ToLowerInvariant() -and
            $metadata.nodeSha256 -eq (Get-FileHash -LiteralPath $nodeExe -Algorithm SHA256).Hash.ToLowerInvariant() -and
            $metadata.nodeVersion -eq $manifest.node.version) 'release metadata binds the engine and trusted Node hash/version'
    foreach ($relative in @('release-metadata.ps1', 'atproxy-engine.exe')) {
      $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $TargetDir $relative)
      $signerMatches = $signature.SignerCertificate -and $signature.SignerCertificate.Thumbprint -eq $metadata.thumbprint
      Report ($signature.Status -eq 'Valid' -and $signerMatches) "valid release signature: $relative"
      Report (Test-HttpsTimestamp $signature ([string]$metadata.timestampUrl)) "valid RFC 3161 HTTPS timestamp countersignature: $relative"
    }
    $nodeSignature = Get-AuthenticodeSignature -LiteralPath $nodeExe
    Report ($nodeSignature.Status -eq 'Valid') 'bundled Node.js has a valid distribution signature'
  } catch { Report $false "release signature verification failed: $($_.Exception.Message)" }
} else {
  Info 'DEVELOPMENT BUILD: Authenticode release signatures are not required.'
}

# ------------------------------------------------------------------ config and state
$appConfig = $null
$config = $null
if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $configPath) -PathType Leaf) {
  try {
    $appConfig = Get-Content -LiteralPath (ConvertTo-FileSystemPath $configPath) -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    Assert-ExistingConfig $appConfig
    Report $true 'application panel.config.json is valid and has a supported schema'
    Report ([bool]$appConfig.passwordHash) 'application panel password hash is configured'
    Report (-not $appConfig.PSObject.Properties['password']) 'application config contains no plaintext panel password'
  } catch { Report $false "application panel.config.json is invalid: $($_.Exception.Message)" }
} else { Report $false 'application panel.config.json is missing' }
if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $runtimeConfigPath) -PathType Leaf) {
  try {
    $config = Get-Content -LiteralPath (ConvertTo-FileSystemPath $runtimeConfigPath) -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    Assert-ExistingConfig $config
    Report $true 'protected runtime panel.config.json is valid and has a supported schema'
  } catch { Report $false "runtime panel.config.json is invalid: $($_.Exception.Message)" }
} else { Report $false 'protected runtime panel.config.json is missing' }
if ($null -ne $config) {
  if (-not $Port) { $Port = [int]$config.port }
  Report ([bool]$config.passwordHash) 'panel password hash is configured'
  Report (-not $config.PSObject.Properties['password']) 'plaintext panel password is absent'
  Report ($config.PSObject.Properties['forcePasswordChange'] -and $config.forcePasswordChange -is [bool]) 'forcePasswordChange is explicitly boolean'
  Report ($config.allowInsecureRemote -eq $false) 'insecure remote management is disabled'
  Report ($config.PSObject.Properties['autoStartEngineOnBoot'] -and $config.autoStartEngineOnBoot -is [bool]) 'autoStartEngineOnBoot is explicitly boolean'
  Report ($config.PSObject.Properties['httpEnabled'] -and $config.httpEnabled -is [bool]) 'httpEnabled is explicitly boolean'
  Report ($config.PSObject.Properties['socksEnabled'] -and $config.socksEnabled -is [bool]) 'socksEnabled is explicitly boolean'
  $loopback = Test-LoopbackBind ([string]$config.bind)
  $tlsReady = $config.tlsCert -and $config.tlsKey -and (Test-Path -LiteralPath (ConvertTo-FileSystemPath ([string]$config.tlsCert)) -PathType Leaf) -and (Test-Path -LiteralPath (ConvertTo-FileSystemPath ([string]$config.tlsKey)) -PathType Leaf)
  Report ($loopback -or [bool]$tlsReady) "management bind '$($config.bind)' is loopback or protected by TLS"
  if (-not $loopback -and -not $tlsReady) { Report $false 'non-loopback management without TLS is forbidden' }
  Report (Test-LoopbackBind (Get-ListenHost ([string]$config.adminListen) '127.0.0.1')) 'engine admin listener remains loopback'
  try {
    $configuredData = Assert-SafeStatePath ([string]$config.dataDir) 'configured data'
    $configuredFilter = Assert-SafeStatePath ([string]$config.filterDir) 'configured filter'
    $configuredEngine = Assert-SafeStatePath ([string]$config.engineConfigPath) 'configured engine config'
    Report ($configuredData.Equals((Join-Path $DataDir 'data'), [StringComparison]::OrdinalIgnoreCase)) 'dataDir matches the ownership marker'
    Report ($configuredFilter.Equals((Join-Path $DataDir 'Sites'), [StringComparison]::OrdinalIgnoreCase)) 'filterDir is protected state'
    Report ($configuredEngine.Equals((Join-Path $DataDir 'engine.config.json'), [StringComparison]::OrdinalIgnoreCase)) 'engineConfigPath is protected state'
    Report (Test-Path -LiteralPath $configuredData -PathType Container) 'configured data directory exists'
    Report (Test-Path -LiteralPath $configuredFilter -PathType Container) 'configured filter directory exists'
    Report (Test-Path -LiteralPath (Join-Path $configuredFilter 'Generate-ProxyPac.ps1') -PathType Leaf) 'native PAC generator is seeded'
  } catch { Report $false "state path verification failed: $($_.Exception.Message)" }
}
if (-not $Port) { $Port = 8090 }

# ------------------------------------------------------------------ ACLs
Report (Test-AclEssentials $TargetDir) 'application ACL: Users read/execute only; service and administrators have required access'
$appFiles = if ($null -ne $manifest) { @($manifest.files | ForEach-Object { [string]$_.path }) } else { @('node.exe', 'atproxy-engine.exe', 'server.js') }
foreach ($relative in @($appFiles | Sort-Object -Unique)) { Report (Test-AclEssentials (Join-Path $TargetDir $relative)) "read-only application ACL: $relative" }
if (Test-Path -LiteralPath (Join-Path $TargetDir 'release-metadata.ps1')) { Report (Test-AclEssentials (Join-Path $TargetDir 'release-metadata.ps1')) 'read-only release metadata ACL' }
Report (Test-AclEssentials $configPath -Sensitive -ServiceReadOnly) 'application seed config is restricted and read-only for LocalService'
foreach ($sensitive in @($runtimeConfigPath, (Join-Path $TargetDir $MarkerName), $DataDir, (Join-Path $DataDir 'data'), (Join-Path $DataDir 'Sites'))) {
  Report (Test-Path -LiteralPath (ConvertTo-FileSystemPath $sensitive)) "sensitive state exists: $sensitive"
  Report (Test-AclEssentials $sensitive -Sensitive) "restricted ACL (Administrators/LocalService/SYSTEM): $sensitive"
}
$engineConfig = Join-Path $DataDir 'engine.config.json'
if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $engineConfig)) { Report (Test-AclEssentials $engineConfig -Sensitive) 'restricted engine config ACL' }
$bootstrapCredential = Join-Path $DataDir 'INITIAL-PASSWORD.txt'
if ($config -and $config.password -and -not $config.passwordHash) {
  Report (Test-Path -LiteralPath $bootstrapCredential -PathType Leaf) 'bootstrap credential file exists for plaintext enrollment'
  if (Test-Path -LiteralPath $bootstrapCredential -PathType Leaf) {
    try {
      $credential = (Get-Content -LiteralPath $bootstrapCredential -Raw -Encoding UTF8).TrimEnd([char[]]"`r`n")
      Report ($credential -ceq [string]$config.password) 'bootstrap credential exactly matches plaintext panel enrollment'
    } catch { Report $false "bootstrap credential could not be read: $($_.Exception.Message)" }
  }
}
if (Test-Path -LiteralPath $bootstrapCredential) { Report (Test-AclEssentials $bootstrapCredential -Sensitive) 'restricted bootstrap credential ACL' }
if ($config -and $config.tlsKey -and (Test-Path -LiteralPath ([string]$config.tlsKey))) { Report (Test-AclEssentials ([string]$config.tlsKey) -Sensitive) 'restricted TLS private-key ACL' }
$logs = @()
$logs += @(Get-ChildItem -LiteralPath (ConvertTo-FileSystemPath $TargetDir) -Filter '*.log' -File -ErrorAction SilentlyContinue)
$logs += @(Get-ChildItem -LiteralPath (ConvertTo-FileSystemPath $DataDir) -Filter '*.log' -File -Recurse -ErrorAction SilentlyContinue)
foreach ($log in @($logs | Sort-Object FullName -Unique)) {
  Report (Test-AclEssentials $log.FullName -Sensitive) "restricted log ACL: $($log.FullName)"
}

# ------------------------------------------------------------------ scheduled task
if (-not $SkipTask) {
  if (-not $TaskName) { Report $false 'ownership marker does not define a startup task' }
  else {
    try {
      $taskXml = Get-TaskXml $TaskName
      Report ($null -ne $taskXml) "startup task '$TaskName' exists"
      if ($null -ne $taskXml) {
        Report (Test-TaskOwnership $taskXml $TargetDir ([string]$marker.installId) -and $TaskName -eq ([string]$marker.taskName)) 'task principal is a trusted elevated service account and action/working directory exactly match this install'
        $principals = @($taskXml.GetElementsByTagName('Principal'))
        $runLevel = if ($principals.Count -eq 1) { [string]$principals[0].RunLevel } else { '' }
        Report ($principals.Count -eq 1 -and $principals[0].UserId -eq $SystemSid -and $runLevel -in @('', 'HighestAvailable')) 'actual task SID is S-1-5-18 running with the highest available privilege'
        Report (@($taskXml.GetElementsByTagName('BootTrigger')).Count -eq 1) 'task has the expected boot trigger'
      }
    } catch { Report $false "scheduled task verification failed: $($_.Exception.Message)" }
  }
}

# ------------------------------------------------------------------ firewall
if (-not $SkipFirewall) {
  try {
    $ownedRules = @($marker.firewallRules)
    $expectedProfile = if ($marker.PSObject.Properties['firewallProfile']) { [string]$marker.firewallProfile } else { '' }
    if ($expectedProfile) { Report ($expectedProfile -in @('Any', 'Private', 'Domain', 'Public')) 'ownership marker has a supported firewall profile' }
    if ($null -eq $config) { Report $false 'effective proxy firewall rules cannot be derived without a valid config' }
    else {
      $httpPort = Get-ListenPort ([string]$config.httpListen) 8080
      $socksPort = Get-ListenPort ([string]$config.socksListen) 1080
      $expectedRules = @(Get-ProxyFirewallSpecs $config $RulePrefix $httpPort $socksPort)
      $expectedNames = @($expectedRules | ForEach-Object { "$($_.name)|$($_.kind)|$([int]$_.port)" } | Sort-Object)
      $ownedNames = @($ownedRules | ForEach-Object { "$($_.name)|$($_.kind)|$([int]$_.port)" } | Sort-Object)
      Report (($expectedNames -join "`n") -ceq ($ownedNames -join "`n")) 'marker firewall inventory exactly equals the enabled HTTP/SOCKS configuration'
      $ownedPrefix = [string]$RulePrefix + '-'
      $allNamed = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object {
        ([string]$_.DisplayName).StartsWith($ownedPrefix, [StringComparison]::OrdinalIgnoreCase)
      })
      Report ($allNamed.Count -eq $expectedRules.Count) 'no missing, duplicate, disabled-proxy, or stale proxy firewall rules exist'
      foreach ($expected in $expectedRules) {
        $matches = @(Get-ExactFirewallRules ([string]$expected.name))
        Report ($matches.Count -eq 1) "firewall rule '$($expected.name)' is uniquely present"
        if ($matches.Count -eq 1) {
          Report (Test-FirewallRuleOwnership $matches[0] ([string]$expected.name) ([int]$expected.port) $engineExe $expectedProfile) "firewall properties exactly match inbound TCP/$($expected.port), profile, and the owned engine program"
        }
      }
    }
    $inboundAllow = @(Get-NetFirewallRule -Direction Inbound -Action Allow -ErrorAction Stop)
    $panelNodeExe = ConvertTo-CanonicalPath $nodeExe
    $panelRules = New-Object 'System.Collections.Generic.List[object]'
    foreach ($candidate in $inboundAllow) {
      $applicationFilter = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $candidate -ErrorAction Stop
      $program = [string]$applicationFilter.Program
      $targetsNode = $program -and $program.Equals($panelNodeExe, [StringComparison]::OrdinalIgnoreCase)
      $targetsNamedPanelPort = (Test-FirewallPortIncludes $candidate $Port) -and
        ([string]$candidate.DisplayName).StartsWith('ATProxy', [StringComparison]::OrdinalIgnoreCase)
      if ($targetsNode -or $targetsNamedPanelPort) { $panelRules.Add($candidate) }
    }
    Report ($panelRules.Count -eq 0) 'no inbound panel firewall rule targets the exact panel program or an ATProxy-named panel port'
  } catch { Report $false "firewall verification failed: $($_.Exception.Message)" }
}

# ------------------------------------------------------------------ actual listeners and owners
if (-not $SkipPorts) {
  $expectEngine = $null -ne $config -and $config.autoStartEngineOnBoot -ne $false
  $expectedEnginePorts = New-Object 'System.Collections.Generic.HashSet[int]'
  $expectedEngineHosts = New-Object 'System.Collections.Generic.Dictionary[int,string]'
  if ($expectEngine) {
    $adminPort = Get-ListenPort ([string]$config.adminListen) 18080
    [void]$expectedEnginePorts.Add($adminPort)
    $expectedEngineHosts.Add($adminPort, (Get-ListenHost ([string]$config.adminListen) '127.0.0.1'))
    if ($config.httpEnabled -ne $false) {
      $enginePort = Get-ListenPort ([string]$config.httpListen) 8080
      [void]$expectedEnginePorts.Add($enginePort)
      $expectedEngineHosts.Add($enginePort, (Get-ListenHost ([string]$config.httpListen) '0.0.0.0'))
    }
    if ($config.socksEnabled -ne $false) {
      $enginePort = Get-ListenPort ([string]$config.socksListen) 1080
      [void]$expectedEnginePorts.Add($enginePort)
      $expectedEngineHosts.Add($enginePort, (Get-ListenHost ([string]$config.socksListen) '0.0.0.0'))
    }
  } elseif ($null -ne $config) { Info 'No engine listeners are expected because autoStartEngineOnBoot is false.' }
  try {
    $connections = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)
    $actualEnginePorts = New-Object 'System.Collections.Generic.HashSet[int]'
    $panelConnections = @()
    foreach ($connection in $connections) {
      $process = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$connection.OwningProcess)" -ErrorAction SilentlyContinue
      if (Test-OwnedPanelProcess $process $nodeExe $serverPath) { $panelConnections += $connection }
      elseif (Test-OwnedEngineProcess $process $engineExe) { [void]$actualEnginePorts.Add([int]$connection.LocalPort) }
    }
    # config.bind is a bare host, unlike admin/http/socksListen host:port values.
    # Passing it to Get-ListenHost would call Substring with a negative length.
    $panelBind = if ($config) { Get-ManagementBindHost ([string]$config.bind) } else { '' }
    $panelExact = $panelConnections.Count -gt 0
    foreach ($connection in $panelConnections) {
      if ([int]$connection.LocalPort -ne $Port -or -not (Test-ListenerAddress ([string]$connection.LocalAddress) $panelBind)) { $panelExact = $false }
    }
    $panelPortConnections = @($connections | Where-Object { [int]$_.LocalPort -eq [int]$Port })
    if ($panelPortConnections.Count -eq 0) { $panelExact = $false }
    foreach ($connection in $panelPortConnections) {
      $process = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$connection.OwningProcess)" -ErrorAction SilentlyContinue
      if (-not (Test-OwnedPanelProcess $process $nodeExe $serverPath) -or -not (Test-ListenerAddress ([string]$connection.LocalAddress) $panelBind)) { $panelExact = $false }
    }
    Report $panelExact "panel listeners exactly match bind '$panelBind', port $Port, and the owned Node/server command line"
    $missing = @($expectedEnginePorts | Where-Object { -not $actualEnginePorts.Contains([int]$_) })
    $extra = @($actualEnginePorts | Where-Object { -not $expectedEnginePorts.Contains([int]$_) })
    Report ($missing.Count -eq 0 -and $extra.Count -eq 0) "engine listener set exactly equals admin plus enabled HTTP/SOCKS ports (missing: $($missing -join ','); extra: $($extra -join ','))"
    foreach ($enginePort in @($expectedEnginePorts | Sort-Object)) {
      $ownedConnections = @($connections | Where-Object { [int]$_.LocalPort -eq [int]$enginePort })
      $allOwned = $ownedConnections.Count -gt 0
      foreach ($connection in $ownedConnections) {
        $process = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$connection.OwningProcess)" -ErrorAction SilentlyContinue
        if (-not (Test-OwnedEngineProcess $process $engineExe)) { $allOwned = $false }
      }
      $hostExact = $true
      foreach ($connection in $ownedConnections) {
        if (-not (Test-ListenerAddress ([string]$connection.LocalAddress) ([string]$expectedEngineHosts[[int]$enginePort]))) { $hostExact = $false }
      }
      Report ($allOwned -and $hostExact) "engine listener $enginePort exactly matches bind '$($expectedEngineHosts[[int]$enginePort])' and the installed executable"
    }
  } catch { Report $false "could not inspect exact listener set: $($_.Exception.Message)" }
}

# ------------------------------------------------------------------ HTTP and web exposure
if (-not $SkipHttp -and $Port) {
  $scheme = if ($config.tlsCert -and $config.tlsKey) { 'https' } else { 'http' }
  $hostName = if ($scheme -eq 'https') { 'localhost' } else { '127.0.0.1' }
  $baseUri = "${scheme}://${hostName}:$Port"
  $previousCallback = [Net.ServicePointManager]::ServerCertificateValidationCallback
  if ($scheme -eq 'https') { [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } }
  try {
    $answer = $null
    for ($i = 0; $i -lt 25; $i++) {
      try { $answer = Invoke-RestMethod -Uri "$baseUri/api/ping" -TimeoutSec 2; break } catch { Start-Sleep -Milliseconds 400 }
    }
    if ($null -ne $answer) {
      Report ($answer.ok -eq $true) "panel answers on $baseUri (v$($answer.version))"
      try {
        $page = Invoke-WebRequest -Uri "$baseUri/" -UseBasicParsing -TimeoutSec 3
        Report ($page.Content -match '<title>ATProxy') 'web interface is served'
      } catch { Report $false "web interface was not served: $($_.Exception.Message)" }
      $denied = -1
      try { Invoke-WebRequest -Uri "$baseUri/api/lists" -UseBasicParsing -TimeoutSec 3 | Out-Null } catch { if ($_.Exception.Response) { $denied = [int]$_.Exception.Response.StatusCode } }
      Report ($denied -eq 401) 'unauthenticated API access is refused (401)'
      foreach ($path in @('/panel.config.json', '/payload-manifest.json', '/release-metadata.ps1', '/engine.config.json', '/data/atproxy.db', '/panel.log', '/Block.txt', '/Sites/Block.txt', '/Generate-ProxyPac.ps1')) {
        $status = Get-HttpStatus "$baseUri$path"
        Report ($status -ne 200 -and $status -gt 0) "sensitive/package path is not web-accessible: $path (HTTP $status)"
      }
    } else { Report $false "panel does not answer on port $Port (see $TargetDir\panel.log)" }
  } finally {
    [Net.ServicePointManager]::ServerCertificateValidationCallback = $previousCallback
  }
}

if (-not $Quiet) {
  Write-Host ''
  if ($script:Failures -eq 0) { Write-Host "  Verification passed ($script:Checks checks)." -ForegroundColor Green }
  else { Write-Host "  Verification failed: $script:Failures of $script:Checks checks." -ForegroundColor Red }
  Write-Host ''
}
if ($script:Failures -gt 0) { exit 1 }
exit 0
