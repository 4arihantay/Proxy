#Requires -Version 5.1
<#
  Builds the flat IExpress setup and portable ZIP. panel/package.json is the
  central version source. Release builds are signed and timestamped over HTTPS.
#>
[CmdletBinding()]
param(
  [string]$OutputDir = '',
  [switch]$SkipNode,
  [switch]$SkipGo,
  [switch]$SkipZip,
  [switch]$Release,
  [string]$SignTool = '',
  [string]$Thumbprint = '',
  [string]$NodeSha256 = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$buildDir = Join-Path $PSScriptRoot 'build'
$payload = Join-Path $buildDir 'payload'
$stageDir = Join-Path $buildDir 'dist'
if (-not $OutputDir) { $OutputDir = Join-Path $PSScriptRoot 'dist' }
$OutputDir = [IO.Path]::GetFullPath($OutputDir).TrimEnd('\')
$TimestampUrl = 'https://timestamp.digicert.com'

function Write-Step($message) { Write-Host "  $message" -ForegroundColor Cyan }
function Write-Ok($message) { Write-Host "  [ok] $message" -ForegroundColor Green }
function Write-Warn($message) { Write-Host "  [!] $message" -ForegroundColor Yellow }

$managedArtifactNames = @('ATProxy-Setup.exe', 'ATProxy-Portable.zip', 'SHA256SUMS.txt', 'ATProxy-Portable.release.ps1')
function Clear-ManagedArtifacts([string]$Directory) {
  # Invalidate old checksums first, then attempt every removal even if one
  # fails. Returning/stopping at the first locked file can otherwise leave a
  # mixed old/new artifact set that still looks internally consistent.
  $cleanupError = $null
  foreach ($name in @('SHA256SUMS.txt', 'ATProxy-Setup.exe', 'ATProxy-Portable.zip', 'ATProxy-Portable.release.ps1')) {
    $path = Join-Path $Directory $name
    if (-not (Test-Path -LiteralPath $path)) { continue }
    try { Remove-Item -LiteralPath $path -Force -ErrorAction Stop }
    catch { if ($null -eq $cleanupError) { $cleanupError = $_ } }
  }
  if ($null -ne $cleanupError) { throw $cleanupError }
}

function Quote-NativeArgument([string]$Value) {
  if ($Value -notmatch '[\s]') { return $Value }
  $trailing = 0
  for ($i = $Value.Length - 1; $i -ge 0 -and $Value[$i] -eq '\'; $i--) { $trailing++ }
  $core = $Value.Substring(0, $Value.Length - $trailing)
  return '"' + $core + ('\' * $trailing) + '"'
}

function Get-ShortPath([string]$Path) {
  if (-not ('ATProxy.BuildNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
namespace ATProxy {
  public static class BuildNative {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint GetShortPathName(string longPath, StringBuilder shortPath, uint length);
  }
}
'@
  }
  $buffer = New-Object Text.StringBuilder 1024
  $length = [ATProxy.BuildNative]::GetShortPathName($Path, $buffer, 1024)
  if ($length -eq 0) { throw "Could not resolve an IExpress-compatible short path for: $Path" }
  $short = $buffer.ToString()
  if ($short -match '[\s]' -or $short -match '[^\x00-\x7F]') { throw "IExpress requires an ASCII 8.3-compatible build/output path: $Path" }
  return $short
}

function Copy-PayloadFile([string]$Source, [string]$Relative, $Seen) {
  if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) { throw "Missing source file: $Source" }
  if (-not $Seen.Add($Relative)) { throw "Duplicate payload destination: $Relative" }
  $destination = Join-Path $payload $Relative
  [void][IO.Directory]::CreateDirectory((Split-Path -Parent $destination))
  Copy-Item -LiteralPath $Source -Destination $destination -Force -ErrorAction Stop
}

function Assert-HttpsTimestamp($Signature, [string]$Path, [string]$Url) {
  if ($Url -notmatch '^https://[^/\s]+(?:/|$)') { throw "Authenticode timestamp URL must use HTTPS: $Url" }
  $timestampCertificate = $Signature.TimeStamperCertificate
  if ($null -eq $timestampCertificate) { throw "Authenticode timestamp countersignature is missing for $Path." }
  $hasTimestampEku = $false
  foreach ($extension in @($timestampCertificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' })) {
    if ($extension -isnot [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) { continue }
    foreach ($usage in $extension.EnhancedKeyUsages) {
      if ($usage.Value -eq '1.3.6.1.5.5.7.3.8') { $hasTimestampEku = $true }
    }
  }
  if (-not $hasTimestampEku) { throw "Authenticode timestamp certificate lacks the RFC 3161 TSA EKU for $Path." }
}

function Sign-ReleaseFile([string]$Path, [string]$Tool, [string]$CertThumbprint) {
  $arguments = 'sign /sha1 ' + $CertThumbprint + ' /fd SHA256 /tr ' + $TimestampUrl + ' /td SHA256 ' + (Quote-NativeArgument $Path)
  $process = Start-Process -FilePath $Tool -ArgumentList $arguments -Wait -PassThru -NoNewWindow -ErrorAction Stop
  if ($process.ExitCode -ne 0) { throw "SignTool failed for $Path (exit $($process.ExitCode))." }
  $signature = Get-AuthenticodeSignature -LiteralPath $Path
  if ($signature.Status -ne 'Valid') { throw "SignTool produced an invalid signature for $Path ($($signature.Status))." }
  if ($signature.SignerCertificate.Thumbprint -ne $CertThumbprint) { throw "Signer certificate does not match -Thumbprint for $Path." }
  Assert-HttpsTimestamp $signature $Path $TimestampUrl
  Write-Ok "Signed and HTTPS-timestamped $([IO.Path]::GetFileName($Path))"
}

# A failed attempt must never leave an older managed artifact set looking current.
[void][IO.Directory]::CreateDirectory($OutputDir)
Clear-ManagedArtifacts $OutputDir

$packagePath = Join-Path $root 'panel\package.json'
if (-not (Test-Path -LiteralPath $packagePath -PathType Leaf)) { throw "Central version source is missing: $packagePath" }
$package = Get-Content -LiteralPath $packagePath -Raw -Encoding UTF8 | ConvertFrom-Json
$version = [string]$package.version
if ($version -notmatch '^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$') { throw "Invalid central version in panel/package.json: $version" }

if ($Release) {
  if ($SkipNode) { throw '-Release requires a bundled Node.js runtime; -SkipNode is not allowed.' }
  if (-not $SignTool -or -not $Thumbprint) { throw '-Release requires both -SignTool and -Thumbprint.' }
  if ($Thumbprint -notmatch '^[0-9a-fA-F]{40}$') { throw '-Thumbprint must be a 40-character SHA-1 certificate thumbprint.' }
  if ($NodeSha256 -notmatch '^[0-9a-fA-F]{64}$') { throw '-Release requires a trusted 64-character -NodeSha256 for the exact Node distribution.' }
  if (-not (Test-Path -LiteralPath $SignTool -PathType Leaf)) { throw "SignTool was not found: $SignTool" }
  $SignTool = (Resolve-Path -LiteralPath $SignTool).Path
  $Thumbprint = $Thumbprint.ToUpperInvariant()
  $NodeSha256 = $NodeSha256.ToLowerInvariant()
} elseif ($SignTool -or $Thumbprint -or $NodeSha256) {
  throw 'Signing and trusted Node hash inputs require -Release. Normal builds are clearly labeled unsigned non-release artifacts.'
}

if (Test-Path -LiteralPath $buildDir) { Remove-Item -LiteralPath $buildDir -Recurse -Force -ErrorAction Stop }
[void][IO.Directory]::CreateDirectory($payload)
[void][IO.Directory]::CreateDirectory($stageDir)
$seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)

if (-not $SkipGo) {
  Write-Step 'Compiling native Go proxy engine'
  $go = Get-Command go.exe -ErrorAction SilentlyContinue
  if (-not $go) { throw 'go.exe was not found. Install Go 1.23+ or pass -SkipGo with a prebuilt atproxy-engine.exe.' }
  $goVersion = (& $go.Source version 2>&1 | Out-String).Trim()
  if ($goVersion -notmatch 'go(\d+)\.(\d+)') { throw "Could not determine Go version: $goVersion" }
  if ([int]$Matches[1] -lt 1 -or ([int]$Matches[1] -eq 1 -and [int]$Matches[2] -lt 23)) { throw "Go 1.23+ is required; found $goVersion" }
  Push-Location (Join-Path $root 'engine')
  try {
    & $go.Source test ./...
    if ($LASTEXITCODE -ne 0) { throw 'Go engine tests failed.' }
    & $go.Source build -trimpath -buildvcs=false -ldflags='-s -w' -o (Join-Path $payload 'atproxy-engine.exe') .
    if ($LASTEXITCODE -ne 0) { throw 'go build failed for atproxy-engine.exe.' }
  } finally { Pop-Location }
} else {
  $prebuilt = Join-Path $root 'atproxy-engine.exe'
  if (-not (Test-Path -LiteralPath $prebuilt -PathType Leaf)) { throw 'Prebuilt atproxy-engine.exe was not found and -SkipGo was passed.' }
  Copy-PayloadFile $prebuilt 'atproxy-engine.exe' $seen
  Write-Warn 'Using prebuilt atproxy-engine.exe (-SkipGo).'
}

Write-Step 'Collecting panel, installer, PAC, and Site assets'
$sources = @(
  @{ From = (Join-Path $root 'panel\server.js'); To = 'server.js' },
  @{ From = (Join-Path $root 'panel\package.json'); To = 'package.json' },
  @{ From = (Join-Path $root 'panel\public\index.html'); To = 'index.html' },
  @{ From = (Join-Path $root 'panel\public\app.js'); To = 'app.js' },
  @{ From = (Join-Path $root 'panel\public\styles.css'); To = 'styles.css' },
  @{ From = (Join-Path $PSScriptRoot 'install.ps1'); To = 'install.ps1' },
  @{ From = (Join-Path $PSScriptRoot 'install.cmd'); To = 'install.cmd' },
  @{ From = (Join-Path $PSScriptRoot 'uninstall.ps1'); To = 'uninstall.ps1' },
  @{ From = (Join-Path $PSScriptRoot 'uninstall.cmd'); To = 'uninstall.cmd' },
  @{ From = (Join-Path $PSScriptRoot 'verify.ps1'); To = 'verify.ps1' },
  @{ From = (Join-Path $PSScriptRoot 'watchdog.ps1'); To = 'watchdog.ps1' }
)
foreach ($item in $sources) { Copy-PayloadFile $item.From $item.To $seen }
foreach ($file in @(Get-ChildItem -LiteralPath (Join-Path $root 'panel\lib') -Filter '*.js' -File -ErrorAction Stop | Sort-Object Name)) {
  Copy-PayloadFile $file.FullName ('atproxy-' + $file.Name) $seen
}
foreach ($name in @('manifest.webmanifest', 'sw.js', 'icon.svg', 'icon-192.png', 'icon-512.png')) {
  Copy-PayloadFile (Join-Path $root ('panel\public\' + $name)) $name $seen
}
$sitesDir = Join-Path $root 'Sites'
foreach ($file in @(Get-ChildItem -LiteralPath $sitesDir -Filter '*.txt' -File -ErrorAction Stop | Sort-Object Name)) {
  Copy-PayloadFile $file.FullName $file.Name $seen
}
foreach ($name in @('Generate-ProxyPac.ps1', 'proxy.pac')) { Copy-PayloadFile (Join-Path $sitesDir $name) $name $seen }

$nodeVersion = $null
$nodeHash = $null
if (-not $SkipNode) {
  Write-Step 'Verifying and bundling Node.js'
  $node = Get-Command node.exe -ErrorAction SilentlyContinue
  if (-not $node) { throw 'node.exe was not found. Install Node >= 22.13 or explicitly use -SkipNode for a development-only payload.' }
  $node = (Resolve-Path -LiteralPath $node.Source).Path
  $versionText = (& $node --version 2>&1 | Out-String).Trim()
  if ($LASTEXITCODE -ne 0 -or $versionText -notmatch '^v(\d+)\.(\d+)\.(\d+)$') { throw "node.exe did not report a valid version: $versionText" }
  if ([int]$Matches[1] -lt 22 -or ([int]$Matches[1] -eq 22 -and [int]$Matches[2] -lt 13)) { throw "Node >= 22.13 is required; found $versionText" }
  $nodeVersion = $versionText
  $nodeHash = (Get-FileHash -LiteralPath $node -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($Release -and $nodeHash -ne $NodeSha256) { throw 'Bundled Node.js SHA-256 does not match the trusted -NodeSha256.' }
  $nodeSignature = Get-AuthenticodeSignature -LiteralPath $node
  if ($Release -and $nodeSignature.Status -ne 'Valid') { throw "Release Node.js has an invalid Authenticode signature: $($nodeSignature.Status)" }
  if (-not $Release -and $nodeSignature.Status -ne 'Valid') { Write-Warn "Bundled Node.js is not validly signed ($($nodeSignature.Status)); this is a non-release build." }
  Copy-PayloadFile $node 'node.exe' $seen
  Write-Ok "Bundled Node.js $nodeVersion (SHA-256 $nodeHash)"
}

$enginePath = Join-Path $payload 'atproxy-engine.exe'
if ($Release) { Sign-ReleaseFile $enginePath $SignTool $Thumbprint }

Write-Step 'Writing deterministic integrity manifest'
$manifestFiles = New-Object 'System.Collections.Generic.List[object]'
foreach ($file in @(Get-ChildItem -LiteralPath $payload -File -ErrorAction Stop)) {
  $manifestFiles.Add([pscustomobject]@{
    path = $file.Name
    sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    size = $file.Length
  })
}
$comparison = [Comparison[object]] { param($a, $b) [StringComparer]::OrdinalIgnoreCase.Compare($a.path, $b.path) }
$manifestFiles.Sort($comparison)
$sortedFiles = $manifestFiles.ToArray()
$manifest = [ordered]@{
  schemaVersion = 1
  name = 'ATProxy'
  version = $version
  mode = $(if ($Release) { 'release' } else { 'development' })
  files = $sortedFiles
}
if ($nodeVersion) { $manifest.node = [ordered]@{ version = $nodeVersion; sha256 = $nodeHash } }
$manifestPath = Join-Path $payload 'payload-manifest.json'
[IO.File]::WriteAllText($manifestPath, (($manifest | ConvertTo-Json -Depth 6) + "`r`n"), (New-Object Text.UTF8Encoding($false)))
Write-Ok "payload-manifest.json ($($sortedFiles.Count) files, canonical sorted paths)"

$releaseMetadataPath = $null
if ($Release) {
  Write-Step 'Creating signed portable release metadata'
  $metadata = [ordered]@{
    schemaVersion = 1
    product = 'ATProxy'
    version = $version
    mode = 'release'
    thumbprint = $Thumbprint
    timestampUrl = $TimestampUrl
    payloadManifestSha256 = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
    engineSha256 = (Get-FileHash -LiteralPath $enginePath -Algorithm SHA256).Hash.ToLowerInvariant()
    nodeSha256 = $nodeHash
    nodeVersion = $nodeVersion
  }
  $metadataJson = $metadata | ConvertTo-Json -Depth 5
  $releaseMetadataPath = Join-Path $payload 'release-metadata.ps1'
  [IO.File]::WriteAllText($releaseMetadataPath, ("<#`r`n" + $metadataJson + "`r`n#>`r`n"), (New-Object Text.UTF8Encoding($false)))
  Sign-ReleaseFile $releaseMetadataPath $SignTool $Thumbprint
  Copy-Item -LiteralPath $releaseMetadataPath -Destination (Join-Path $stageDir 'ATProxy-Portable.release.ps1') -Force
}

$setupPath = Join-Path $stageDir 'ATProxy-Setup.exe'
if (Test-Path -LiteralPath $setupPath) { Remove-Item -LiteralPath $setupPath -Force }
$packageFiles = @(Get-ChildItem -LiteralPath $payload -File -ErrorAction Stop | Sort-Object Name)
$strings = @('[Strings]')
for ($i = 0; $i -lt $packageFiles.Count; $i++) { $strings += ('FILE{0}="{1}"' -f $i, $packageFiles[$i].Name) }
$sourceList = @('[SourceFiles]', ('SourceFiles0=' + (Get-ShortPath $payload) + '\'), '[SourceFiles0]')
for ($i = 0; $i -lt $packageFiles.Count; $i++) { $sourceList += ('%FILE{0}%=' -f $i) }
$sed = @(
  '[Version]', 'Class=IEXPRESS', 'SEDVersion=3', '[Options]',
  'PackagePurpose=InstallApp', 'ShowInstallProgramWindow=0', 'HideExtractAnimation=1',
  'UseLongFileName=1', 'InsideCompressed=1', 'CAB_FixedSize=0', 'CAB_ResvCodeSigning=0',
  'RebootMode=N', 'InstallPrompt=', 'DisplayLicense=', 'FinishMessage=',
  ('TargetName=' + (Join-Path (Get-ShortPath $stageDir) 'ATProxy-Setup.exe')),
  "FriendlyName=ATProxy $version Setup", 'AppLaunched=install.cmd', 'PostInstallCmd=<None>',
  'AdminQuietInstCmd=install.cmd -Quiet', 'UserQuietInstCmd=install.cmd -Quiet', 'SourceFiles=SourceFiles'
) + $strings + $sourceList
$sedPath = Join-Path $buildDir 'setup.sed'
[IO.File]::WriteAllLines($sedPath, $sed, [Text.Encoding]::Default)
Write-Step 'Building setup executable with IExpress'
$iexpress = Join-Path $env:SystemRoot 'System32\iexpress.exe'
# /Q is IExpress's documented quiet switch. Keep /N and the SED path as
# separate arguments so the build cannot silently fall back to /quiet.
$iexpressArguments = @('/N', '/Q', (Get-ShortPath $sedPath))
$process = Start-Process -FilePath $iexpress -ArgumentList $iexpressArguments -Wait -PassThru -NoNewWindow -ErrorAction Stop
if (-not $process.HasExited) { throw 'IExpress did not complete noninteractively.' }
if ($process.ExitCode -ne 0) { throw "IExpress failed with exit code $($process.ExitCode)." }
if (-not (Test-Path -LiteralPath $setupPath -PathType Leaf)) { throw 'IExpress finished without producing ATProxy-Setup.exe.' }
if ($Release) { Sign-ReleaseFile $setupPath $SignTool $Thumbprint }
Write-Ok "ATProxy-Setup.exe ($([math]::Round((Get-Item -LiteralPath $setupPath).Length / 1MB, 1)) MB)"

$zipPath = Join-Path $stageDir 'ATProxy-Portable.zip'
if (-not $SkipZip) {
  Write-Step 'Building portable ZIP'
  if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
  $zipItems = @($packageFiles | ForEach-Object { $_.FullName })
  Compress-Archive -LiteralPath $zipItems -DestinationPath $zipPath -CompressionLevel Optimal -ErrorAction Stop
  Write-Ok "ATProxy-Portable.zip ($([math]::Round((Get-Item -LiteralPath $zipPath).Length / 1MB, 1)) MB)"
}

$checksumPath = Join-Path $stageDir 'SHA256SUMS.txt'
$checksumFiles = @($setupPath)
if (-not $SkipZip) { $checksumFiles += $zipPath }
if ($Release) { $checksumFiles += (Join-Path $stageDir 'ATProxy-Portable.release.ps1') }
$lines = @()
foreach ($file in $checksumFiles) { $lines += ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + [IO.Path]::GetFileName($file)) }
[IO.File]::WriteAllLines($checksumPath, $lines, (New-Object Text.UTF8Encoding($false)))

# Validate the complete staged set before exposing anything in dist.
$expectedArtifactNames = @('ATProxy-Setup.exe')
if (-not $SkipZip) { $expectedArtifactNames += 'ATProxy-Portable.zip' }
$expectedArtifactNames += 'SHA256SUMS.txt'
if ($Release) { $expectedArtifactNames += 'ATProxy-Portable.release.ps1' }
$actualStageFiles = @(Get-ChildItem -LiteralPath $stageDir -File -Force -ErrorAction Stop)
if (@(Get-ChildItem -LiteralPath $stageDir -Directory -Force -ErrorAction Stop).Count -ne 0 -or $actualStageFiles.Count -ne $expectedArtifactNames.Count) {
  throw 'Staged output does not contain exactly the expected managed artifact set.'
}
$stageSeen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($file in $actualStageFiles) {
  if ($expectedArtifactNames -notcontains $file.Name -or -not $stageSeen.Add($file.Name) -or $file.Length -eq 0) {
    throw "Unexpected, duplicate, or empty staged artifact: $($file.Name)"
  }
}
foreach ($name in $expectedArtifactNames) {
  if (-not $stageSeen.Contains($name)) { throw "Staged artifact is missing: $name" }
}

$stageChecksums = @{}
foreach ($line in @(Get-Content -LiteralPath $checksumPath -ErrorAction Stop)) {
  if ([string]::IsNullOrWhiteSpace($line)) { continue }
  if ($line -notmatch '^([0-9a-fA-F]{64})\s{2}([^\\/]+)$') { throw "Malformed staged checksum line: $line" }
  $name = $Matches[2]
  if ($stageChecksums.ContainsKey($name)) { throw "Duplicate staged checksum: $name" }
  $stageChecksums[$name] = $Matches[1].ToLowerInvariant()
}
if ($stageChecksums.Count -ne ($expectedArtifactNames.Count - 1)) { throw 'Staged checksums do not describe exactly the staged artifact set.' }
foreach ($name in $expectedArtifactNames) {
  if ($name -eq 'SHA256SUMS.txt') { continue }
  if (-not $stageChecksums.ContainsKey($name)) { throw "Staged checksum is missing: $name" }
  $actualHash = (Get-FileHash -LiteralPath (Join-Path $stageDir $name) -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($stageChecksums[$name] -ne $actualHash) { throw "Staged checksum mismatch: $name" }
}

if (-not $SkipZip) {
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $archive = [IO.Compression.ZipFile]::OpenRead($zipPath)
  try {
    $payloadFiles = @(Get-ChildItem -LiteralPath $payload -File -ErrorAction Stop)
    if ($archive.Entries.Count -ne $payloadFiles.Count) { throw 'Staged ZIP entry count does not match the payload.' }
    $zipSeen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $archive.Entries) {
      if ($entry.FullName.EndsWith('\') -or $entry.FullName.Contains('/') -or $entry.FullName.Contains('\') -or -not $zipSeen.Add($entry.FullName)) {
        throw "Staged ZIP contains a non-flat or duplicate entry: $($entry.FullName)"
      }
      $source = Join-Path $payload $entry.FullName
      if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Staged ZIP entry has no payload source: $($entry.FullName)" }
      $stream = $entry.Open()
      $sha = [Security.Cryptography.SHA256]::Create()
      try { $entryHash = ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToLowerInvariant() }
      finally { $sha.Dispose(); $stream.Dispose() }
      $sourceHash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
      if ($entryHash -ne $sourceHash) { throw "Staged ZIP hash does not match payload: $($entry.FullName)" }
    }
    foreach ($file in $payloadFiles) {
      if (-not $zipSeen.Contains($file.Name)) { throw "Staged ZIP omitted payload file: $($file.Name)" }
    }
  } finally { $archive.Dispose() }
}

if ($Release) {
  foreach ($path in @($enginePath, $setupPath, (Join-Path $stageDir 'ATProxy-Portable.release.ps1'))) {
    $signature = Get-AuthenticodeSignature -LiteralPath $path
    if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate -or $signature.SignerCertificate.Thumbprint -ne $Thumbprint) {
      throw "Staged release signature is invalid or has the wrong signer: $path"
    }
    Assert-HttpsTimestamp $signature $path $TimestampUrl
  }
}

Write-Step 'Promoting validated managed artifacts'
try {
  foreach ($name in $expectedArtifactNames) {
    Move-Item -LiteralPath (Join-Path $stageDir $name) -Destination (Join-Path $OutputDir $name) -Force -ErrorAction Stop
  }
} catch {
  Clear-ManagedArtifacts $OutputDir
  throw
}
$setupPath = Join-Path $OutputDir 'ATProxy-Setup.exe'
$zipPath = Join-Path $OutputDir 'ATProxy-Portable.zip'
$checksumPath = Join-Path $OutputDir 'SHA256SUMS.txt'

Write-Host ''
if ($Release) { Write-Host '  RELEASE BUILD: signed, HTTPS-timestamped, SHA-256 checksums emitted.' -ForegroundColor Green }
else { Write-Host '  DEVELOPMENT BUILD: UNSIGNED NON-RELEASE artifacts.' -ForegroundColor Yellow }
Write-Host "  Setup:    $setupPath" -ForegroundColor Green
if (-not $SkipZip) { Write-Host "  Portable: $zipPath" -ForegroundColor Green }
Write-Host "  Checksums: $checksumPath" -ForegroundColor Green
Write-Host ''
