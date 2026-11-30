#Requires -Version 5.1
<#
  Validates generated setup/ZIP artifacts without running the setup, installer,
  or any payload executable. The embedded IExpress CABINET PE resource is read
  as data and expanded with Windows expand.exe. The build must run separately.
  Only the canonical-path helper is loaded from the installer; no installer
  main body is executed.
#>
[CmdletBinding()]
param(
  [string]$OutputDir = '',
  [switch]$Release
)

$ErrorActionPreference = 'Stop'
# Resolve the default after binding; Windows PowerShell 5.1 can expose an empty
# PSScriptRoot while evaluating a script parameter's default expression.
if (-not $OutputDir) { $OutputDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'dist' }
$script:Checked = 0
function Assert-True($Condition, [string]$Message) {
  if (-not $Condition) { throw "ARTIFACT FAILURE: $Message" }
  $script:Checked++
}
function Read-ZipText($Entry) {
  $stream = $Entry.Open()
  $reader = New-Object IO.StreamReader($stream, [Text.Encoding]::UTF8)
  try { return $reader.ReadToEnd() } finally { $reader.Dispose(); $stream.Dispose() }
}
function Get-StreamSha256($Stream) {
  $sha = [Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($sha.ComputeHash($Stream))).Replace('-', '').ToLowerInvariant() }
  finally { $sha.Dispose() }
}
function Assert-Signature($Path, [string]$Thumbprint, [switch]$RequireTimestamp, [string]$TimestampUrl = '') {
  $signature = Get-AuthenticodeSignature -LiteralPath $Path
  Assert-True ($signature.Status -eq 'Valid') "valid Authenticode signature: $([IO.Path]::GetFileName($Path))"
  if ($Thumbprint) {
    Assert-True ($signature.SignerCertificate -and $signature.SignerCertificate.Thumbprint -eq $Thumbprint) "signer thumbprint matches release metadata: $([IO.Path]::GetFileName($Path))"
  }
  if ($RequireTimestamp) {
    Assert-True ($TimestampUrl -ieq 'https://timestamp.digicert.com') 'release metadata names the trusted HTTPS timestamp endpoint'
    $timestampCertificate = $signature.TimeStamperCertificate
    Assert-True ($null -ne $timestampCertificate) "Authenticode timestamp countersignature exists: $([IO.Path]::GetFileName($Path))"
    $hasTimestampEku = $false
    foreach ($extension in @($timestampCertificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' })) {
      if ($extension -isnot [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) { continue }
      foreach ($usage in $extension.EnhancedKeyUsages) {
        if ($usage.Value -eq '1.3.6.1.5.5.7.3.8') { $hasTimestampEku = $true }
      }
    }
    Assert-True $hasTimestampEku "Authenticode timestamp certificate has the RFC 3161 TSA EKU: $([IO.Path]::GetFileName($Path))"
  }
}
function Expand-IExpressPayload([string]$Setup, [string]$Destination) {
  [void][IO.Directory]::CreateDirectory($Destination)
  $cabinetPath = Join-Path (Split-Path -Parent $Destination) 'ATProxy-payload.cab'
  $module = [IntPtr]::Zero
  try {
    if (-not ('ATProxy.ArtifactNative' -as [type])) {
      Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace ATProxy {
  public static class ArtifactNative {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr LoadLibraryEx(string path, IntPtr reserved, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr FindResource(IntPtr module, string name, IntPtr type);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint SizeofResource(IntPtr module, IntPtr resource);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr LoadResource(IntPtr module, IntPtr resource);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr LockResource(IntPtr resourceData);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool FreeLibrary(IntPtr module);
  }
}
'@
    }

    # LOAD_LIBRARY_AS_DATAFILE maps the PE without running its entry point or
    # loading any of its dependent code. The CABINET resource is copied out as
    # bytes; ATProxy-Setup.exe is never launched by this validation script.
    $module = [ATProxy.ArtifactNative]::LoadLibraryEx($Setup, [IntPtr]::Zero, 0x00000002)
    if ($module -eq [IntPtr]::Zero) {
      throw (New-Object ComponentModel.Win32Exception ([Runtime.InteropServices.Marshal]::GetLastWin32Error()))
    }
    # IExpress stores the named CABINET payload in RT_RCDATA (resource type 10).
    $resource = [ATProxy.ArtifactNative]::FindResource($module, 'CABINET', [IntPtr]10)
    if ($resource -eq [IntPtr]::Zero) {
      throw (New-Object ComponentModel.Win32Exception ([Runtime.InteropServices.Marshal]::GetLastWin32Error()))
    }
    $resourceSize = [ATProxy.ArtifactNative]::SizeofResource($module, $resource)
    if ($resourceSize -eq 0 -or $resourceSize -gt [int]::MaxValue) { throw 'The IExpress CABINET resource is missing, empty, or too large.' }
    $resourceData = [ATProxy.ArtifactNative]::LoadResource($module, $resource)
    if ($resourceData -eq [IntPtr]::Zero) { throw 'The IExpress CABINET resource could not be loaded as data.' }
    $resourcePointer = [ATProxy.ArtifactNative]::LockResource($resourceData)
    if ($resourcePointer -eq [IntPtr]::Zero) { throw 'The IExpress CABINET resource could not be locked for reading.' }
    $length = [int]$resourceSize
    $cabinetBytes = New-Object byte[] $length
    [Runtime.InteropServices.Marshal]::Copy($resourcePointer, $cabinetBytes, 0, $length)
    Assert-True ($length -ge 36 -and [Text.Encoding]::ASCII.GetString($cabinetBytes, 0, 4) -eq 'MSCF') 'IExpress CABINET resource contains a Microsoft cabinet header'
    $declaredSize = [BitConverter]::ToUInt32($cabinetBytes, 8)
    Assert-True ($declaredSize -gt 0 -and $declaredSize -le $length) 'IExpress cabinet declares a valid bounded resource size'
    [IO.File]::WriteAllBytes($cabinetPath, $cabinetBytes)

    $expand = Join-Path $env:SystemRoot 'System32\expand.exe'
    Assert-True (Test-Path -LiteralPath $expand -PathType Leaf) 'Windows CAB extractor exists'
    # -i ignores directory structure and -F:* explicitly selects every member
    # of this multi-file cabinet. The caller separately asserts flat entries.
    $startInfo = New-Object Diagnostics.ProcessStartInfo
    $startInfo.FileName = $expand
    $startInfo.Arguments = '-i -F:* "' + $cabinetPath + '" "' + $Destination + '"'
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $startInfo
    $exitCode = $null
    $stdoutTask = $null
    $stderrTask = $null
    try {
      if (-not $process.Start()) { throw 'Static CAB extraction could not start.' }
      # Drain both pipes asynchronously so a full output buffer cannot deadlock
      # the bounded wait. System.Diagnostics preserves the native exit code on
      # Windows PowerShell 5.1, unlike some Start-Process wrapper paths.
      $stdoutTask = $process.StandardOutput.ReadToEndAsync()
      $stderrTask = $process.StandardError.ReadToEndAsync()
      if (-not $process.WaitForExit(120000)) {
        $process.Kill()
        throw 'Static CAB extraction did not finish within 120 seconds.'
      }
      $exitCode = $process.ExitCode
      if ($exitCode -ne 0) {
        $detail = ($stderrTask.Result + ' ' + $stdoutTask.Result).Trim()
        if ($detail.Length -gt 2000) { $detail = $detail.Substring(0, 2000) }
        throw ('Windows CAB extraction failed: ' + $detail)
      }
    } finally { $process.Dispose() }
    Assert-True ($exitCode -eq 0) "Windows CAB extraction returned exit code $exitCode"
  } finally {
    if ($module -ne [IntPtr]::Zero) { [void][ATProxy.ArtifactNative]::FreeLibrary($module) }
    if (Test-Path -LiteralPath $cabinetPath) { Remove-Item -LiteralPath $cabinetPath -Force -ErrorAction SilentlyContinue }
  }
}

$installerPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'install.ps1'
$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($installerPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw 'install.ps1 has parse errors; artifact validation cannot continue.' }
$definition = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-CanonicalRelativePath' }, $false)
if (-not $definition) { throw 'Canonical-path helper was not found.' }
. ([scriptblock]::Create($definition.Extent.Text))

Add-Type -AssemblyName System.IO.Compression.FileSystem
$OutputDir = [IO.Path]::GetFullPath($OutputDir)
$setup = Join-Path $OutputDir 'ATProxy-Setup.exe'
$zipPath = Join-Path $OutputDir 'ATProxy-Portable.zip'
$checksumPath = Join-Path $OutputDir 'SHA256SUMS.txt'
$portableMetadata = Join-Path $OutputDir 'ATProxy-Portable.release.ps1'
foreach ($path in @($setup, $zipPath, $checksumPath)) {
  Assert-True (Test-Path -LiteralPath $path -PathType Leaf) "artifact exists: $([IO.Path]::GetFileName($path))"
  Assert-True ((Get-Item -LiteralPath $path).Length -gt 0) "artifact is not empty: $([IO.Path]::GetFileName($path))"
}

$zip = [IO.Compression.ZipFile]::OpenRead($zipPath)
$temp = Join-Path $env:TEMP ('ATProxy-artifact-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($temp)
try {
  $entries = @{}
  $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  foreach ($entry in $zip.Entries) {
    $canonical = Assert-CanonicalRelativePath $entry.FullName
    Assert-True ($seen.Add($canonical)) "ZIP entries are unique (case-insensitive): $canonical"
    $entries[$canonical] = $entry
    Assert-True (-not $entry.FullName.EndsWith('\')) "ZIP has flat file entries, not ambiguous directories: $($entry.FullName)"
  }

  $required = @('server.js', 'package.json', 'node.exe', 'atproxy-engine.exe', 'install.ps1', 'install.cmd', 'uninstall.ps1', 'uninstall.cmd', 'verify.ps1', 'watchdog.ps1', 'index.html', 'app.js', 'styles.css', 'manifest.webmanifest', 'sw.js', 'icon.svg', 'icon-192.png', 'icon-512.png', 'Generate-ProxyPac.ps1', 'proxy.pac', 'Block.txt', 'payload-manifest.json')
  $root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
  $libSource = Join-Path $root 'panel\lib'
  Assert-True (Test-Path -LiteralPath $libSource -PathType Container) 'panel library source directory exists'
  $required += @(Get-ChildItem -LiteralPath $libSource -Filter '*.js' -File | ForEach-Object { 'atproxy-' + $_.Name })
  $sitesSource = Join-Path $root 'Sites'
  if (Test-Path -LiteralPath $sitesSource) {
    $required += @(Get-ChildItem -LiteralPath $sitesSource -Filter '*.txt' -File | ForEach-Object { $_.Name })
  }
  foreach ($name in $required) { Assert-True ($entries.ContainsKey($name)) "required ZIP entry: $name" }

  $manifest = Read-ZipText $entries['payload-manifest.json'] | ConvertFrom-Json
  Assert-True ($manifest.schemaVersion -eq 1 -and $manifest.name -eq 'ATProxy') 'manifest schema/product'
  Assert-True ([string]$manifest.version -match '^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$') 'manifest semantic version'
  Assert-True (($manifest.mode -eq 'release') -eq [bool]$Release) 'manifest mode matches requested release/development validation'
  $package = Read-ZipText $entries['package.json'] | ConvertFrom-Json
  Assert-True ([string]$manifest.version -eq [string]$package.version) 'central package version matches manifest'

  $paths = @($manifest.files | ForEach-Object { [string]$_.path })
  $sorted = @($paths)
  [Array]::Sort($sorted, [StringComparer]::OrdinalIgnoreCase)
  Assert-True (($paths -join "`n") -eq ($sorted -join "`n")) 'manifest entries are canonically sorted'
  $manifestSeen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  foreach ($file in @($manifest.files)) {
    $path = Assert-CanonicalRelativePath ([string]$file.path)
    Assert-True ($manifestSeen.Add($path)) "manifest path is unique: $path"
    Assert-True ($entries.ContainsKey($path)) "manifest file exists in ZIP: $path"
    Assert-True ([string]$file.sha256 -match '^[0-9a-f]{64}$') "manifest hash format: $path"
    Assert-True ([long]$file.size -ge 0) "manifest size format: $path"
    $stream = $entries[$path].Open()
    try {
      Assert-True ($entries[$path].Length -eq [long]$file.size) "ZIP size matches manifest: $path"
      Assert-True ((Get-StreamSha256 $stream) -eq [string]$file.sha256) "ZIP SHA-256 matches manifest: $path"
    } finally { $stream.Dispose() }
  }
  foreach ($name in $required) {
    if ($name -eq 'payload-manifest.json') { continue }
    Assert-True ($manifestSeen.Contains($name)) "required file is manifest-protected: $name"
  }

  # The ZIP must be exactly the manifest payload plus the manifest itself and,
  # for releases only, the intentionally post-manifest signed metadata file.
  $expectedZipEntries = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  foreach ($path in $manifestSeen) { [void]$expectedZipEntries.Add($path) }
  [void]$expectedZipEntries.Add('payload-manifest.json')
  if ($Release) { [void]$expectedZipEntries.Add('release-metadata.ps1') }
  $unexpectedEntries = @($entries.Keys | Where-Object { -not $expectedZipEntries.Contains($_) })
  $missingEntries = @($expectedZipEntries | Where-Object { -not $entries.ContainsKey($_) })
  Assert-True ($unexpectedEntries.Count -eq 0) "ZIP contains no unmanifested extras: $($unexpectedEntries -join ', ')"
  Assert-True ($missingEntries.Count -eq 0) "ZIP contains the exact manifest payload set: $($missingEntries -join ', ')"
  Assert-True ($entries.Count -eq $expectedZipEntries.Count) 'ZIP and manifest file sets have exact cardinality'

  if ($Release) {
    Assert-True ($entries.ContainsKey('release-metadata.ps1')) 'release ZIP contains portable release metadata'
    $metadataText = Read-ZipText $entries['release-metadata.ps1']
    $match = [regex]::Match($metadataText, '<#\s*(\{.*?\})\s*#>', [Text.RegularExpressions.RegexOptions]::Singleline)
    Assert-True $match.Success 'release metadata is parseable comment-only PowerShell JSON'
    $metadata = $match.Groups[1].Value | ConvertFrom-Json
    Assert-True ($metadata.schemaVersion -eq 1 -and $metadata.product -eq 'ATProxy' -and $metadata.mode -eq 'release' -and $metadata.version -eq $manifest.version) 'release metadata schema/product/mode/version'
    Assert-True ($metadata.timestampUrl -ieq 'https://timestamp.digicert.com') 'release metadata names the trusted HTTPS timestamp endpoint'
    Assert-True ($metadata.thumbprint -match '^[0-9A-Fa-f]{40}$') 'release signer thumbprint format'
    $manifestStream = $entries['payload-manifest.json'].Open()
    try { $actualManifestHash = Get-StreamSha256 $manifestStream } finally { $manifestStream.Dispose() }
    Assert-True ($metadata.payloadManifestSha256 -eq $actualManifestHash) 'release metadata binds the embedded manifest'
    $engineEntry = @($manifest.files | Where-Object { $_.path -eq 'atproxy-engine.exe' })[0]
    Assert-True ($metadata.engineSha256 -eq $engineEntry.sha256) 'release metadata binds the engine hash'
    $nodeEntry = @($manifest.files | Where-Object { $_.path -eq 'node.exe' })[0]
    Assert-True ($metadata.nodeSha256 -eq $nodeEntry.sha256 -and $metadata.nodeVersion -eq $manifest.node.version) 'release metadata binds bundled Node hash/version'
    $nodeVersionMatch = [regex]::Match(([string]$manifest.node.version).Trim(), '^v(\d+)\.(\d+)\.(\d+)$')
    Assert-True $nodeVersionMatch.Success 'bundled Node version has numeric vMAJOR.MINOR.PATCH components'
    $nodeMajor = 0; $nodeMinor = 0; $nodePatch = 0
    Assert-True ([int]::TryParse($nodeVersionMatch.Groups[1].Value, [ref]$nodeMajor) -and
                 [int]::TryParse($nodeVersionMatch.Groups[2].Value, [ref]$nodeMinor) -and
                 [int]::TryParse($nodeVersionMatch.Groups[3].Value, [ref]$nodePatch)) 'bundled Node version components are valid integers'
    $nodeVersion = [Version]("$nodeMajor.$nodeMinor.$nodePatch")
    Assert-True ($nodeVersion -ge [Version]'22.13.0') 'bundled Node meets minimum version'

    foreach ($name in @('release-metadata.ps1', 'atproxy-engine.exe')) {
      $path = Join-Path $temp $name
      [IO.Compression.ZipFileExtensions]::ExtractToFile($entries[$name], $path, $true)
      Assert-Signature $path $metadata.thumbprint -RequireTimestamp -TimestampUrl $metadata.timestampUrl
    }
    $nodePath = Join-Path $temp 'node.exe'
    [IO.Compression.ZipFileExtensions]::ExtractToFile($entries['node.exe'], $nodePath, $true)
    Assert-Signature $nodePath ''
    Assert-True (Test-Path -LiteralPath $portableMetadata -PathType Leaf) 'external portable release metadata exists'
    $externalText = Get-Content -LiteralPath $portableMetadata -Raw
    $externalMatch = [regex]::Match($externalText, '<#\s*(\{.*?\})\s*#>', [Text.RegularExpressions.RegexOptions]::Singleline)
    Assert-True ($externalMatch.Success -and (($externalMatch.Groups[1].Value | ConvertFrom-Json).payloadManifestSha256 -eq $metadata.payloadManifestSha256)) 'external metadata matches embedded metadata'
    $embeddedMetadataStream = $entries['release-metadata.ps1'].Open()
    $externalMetadataStream = [IO.File]::OpenRead($portableMetadata)
    try {
      $embeddedMetadataHash = Get-StreamSha256 $embeddedMetadataStream
      $externalMetadataHash = Get-StreamSha256 $externalMetadataStream
    } finally { $embeddedMetadataStream.Dispose(); $externalMetadataStream.Dispose() }
    Assert-True ($externalMetadataHash -eq $embeddedMetadataHash) 'external release metadata bytes and signature match embedded metadata'
    Assert-Signature $portableMetadata $metadata.thumbprint -RequireTimestamp -TimestampUrl $metadata.timestampUrl
    Assert-Signature $setup $metadata.thumbprint -RequireTimestamp -TimestampUrl $metadata.timestampUrl
  } else {
    Assert-True (-not $entries.ContainsKey('release-metadata.ps1')) 'development ZIP does not claim to be a release'
    Assert-True (-not (Test-Path -LiteralPath $portableMetadata)) 'development output has no stale signed release metadata'
    Write-Host 'Development mode: artifacts are explicitly treated as unsigned NON-RELEASE.'
  }

  $checksums = @{}
  foreach ($line in @(Get-Content -LiteralPath $checksumPath)) {
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    if ($line -notmatch '^([0-9a-fA-F]{64})\s{2}([^\\/]+)$') { throw "Malformed SHA256SUMS line: $line" }
    $name = $Matches[2]
    Assert-True (-not $checksums.ContainsKey($name)) "checksum name is unique: $name"
    $checksums[$name] = $Matches[1].ToLowerInvariant()
  }
  $expectedChecksums = @('ATProxy-Setup.exe', 'ATProxy-Portable.zip')
  if ($Release) { $expectedChecksums += 'ATProxy-Portable.release.ps1' }
  foreach ($name in $expectedChecksums) {
    Assert-True ($checksums.ContainsKey($name)) "checksum exists: $name"
    $actual = (Get-FileHash -LiteralPath (Join-Path $OutputDir $name) -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-True ($checksums[$name] -eq $actual) "artifact checksum matches: $name"
  }
  Assert-True ($checksums.Count -eq $expectedChecksums.Count) 'checksum file contains exactly the current release artifact set'

  $extractRoot = Join-Path $temp 'iexpress-payload'
  Expand-IExpressPayload $setup $extractRoot
  Assert-True (Test-Path -LiteralPath $extractRoot -PathType Container) 'Static IExpress CAB extraction created its payload directory'
  Assert-True (@(Get-ChildItem -LiteralPath $extractRoot -Directory -Recurse -Force -ErrorAction Stop).Count -eq 0) 'IExpress CAB payload is flat and contains no directories'
  $extractedFiles = @(Get-ChildItem -LiteralPath $extractRoot -File -Force -ErrorAction Stop)
  $extractedSeen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  foreach ($file in $extractedFiles) {
    $canonical = Assert-CanonicalRelativePath $file.Name
    Assert-True ($extractedSeen.Add($canonical)) "IExpress payload name is unique: $canonical"
    Assert-True ($expectedZipEntries.Contains($canonical)) "IExpress payload contains no extra files: $canonical"
  }
  Assert-True ($extractedFiles.Count -eq $expectedZipEntries.Count) 'IExpress payload and validated ZIP have exact set cardinality'
  foreach ($name in $expectedZipEntries) {
    $extractedPath = Join-Path $extractRoot $name
    Assert-True ($extractedSeen.Contains($name) -and (Test-Path -LiteralPath $extractedPath -PathType Leaf)) "IExpress payload contains validated ZIP file: $name"
    $stream = $entries[$name].Open()
    try { $expectedHash = Get-StreamSha256 $stream } finally { $stream.Dispose() }
    $actualHash = (Get-FileHash -LiteralPath $extractedPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-True ($actualHash -eq $expectedHash) "IExpress extracted SHA-256 matches validated ZIP/manifest: $name"
  }

  Write-Host "PASS: $script:Checked artifact assertions validated setup, static IExpress CAB payload, exact ZIP/manifest sets, Sites/PAC assets, signatures, and checksums."
} finally {
  $zip.Dispose()
  if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue }
}

exit 0
