#Requires -Version 5.1
<#
  ATProxy installer. The package is flat because IExpress cannot preserve
  directories. Mutable state is kept outside the application directory.
#>
[CmdletBinding()]
param(
  [string]$TargetDir = "$env:ProgramFiles\ATProxy",
  [string]$DataDir = '',
  [int]$Port = 0,
  [int]$HttpPort = 0,
  [int]$SocksPort = 0,
  [string]$Bind = '',
  [string]$TlsCertPath = '',
  [string]$TlsKeyPath = '',
  [string]$TaskName = '',
  [string]$RulePrefix = '',
  [ValidateSet('Any', 'Private', 'Domain', 'Public')][string]$FirewallProfile = 'Any',
  [switch]$NoTask,
  [switch]$NoFirewall,
  [switch]$NoShortcut,
  [switch]$NoStart,
  [switch]$NoBrowser,
  [switch]$Quiet,
  [switch]$ResetPassword,
  [switch]$Uninstall,
  [switch]$KeepData,
  [string]$ExportPath = '',
  [switch]$Verify,
  # Used by verify.ps1 and static tests to load functions without doing any work.
  [switch]$DefinitionsOnly
)

$ErrorActionPreference = 'Stop'
$AppName = 'ATProxy'
$ProductName = 'ATProxy'
$LocalServiceSid = 'S-1-5-19'
$SystemSid = 'S-1-5-18'
$AdministratorsSid = 'S-1-5-32-544'
$UsersSid = 'S-1-5-32-545'
$AuthenticatedUsersSid = 'S-1-5-11'
$EveryoneSid = 'S-1-1-0'
$MarkerName = '.atproxy-owner.json'

function Write-Step($message) { if (-not $Quiet) { Write-Host "  $message" -ForegroundColor Cyan } }
function Write-Ok($message) { if (-not $Quiet) { Write-Host "  [ok] $message" -ForegroundColor Green } }
function Write-Warn($message) { Write-Host "  [!] $message" -ForegroundColor Yellow }

function Test-Admin {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = New-Object Security.Principal.WindowsPrincipal($identity)
  return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-Native($file, [string[]]$arguments) {
  $previous = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    & $file @arguments 2>&1 | Out-Null
    return $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $previous
  }
}

function Get-PanelPasswordHash([string]$NodePath, [string]$AuthPath, [string]$Password) {
  $start = New-Object Diagnostics.ProcessStartInfo
  $start.FileName = $NodePath
  $start.Arguments = '"' + $AuthPath + '"'
  $start.UseShellExecute = $false
  $start.CreateNoWindow = $true
  $start.RedirectStandardInput = $true
  $start.RedirectStandardOutput = $true
  $start.RedirectStandardError = $true
  $process = [Diagnostics.Process]::Start($start)
  try {
    # Windows PowerShell 5.1 lacks ProcessStartInfo encoding properties. Write
    # UTF-8 bytes directly so non-ASCII passwords survive the redirected pipe.
    $passwordBytes = [Text.Encoding]::UTF8.GetBytes($Password)
    $process.StandardInput.BaseStream.Write($passwordBytes, 0, $passwordBytes.Length)
    $process.StandardInput.BaseStream.Close()
    $stdout = $process.StandardOutput.ReadToEnd()
    $stderr = $process.StandardError.ReadToEnd()
    if (-not $process.WaitForExit(30000)) {
      $process.Kill()
      throw 'Panel credential hashing timed out.'
    }
    if ($process.ExitCode -ne 0) { throw 'Panel credential hashing failed.' }
    $hash = $stdout.Trim()
    if ($hash -notmatch '^scrypt\$[a-f0-9]{32,128}\$[a-f0-9]{128}$') { throw 'Panel credential hashing returned an invalid hash.' }
    return $hash
  } finally {
    $process.Dispose()
  }
}

function Get-ResolvedLongPath([string]$Path) {
  if (-not ('ATProxy.PathNativeMethods' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
namespace ATProxy {
  public static class PathNativeMethods {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint GetLongPathNameW(string path, StringBuilder buffer, uint capacity);
  }
}
'@
  }
  $full = [IO.Path]::GetFullPath($Path).Replace('/', '\')
  $inputPath = if ($full.Length -ge 248) { '\\?\' + $full } else { $full }
  $buffer = New-Object Text.StringBuilder(32768)
  $length = [ATProxy.PathNativeMethods]::GetLongPathNameW($inputPath, $buffer, [uint32]$buffer.Capacity)
  if ($length -eq 0) { return $null }
  $resolved = $buffer.ToString(0, [int]$length)
  if ($resolved.StartsWith('\\?\', [StringComparison]::Ordinal)) { $resolved = $resolved.Substring(4) }
  return $resolved
}

function ConvertTo-CanonicalPath([string]$Path) {
  if ([string]::IsNullOrWhiteSpace($Path)) { throw 'A path cannot be empty.' }
  # Never trim a user path: trailing spaces/dots are filesystem aliases, not
  # harmless formatting. Reject UNC/device namespaces before GetFullPath can
  # silently reinterpret them.
  if ($Path -ne $Path.Trim()) { throw "Path has leading or trailing whitespace: $Path" }
  if ($Path -match '^(?:\\\\|//)') { throw "UNC and device paths are not allowed: $Path" }
  if ($Path -notmatch '^[A-Za-z]:[\\/]') { throw "A fully qualified drive path is required: $Path" }
  if ($Path -match '[\x00-\x1f\x7f<>"|?*]') { throw "Path contains a forbidden character: $Path" }
  $segments = @($Path.Substring(2) -split '[\\/]')
  foreach ($segment in $segments) {
    if ([string]::IsNullOrEmpty($segment) -or $segment -eq '.' -or $segment -eq '..') { continue }
    if ($segment.Contains(':') -or $segment.EndsWith(' ') -or $segment.EndsWith('.') -or
        $segment -match '^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³]|CLOCK\$)(\.|$)') {
      throw "Path contains a non-canonical Windows segment '$segment': $Path"
    }
  }
  $full = [IO.Path]::GetFullPath($Path).Replace('/', '\')
  # Resolve 8.3 aliases in the longest existing ancestor, then append any
  # not-yet-created children. This prevents PROGRA~1-style prefix bypasses.
  $current = $full
  $suffix = New-Object 'System.Collections.Generic.Stack[string]'
  $resolved = $null
  while ($current) {
    $longPath = Get-ResolvedLongPath $current
    if ($longPath) {
      $resolved = $longPath
      foreach ($part in @($suffix)) { $resolved = [IO.Path]::Combine($resolved, $part) }
      break
    }
    $probePath = if ($current.Length -ge 248) { '\\?\' + $current } else { $current }
    if (Test-Path -LiteralPath $probePath -ErrorAction SilentlyContinue) {
      throw "Could not canonicalize an existing path: $current"
    }
    $parent = Split-Path -Parent $current
    if (-not $parent -or $parent -eq $current) { $resolved = $full; break }
    $suffix.Push((Split-Path -Leaf $current))
    $current = $parent
  }
  $full = $resolved.Replace('/', '\')
  $root = [IO.Path]::GetPathRoot($full)
  if ($full.Length -gt $root.Length) { $full = $full.TrimEnd('\') }
  $normalizedSegments = @($full.Substring($root.Length) -split '\\')
  foreach ($segment in $normalizedSegments) {
    if ([string]::IsNullOrEmpty($segment)) { continue }
    if ($segment.EndsWith(' ') -or $segment.EndsWith('.') -or $segment.Contains(':') -or
        $segment -match '^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³]|CLOCK\$)(\.|$)' -or
        $segment -match '~[1-9]\d*(?:\.|$)') {
      throw "Path did not resolve to a canonical Windows name: $segment"
    }
  }
  return $full
}

function ConvertTo-FileSystemPath([string]$Path) {
  $full = ConvertTo-CanonicalPath $Path
  if ($full.Length -ge 248) { return '\\?\' + $full }
  return $full
}

function Test-PathWithin([string]$Path, [string]$Root) {
  $p = ConvertTo-CanonicalPath $Path
  $r = ConvertTo-CanonicalPath $Root
  if ($p.Equals($r, [StringComparison]::OrdinalIgnoreCase)) { return $true }
  $separatorPrefix = if ($r.EndsWith('\')) { $r } else { $r + '\' }
  return $p.Length -gt $separatorPrefix.Length -and
         $p.StartsWith($separatorPrefix, [StringComparison]::OrdinalIgnoreCase)
}

function Assert-NoReparsePath([string]$Path) {
  $current = ConvertTo-CanonicalPath $Path
  while ($current) {
    $fileSystemPath = ConvertTo-FileSystemPath $current
    if (Test-Path -LiteralPath $fileSystemPath) {
      $item = Get-Item -LiteralPath $fileSystemPath -Force -ErrorAction Stop
      if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Reparse points are not allowed in an installation path: $current"
      }
    }
    $parent = Split-Path -Parent $current
    if (-not $parent -or $parent -eq $current) { break }
    $current = $parent
  }
}

function Assert-SafeStatePath([string]$Path, [string]$Kind = 'installation') {
  $full = ConvertTo-CanonicalPath $Path
  $root = [IO.Path]::GetPathRoot($full)
  if (-not $root -or $full.TrimEnd('\', '/') -eq $root.TrimEnd('\', '/')) {
    throw "Refusing to use a filesystem root as a $Kind path: $Path"
  }
  $systemRoot = ConvertTo-CanonicalPath $env:SystemRoot
  if (Test-PathWithin $full $systemRoot) {
    throw "Refusing to use a Windows system directory as a $Kind path: $Path"
  }
  $protectedRoots = @(
    $env:ProgramFiles, $env:ProgramFilesX86, $env:ProgramData,
    $env:USERPROFILE, $env:LOCALAPPDATA, $env:APPDATA
  )
  foreach ($candidate in $protectedRoots) {
    if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
    $protected = ConvertTo-CanonicalPath $candidate
    if ($full.Equals($protected, [StringComparison]::OrdinalIgnoreCase)) {
      throw "Refusing to use a system or profile root as a $Kind path: $Path"
    }
  }
  $relative = if ($full.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { $full.Substring($root.Length) } else { $full }
  foreach ($part in ($relative -split '[\\/]')) {
    if ([string]::IsNullOrEmpty($part)) { continue }
    if ($part.EndsWith(' ') -or $part.EndsWith('.') -or $part -match '^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³]|CLOCK\$)(\.|$)') {
      throw "Refusing non-canonical Windows path segment '$part' in $Kind path: $Path"
    }
  }
  Assert-NoReparsePath $full
  return $full
}

function Assert-CanonicalRelativePath([string]$Path) {
  if ([string]::IsNullOrEmpty($Path) -or $Path.Length -gt 240) {
    throw "Invalid manifest path '$Path'."
  }
  if ($Path.Contains('\') -or $Path.StartsWith('/') -or $Path.Contains(':')) {
    throw "Manifest paths must be canonical relative paths using '/': $Path"
  }
  if ($Path -match '[\x00-\x1f\x7f<>"|?*%]') {
    throw "Manifest path contains a forbidden character: $Path"
  }
  $parts = $Path.Split('/')
  foreach ($part in $parts) {
    if ([string]::IsNullOrEmpty($part) -or $part -eq '.' -or $part -eq '..') {
      throw "Manifest path is empty, dot-relative, or traversing: $Path"
    }
    if ($part.EndsWith(' ') -or $part.EndsWith('.') -or
        $part -match '^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³]|CLOCK\$)(\.|$)') {
      throw "Manifest path is not a canonical Windows file name: $Path"
    }
  }
  return $Path
}

function Assert-PayloadManifest([string]$ManifestPath, [string]$PayloadDir, [string[]]$RequiredPaths = @()) {
  $manifestFileSystemPath = ConvertTo-FileSystemPath $ManifestPath
  if (-not (Test-Path -LiteralPath $manifestFileSystemPath -PathType Leaf)) {
    throw "Required integrity manifest is missing: $ManifestPath"
  }
  $manifest = $null
  try {
    $manifest = Get-Content -LiteralPath $manifestFileSystemPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
  } catch {
    throw "Integrity manifest is not valid JSON: $($_.Exception.Message)"
  }
  if ($null -eq $manifest -or -not ($manifest -is [PSCustomObject])) {
    throw 'Integrity manifest must contain one JSON object.'
  }
  if ($manifest.schemaVersion -isnot [int] -and $manifest.schemaVersion -isnot [long]) { throw 'Integrity manifest schemaVersion must be an integer.' }
  if ([int]$manifest.schemaVersion -ne 1) { throw 'Unsupported payload-manifest.json schemaVersion; expected 1.' }
  if ($manifest.name -isnot [string] -or $manifest.name -ne $ProductName) { throw 'Integrity manifest name must be ATProxy.' }
  if ($manifest.mode -isnot [string] -or $manifest.mode -notin @('development', 'release')) { throw 'Integrity manifest mode must be development or release.' }
  if ($manifest.version -isnot [string] -or $manifest.version -notmatch '^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$') { throw 'Integrity manifest has an invalid version.' }
  if ($manifest.files -isnot [Array] -or @($manifest.files).Count -eq 0) { throw 'Integrity manifest files array is missing, not an array, or empty.' }

  $payloadRoot = ConvertTo-CanonicalPath $PayloadDir
  $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  $paths = New-Object 'System.Collections.Generic.List[string]'
  foreach ($entry in @($manifest.files)) {
    if ($null -eq $entry -or -not ($entry -is [PSCustomObject])) { throw 'Every manifest file entry must be an object.' }
    if ($entry.path -isnot [string]) { throw 'Every manifest file path must be a string.' }
    $relative = Assert-CanonicalRelativePath $entry.path
    if ($relative -in @('.atproxy-owner.json', 'panel.config.json', 'payload-manifest.json', 'release-metadata.ps1', 'engine.config.json', 'panel.log', 'panel.err.log') -or
        $relative.StartsWith('data/', [StringComparison]::OrdinalIgnoreCase)) {
      throw "Manifest entry uses a reserved installation/state path: $relative"
    }
    if (-not $seen.Add($relative)) { throw "Duplicate manifest path: $relative" }
    $paths.Add($relative)
    if ($entry.sha256 -isnot [string] -or $entry.sha256 -notmatch '^[0-9a-fA-F]{64}$') { throw "Invalid SHA-256 for manifest entry: $relative" }
    if ($entry.size -isnot [long] -and $entry.size -isnot [int]) { throw "Invalid size for manifest entry: $relative" }
    $expectedSize = [long]$entry.size
    if ($expectedSize -lt 0) { throw "Negative size for manifest entry: $relative" }
    $file = Join-Path $payloadRoot ($relative.Replace('/', '\'))
    if (-not (Test-PathWithin $file $payloadRoot)) { throw "Manifest path escapes the payload: $relative" }
    $fileSystemFile = ConvertTo-FileSystemPath $file
    if (-not (Test-Path -LiteralPath $fileSystemFile -PathType Leaf)) { throw "Manifest file is missing: $relative" }
    $item = Get-Item -LiteralPath $fileSystemFile -Force -ErrorAction Stop
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Manifest file is a reparse point: $relative" }
    $parent = Split-Path -Parent $file
    while ($parent -and (Test-PathWithin $parent $payloadRoot)) {
      $parentItem = Get-Item -LiteralPath (ConvertTo-FileSystemPath $parent) -Force -ErrorAction Stop
      if (($parentItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Manifest path traverses a reparse point: $relative" }
      if ($parent.Equals($payloadRoot, [StringComparison]::OrdinalIgnoreCase)) { break }
      $parent = Split-Path -Parent $parent
    }
    if ($item.Length -ne $expectedSize) { throw "Manifest size mismatch: $relative" }
    $actualHash = (Get-FileHash -LiteralPath $fileSystemFile -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne ([string]$entry.sha256).ToLowerInvariant()) { throw "Manifest checksum mismatch: $relative" }
  }
  $sorted = @($paths.ToArray())
  [Array]::Sort($sorted, [StringComparer]::OrdinalIgnoreCase)
  for ($i = 0; $i -lt $sorted.Count; $i++) {
    if (-not $sorted[$i].Equals($paths[$i], [StringComparison]::Ordinal)) {
      throw 'Integrity manifest files are not in deterministic canonical order.'
    }
  }
  foreach ($required in @($RequiredPaths)) {
    $canonical = Assert-CanonicalRelativePath $required
    if (-not $seen.Contains($canonical)) { throw "Required payload file is not listed in the manifest: $canonical" }
  }
  if ($manifest.PSObject.Properties['node']) {
    if ($null -eq $manifest.node -or -not ($manifest.node -is [PSCustomObject]) -or
        $manifest.node.version -isnot [string] -or $manifest.node.sha256 -isnot [string] -or
        $manifest.node.sha256 -notmatch '^[0-9a-fA-F]{64}$') {
      throw 'Integrity manifest node metadata is invalid.'
    }
    $nodeMatch = [regex]::Match($manifest.node.version, '^v(\d+)\.(\d+)\.(\d+)$')
    if (-not $nodeMatch.Success) { throw 'Integrity manifest node version is invalid.' }
    if ([int]$nodeMatch.Groups[1].Value -lt 22 -or ([int]$nodeMatch.Groups[1].Value -eq 22 -and [int]$nodeMatch.Groups[2].Value -lt 13)) { throw 'Integrity manifest bundles Node < 22.13.' }
    if ($seen.Contains('node.exe')) {
      $nodeEntry = @($manifest.files | Where-Object { $_.path -eq 'node.exe' }) | Select-Object -First 1
      if (([string]$nodeEntry.sha256).ToLowerInvariant() -ne ([string]$manifest.node.sha256).ToLowerInvariant()) { throw 'Integrity manifest node hash does not match node.exe.' }
    }
  }
  return $manifest
}

function Read-ReleaseMetadata([string]$Path) {
  $fileSystemPath = ConvertTo-FileSystemPath $Path
  if (-not (Test-Path -LiteralPath $fileSystemPath -PathType Leaf)) { throw "Signed release metadata is missing: $Path" }
  $raw = Get-Content -LiteralPath $fileSystemPath -Raw -Encoding UTF8
  # SignTool appends a PowerShell comment signature block after this JSON block.
  $match = [Regex]::Match($raw, '(?s)^\s*<#\s*(\{.*?\})\s*#>')
  if (-not $match.Success) { throw "Release metadata must begin with a comment-only JSON block: $Path" }
  $remainder = $raw.Substring($match.Index + $match.Length)
  if ($remainder -and $remainder -notmatch '(?s)^\s*(?:#[^\r\n]*(?:\r?\n|$))*\s*$') {
    throw "Release metadata contains content outside its JSON/signature comments: $Path"
  }
  try { return ($match.Groups[1].Value | ConvertFrom-Json -ErrorAction Stop) } catch { throw "Release metadata JSON is invalid: $($_.Exception.Message)" }
}

function Get-NodeVersion([string]$NodeExe) {
  $text = (& $NodeExe --version 2>&1 | Out-String).Trim()
  if ($LASTEXITCODE -ne 0 -or $text -notmatch '^v(\d+)\.(\d+)\.(\d+)$') { throw "Bundled Node.js did not report a valid version: $text" }
  $major = [int]$Matches[1]; $minor = [int]$Matches[2]; $patch = [int]$Matches[3]
  if ($major -lt 22 -or ($major -eq 22 -and $minor -lt 13)) { throw "Bundled Node.js $text is too old; Node >= 22.13 is required." }
  return [pscustomobject]@{ Text = $text; Major = $major; Minor = $minor; Patch = $patch }
}

function New-RandomPassword {
  $bytes = New-Object byte[] 18
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
  try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
  return [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Read-ConfirmedPassword {
  if ($Quiet -or -not [Environment]::UserInteractive) { throw '-ResetPassword requires an interactive console and cannot be used with -Quiet.' }
  $first = Read-Host 'New panel password (12-128 characters)' -AsSecureString
  $second = Read-Host 'Confirm new panel password' -AsSecureString
  $plain = $null; $confirm = $null
  try {
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($first)
    try { $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($second)
    try { $confirm = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    if ($plain -cne $confirm) { throw 'Passwords do not match.' }
    if ($plain.Length -lt 12 -or $plain.Length -gt 128) { throw 'Password must be between 12 and 128 characters.' }
    return $plain
  } finally {
    # SecureString/BSTR copies are zeroed above. .NET strings cannot be
    # reliably overwritten, so keep their lifetime limited to this function.
    $first.Dispose(); $second.Dispose()
  }
}

function Get-ProcessArguments([string]$CommandLine) {
  if (-not ('ATProxy.NativeMethods' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace ATProxy {
  public static class NativeMethods {
    [DllImport("shell32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CommandLineToArgvW(string lpCmdLine, out int pNumArgs);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr LocalFree(IntPtr hMem);
  }
}
'@
  }
  $count = 0
  $ptr = [ATProxy.NativeMethods]::CommandLineToArgvW($CommandLine, [ref]$count)
  if ($ptr -eq [IntPtr]::Zero) { return @() }
  try {
    $result = New-Object string[] $count
    for ($i = 0; $i -lt $count; $i++) {
      $arg = [Runtime.InteropServices.Marshal]::ReadIntPtr($ptr, $i * [Runtime.InteropServices.Marshal]::SizeOf([type][IntPtr]))
      $result[$i] = [Runtime.InteropServices.Marshal]::PtrToStringUni($arg)
    }
    return $result
  } finally {
    [void][ATProxy.NativeMethods]::LocalFree($ptr)
  }
}

function Test-OwnedPanelProcess($Process, [string]$NodeExe, [string]$ServerPath) {
  if ($null -eq $Process -or -not $Process.CommandLine) { return $false }
  if (-not $Process.ExecutablePath -or
      -not $Process.ExecutablePath.Equals((ConvertTo-CanonicalPath $NodeExe), [StringComparison]::OrdinalIgnoreCase)) { return $false }
  $args = @(Get-ProcessArguments $Process.CommandLine)
  if ($args.Count -ne 2) { return $false }
  if (-not $args[0].Equals((ConvertTo-CanonicalPath $NodeExe), [StringComparison]::OrdinalIgnoreCase)) { return $false }
  return $args[1].Equals((ConvertTo-CanonicalPath $ServerPath), [StringComparison]::OrdinalIgnoreCase)
}

function Test-OwnedEngineProcess($Process, [string]$EngineExe) {
  return $null -ne $Process -and $Process.ExecutablePath -and
         $Process.ExecutablePath.Equals((ConvertTo-CanonicalPath $EngineExe), [StringComparison]::OrdinalIgnoreCase)
}

function Test-PortFree([int]$Candidate, [string]$TargetDir) {
  if ($Candidate -le 0 -or $Candidate -gt 65535) { return $false }
  $connections = @(Get-NetTCPConnection -State Listen -LocalPort $Candidate -ErrorAction SilentlyContinue)
  if ($connections.Count -eq 0) { return $true }
  $nodeExe = Join-Path $TargetDir 'node.exe'
  $serverPath = Join-Path $TargetDir 'server.js'
  $engineExe = Join-Path $TargetDir 'atproxy-engine.exe'
  $ownPids = New-Object 'System.Collections.Generic.HashSet[int]'
  foreach ($process in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
    if ((Test-OwnedPanelProcess $process $nodeExe $serverPath) -or (Test-OwnedEngineProcess $process $engineExe)) {
      [void]$ownPids.Add([int]$process.ProcessId)
    }
  }
  foreach ($connection in $connections) { if (-not $ownPids.Contains([int]$connection.OwningProcess)) { return $false } }
  return $true
}

function Resolve-FreePort([int]$Start, [string]$TargetDir) {
  for ($p = $Start; $p -lt ($Start + 40) -and $p -le 65535; $p++) {
    if (Test-PortFree $p $TargetDir) { return $p }
  }
  throw "No free TCP port was found at or above $Start."
}

function Get-ListenPort([string]$Listen, [int]$Default) {
  if ([string]::IsNullOrWhiteSpace($Listen)) { return $Default }
  $index = $Listen.LastIndexOf(':')
  if ($index -lt 1) { throw "Invalid listen address: $Listen" }
  $port = 0
  if (-not [int]::TryParse($Listen.Substring($index + 1), [ref]$port) -or $port -lt 1 -or $port -gt 65535) {
    throw "Invalid listen port in: $Listen"
  }
  return $port
}

function Get-ListenHost([string]$Listen, [string]$Default) {
  if ([string]::IsNullOrWhiteSpace($Listen)) { return $Default }
  $index = $Listen.LastIndexOf(':')
  return $Listen.Substring(0, $index).Trim('[', ']')
}

function Format-ListenAddress([string]$Listen, [int]$Port, [string]$DefaultHost) {
  $hostName = Get-ListenHost $Listen $DefaultHost
  if ($hostName.Contains(':') -and -not $hostName.StartsWith('[')) { $hostName = '[' + $hostName + ']' }
  return $hostName + ':' + $Port
}

function Test-LoopbackBind([string]$Bind) {
  if ([string]::IsNullOrWhiteSpace($Bind)) { return $false }
  $clean = $Bind.Trim().Trim('[', ']')
  if ($clean.Equals('localhost', [StringComparison]::OrdinalIgnoreCase)) { return $true }
  $address = $null
  if ([Net.IPAddress]::TryParse($clean, [ref]$address)) { return [Net.IPAddress]::IsLoopback($address) }
  return $false
}

function New-SensitiveFileSecurity {
  $security = New-Object Security.AccessControl.FileSecurity
  $security.SetAccessRuleProtection($true, $false)
  $inheritance = [Security.AccessControl.InheritanceFlags]::None
  $propagation = [Security.AccessControl.PropagationFlags]::None
  $full = [Security.AccessControl.FileSystemRights]::FullControl
  foreach ($sid in @($AdministratorsSid, $SystemSid, $LocalServiceSid)) {
    $identity = New-Object Security.Principal.SecurityIdentifier([string]$sid)
    [void]$security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($identity, $full, $inheritance, $propagation, 'Allow')))
  }
  return $security
}

function New-SensitiveFile([string]$Path) {
  $full = ConvertTo-CanonicalPath $Path
  $parent = Split-Path -Parent $full
  if (-not (Test-Path -LiteralPath (ConvertTo-FileSystemPath $parent) -PathType Container)) {
    throw "Cannot create a protected file without its parent directory: $full"
  }
  # Supply the restrictive security descriptor at creation time. No secret
  # bytes are written until the empty file already has this ACL.
  $stream = [IO.FileStream]::new(
    (ConvertTo-FileSystemPath $full),
    [IO.FileMode]::CreateNew,
    [IO.FileAccess]::Write,
    [IO.FileShare]::None,
    4096,
    [IO.FileOptions]::None,
    (New-SensitiveFileSecurity)
  )
  $stream.Dispose()
  Set-SensitiveAcl $full
}

function Write-ProtectedText([string]$Path, [string]$Text) {
  $full = ConvertTo-CanonicalPath $Path
  $temp = $full + '.tmp-' + [Guid]::NewGuid().ToString('N')
  New-SensitiveFile $temp
  try {
    [IO.File]::WriteAllText((ConvertTo-FileSystemPath $temp), $Text, (New-Object Text.UTF8Encoding($false)))
    Move-Item -LiteralPath (ConvertTo-FileSystemPath $temp) -Destination (ConvertTo-FileSystemPath $full) -Force -ErrorAction Stop
    Set-SensitiveAcl $full
  } finally {
    if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $temp)) { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $temp) -Force -ErrorAction SilentlyContinue }
  }
}

function Write-ProtectedUnicodeText([string]$Path, [string]$Text) {
  $full = ConvertTo-CanonicalPath $Path
  $temp = $full + '.tmp-' + [Guid]::NewGuid().ToString('N')
  New-SensitiveFile $temp
  try {
    [IO.File]::WriteAllText((ConvertTo-FileSystemPath $temp), $Text, [Text.Encoding]::Unicode)
    Move-Item -LiteralPath (ConvertTo-FileSystemPath $temp) -Destination (ConvertTo-FileSystemPath $full) -Force -ErrorAction Stop
    Set-SensitiveAcl $full
  } finally {
    if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $temp)) { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $temp) -Force -ErrorAction SilentlyContinue }
  }
}

function Copy-ProtectedFile([string]$Source, [string]$Destination) {
  $source = ConvertTo-CanonicalPath $Source
  $destination = ConvertTo-CanonicalPath $Destination
  $temp = $destination + '.tmp-' + [Guid]::NewGuid().ToString('N')
  New-SensitiveFile $temp
  $inputStream = $null; $outputStream = $null
  try {
    try {
      $inputStream = [IO.File]::OpenRead((ConvertTo-FileSystemPath $source))
      $outputStream = [IO.File]::Open((ConvertTo-FileSystemPath $temp), [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::None)
      $inputStream.CopyTo($outputStream)
      $outputStream.Flush()
    } finally {
      if ($outputStream) { $outputStream.Dispose() }
      if ($inputStream) { $inputStream.Dispose() }
    }
    Move-Item -LiteralPath (ConvertTo-FileSystemPath $temp) -Destination (ConvertTo-FileSystemPath $destination) -Force -ErrorAction Stop
    Set-SensitiveAcl $destination
  } finally {
    if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $temp)) { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $temp) -Force -ErrorAction SilentlyContinue }
  }
}

function Write-BootstrapCredential([string]$DataDir, [string]$Password) {
  if ([string]::IsNullOrEmpty($Password)) { throw 'Refusing to create an empty bootstrap credential.' }
  $path = Join-Path (Assert-SafeStatePath $DataDir 'data') 'INITIAL-PASSWORD.txt'
  Write-ProtectedText $path ($Password + "`r`n")
  Set-SensitiveAcl $path
  return $path
}

function Set-AclRules([string]$Path, [switch]$Directory, [switch]$Sensitive, [switch]$ServiceReadOnly) {
  $fileSystemPath = ConvertTo-FileSystemPath $Path
  if (-not (Test-Path -LiteralPath $fileSystemPath)) { throw "Cannot set ACL on missing path: $Path" }
  $acl = Get-Acl -LiteralPath $fileSystemPath -ErrorAction Stop
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($rule in @($acl.Access)) { [void]$acl.RemoveAccessRuleSpecific($rule) }
  $inheritance = [Security.AccessControl.InheritanceFlags]::None
  if ($Directory) { $inheritance = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit' }
  $propagation = [Security.AccessControl.PropagationFlags]::None
  $full = [Security.AccessControl.FileSystemRights]::FullControl
  $read = [Security.AccessControl.FileSystemRights]::ReadAndExecute
  foreach ($sid in @($AdministratorsSid, $SystemSid)) {
    $identity = New-Object Security.Principal.SecurityIdentifier([string]$sid)
    [void]$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($identity, $full, $inheritance, $propagation, 'Allow')))
  }
  $localServiceIdentity = New-Object Security.Principal.SecurityIdentifier([string]$LocalServiceSid)
  $serviceRights = if ($Sensitive -and -not $ServiceReadOnly) { $full } else { $read }
  [void]$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($localServiceIdentity, $serviceRights, $inheritance, $propagation, 'Allow')))
  if (-not $Sensitive) {
    $usersIdentity = New-Object Security.Principal.SecurityIdentifier([string]$UsersSid)
    [void]$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($usersIdentity, $read, $inheritance, $propagation, 'Allow')))
  }
  # Service startup must not depend on whether a legacy directory happened to
  # be created by a domain administrator, a local account, or another installer.
  # Normalize ownership to the built-in Administrators group. Transaction SDDL
  # snapshots include the owner, so rollback restores the exact prior value.
  $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier([string]$AdministratorsSid)))
  Set-Acl -LiteralPath $fileSystemPath -AclObject $acl -ErrorAction Stop
}

function Set-AppAcl([string]$TargetDir, [string[]]$RelativePaths = @()) {
  $TargetDir = ConvertTo-CanonicalPath $TargetDir
  Set-AclRules -Path $TargetDir -Directory
  $items = @()
  if ($RelativePaths.Count -gt 0) {
    foreach ($relative in $RelativePaths) {
      $canonical = Assert-CanonicalRelativePath $relative
      $items += Get-Item -LiteralPath (ConvertTo-FileSystemPath (Join-Path $TargetDir ($canonical.Replace('/', '\')))) -Force -ErrorAction Stop
    }
  } else {
    $items = @(Get-ChildItem -LiteralPath (ConvertTo-FileSystemPath $TargetDir) -Recurse -Force -ErrorAction Stop)
  }
  foreach ($item in $items) {
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Refusing to follow reparse point: $($item.FullName)" }
    Set-AclRules -Path $item.FullName -Directory:$item.PSIsContainer
  }
}

function Set-SensitiveAcl([string]$Path, [switch]$ServiceReadOnly) {
  $fileSystemPath = ConvertTo-FileSystemPath $Path
  if (-not (Test-Path -LiteralPath $fileSystemPath)) { return }
  Set-AclRules -Path $Path -Directory:(Test-Path -LiteralPath $fileSystemPath -PathType Container) -Sensitive -ServiceReadOnly:$ServiceReadOnly
  if (Test-Path -LiteralPath $fileSystemPath -PathType Container) {
    foreach ($item in @(Get-ChildItem -LiteralPath $fileSystemPath -Recurse -Force -ErrorAction Stop)) {
      if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Refusing to follow reparse point: $($item.FullName)" }
      Set-AclRules -Path $item.FullName -Directory:$item.PSIsContainer -Sensitive -ServiceReadOnly:$ServiceReadOnly
    }
  }
}

function Save-TransactionAclPath($Transaction, [string]$Path, $Records, $Seen) {
  $full = ConvertTo-CanonicalPath $Path
  $fileSystemPath = ConvertTo-FileSystemPath $full
  if (-not (Test-Path -LiteralPath $fileSystemPath)) { return }
  $snapshotRoot = ConvertTo-CanonicalPath $Transaction.snapshotRoot
  if ($full.Equals($snapshotRoot, [StringComparison]::OrdinalIgnoreCase) -or (Test-PathWithin $full $snapshotRoot)) { return }
  Assert-NoReparsePath $full
  $item = Get-Item -LiteralPath $fileSystemPath -Force -ErrorAction Stop
  if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Refusing to snapshot ACL through a reparse point: $full" }
  if (-not $Seen.Contains($full)) {
    [void]$Seen.Add($full)
    $Records.Add([pscustomobject]@{
      path = $full
      sddl = (Get-Acl -LiteralPath $fileSystemPath -ErrorAction Stop).Sddl
    })
  }
  if ($item.PSIsContainer) {
    foreach ($child in @(Get-ChildItem -LiteralPath $fileSystemPath -Force -ErrorAction Stop)) {
      Save-TransactionAclPath $Transaction $child.FullName $Records $Seen
    }
  }
}

function Set-TransactionSensitiveAcl($Transaction, [string]$Path) {
  # Recursive sensitive ACL changes are rollback-safe only when every existing
  # descendant is recorded first. New staging/snapshot trees need no restore.
  $records = New-Object 'System.Collections.Generic.List[object]'
  $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  if ($Transaction.PSObject.Properties['aclSnapshots']) {
    foreach ($record in @($Transaction.aclSnapshots)) {
      $records.Add($record)
      [void]$seen.Add([string]$record.path)
    }
  }
  Save-TransactionAclPath $Transaction $Path $records $seen
  $Transaction.aclSnapshots = @($records.ToArray())
  Save-InstallTransaction $Transaction
  Set-SensitiveAcl $Path
}

function Set-AclFromSddl {
  param(
    [Parameter(Mandatory = $true)][string]$Path,
    [Parameter(Mandatory = $true)][string]$Sddl
  )
  $fileSystemPath = ConvertTo-FileSystemPath $Path
  if (-not (Test-Path -LiteralPath $fileSystemPath)) { throw "Cannot restore ACL on missing path: $Path" }
  if (Test-Path -LiteralPath $fileSystemPath -PathType Container) {
    $acl = New-Object Security.AccessControl.DirectorySecurity
  } else {
    $acl = New-Object Security.AccessControl.FileSecurity
  }
  # Windows PowerShell 5.1 does not expose SDDL input on Set-Acl. Load the
  # complete descriptor through .NET, then apply the typed object so inherited access
  # and protection flags are restored along with each explicit ACE.
  $acl.SetSecurityDescriptorSddlForm([string]$Sddl)
  Set-Acl -LiteralPath $fileSystemPath -AclObject $acl -ErrorAction Stop
}

function Restore-TransactionAclSnapshots($Transaction) {
  $errors = New-Object 'System.Collections.Generic.List[string]'
  if (-not ($Transaction.PSObject.Properties['aclSnapshots'])) { return @() }
  $allowedRoots = @((ConvertTo-CanonicalPath $Transaction.data), (ConvertTo-CanonicalPath $Transaction.target))
  $snapshotRoot = ConvertTo-CanonicalPath $Transaction.snapshotRoot
  foreach ($record in @($Transaction.aclSnapshots | Sort-Object { ([string]$_.path).Length })) {
    $path = [string]$record.path
    try {
      $full = ConvertTo-CanonicalPath $path
      $allowed = $false
      foreach ($root in $allowedRoots) { if (Test-PathWithin $full $root) { $allowed = $true; break } }
      if (-not $allowed) { throw "ACL snapshot path escapes the installation/state roots: $full" }
      if ($full.Equals($snapshotRoot, [StringComparison]::OrdinalIgnoreCase) -or (Test-PathWithin $full $snapshotRoot)) { continue }
      Assert-NoReparsePath $full
      if (-not (Test-Path -LiteralPath (ConvertTo-FileSystemPath $full))) { continue }
      if ($record.sddl) { Set-AclFromSddl -Path $full -Sddl ([string]$record.sddl) }
    } catch { $errors.Add("ACL ${path}: $($_.Exception.Message)") }
  }
  return @($errors.ToArray())
}

function Test-AceForSid($Acl, [string]$Sid, [Security.AccessControl.FileSystemRights]$Required = [Security.AccessControl.FileSystemRights]::ReadAndExecute) {
  $target = New-Object Security.Principal.SecurityIdentifier($Sid)
  foreach ($rule in @($Acl.Access)) {
    if ($rule.AccessControlType -ne 'Allow') { continue }
    $identity = $null
    try { $identity = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]) } catch { continue }
    if ($identity -eq $target -and ($rule.FileSystemRights -band $Required) -eq $Required) { return $true }
  }
  return $false
}

function Test-AclHasPublicRead($Acl) {
  foreach ($sid in @($UsersSid, $AuthenticatedUsersSid, $EveryoneSid)) {
    if (Test-AceForSid $Acl $sid) { return $true }
  }
  return $false
}

function Test-TrustedAclIdentity($Identity) {
  $sid = $null
  try { $sid = $Identity.Translate([Security.Principal.SecurityIdentifier]) } catch { return $false }
  foreach ($trusted in @($AdministratorsSid, 'S-1-5-500', $SystemSid, $LocalServiceSid, 'S-1-5-80')) {
    if ($sid -eq (New-Object Security.Principal.SecurityIdentifier($trusted))) { return $true }
  }
  try {
    $identityWindows = New-Object Security.Principal.WindowsIdentity($sid.Value)
    try {
      $principal = New-Object Security.Principal.WindowsPrincipal($identityWindows)
      return $principal.IsInRole((New-Object Security.Principal.SecurityIdentifier($AdministratorsSid)))
    } finally { $identityWindows.Dispose() }
  } catch { return $false }
}

function Test-AclHasUntrustedAccess($Acl) {
  foreach ($rule in @($acl.Access)) {
    if ($rule.AccessControlType -eq 'Allow' -and -not (Test-TrustedAclIdentity $rule.IdentityReference)) { return $true }
  }
  return $false
}

function Test-AclEssentials([string]$Path, [switch]$Sensitive, [switch]$ServiceReadOnly) {
  try {
    $acl = Get-Acl -LiteralPath (ConvertTo-FileSystemPath $Path) -ErrorAction Stop
    if (-not (Test-AceForSid $acl $AdministratorsSid 'FullControl')) { return $false }
    if (-not (Test-AceForSid $acl $SystemSid 'FullControl')) { return $false }
    $serviceRights = if ($Sensitive -and -not $ServiceReadOnly) { 'FullControl' } else { 'ReadAndExecute' }
    if (-not (Test-AceForSid $acl $LocalServiceSid $serviceRights)) { return $false }
    if ($Sensitive) { return -not (Test-AclHasUntrustedAccess $acl) }
    if (-not (Test-AceForSid $acl $UsersSid 'ReadAndExecute')) { return $false }
    $dangerousRights = [Security.AccessControl.FileSystemRights]'Write, Delete, ChangePermissions, TakeOwnership'
    foreach ($rule in @($acl.Access)) {
      if ($rule.AccessControlType -eq 'Allow' -and (($rule.FileSystemRights -band $dangerousRights) -ne 0) -and
          -not (Test-TrustedAclIdentity $rule.IdentityReference)) { return $false }
    }
    return $true
  } catch { return $false }
}

function Assert-TrustedServicePath([string]$Path) {
  $full = Assert-SafeStatePath $Path 'service'
  $acl = Get-Acl -LiteralPath (ConvertTo-FileSystemPath $full) -ErrorAction Stop
  $owner = $null
  try { $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]) } catch { throw "Cannot determine owner of $full" }
  $trusted = @('S-1-5-32-544', 'S-1-5-500', 'S-1-5-18', 'S-1-5-19', 'S-1-5-80')
  $trustedOwner = $false
  foreach ($sid in $trusted) { if ($owner -eq (New-Object Security.Principal.SecurityIdentifier($sid))) { $trustedOwner = $true } }
  if (-not $trustedOwner) {
    try {
      $ownerIdentity = New-Object Security.Principal.WindowsIdentity($owner.Value)
      try {
        $ownerPrincipal = New-Object Security.Principal.WindowsPrincipal($ownerIdentity)
        if ($ownerPrincipal.IsInRole((New-Object Security.Principal.SecurityIdentifier($AdministratorsSid)))) { $trustedOwner = $true }
      } finally { $ownerIdentity.Dispose() }
    } catch { $trustedOwner = $false }
  }
  if (-not $trustedOwner) { throw "Refusing service startup from a path not owned by an Administrator, SYSTEM, LocalService, or TrustedInstaller: $full" }
  $dangerousRights = [Security.AccessControl.FileSystemRights]'Write, Delete, ChangePermissions, TakeOwnership'
  foreach ($rule in @($acl.Access)) {
    if ($rule.AccessControlType -ne 'Allow' -or (($rule.FileSystemRights -band $dangerousRights) -eq 0)) { continue }
    $identity = $null
    try { $identity = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]) } catch { throw "Cannot verify a write-capable ACL identity on service path: $full" }
    $trustedWrite = $false
    foreach ($sid in $trusted) { if ($identity -eq (New-Object Security.Principal.SecurityIdentifier($sid))) { $trustedWrite = $true } }
    if (-not $trustedWrite) {
      try {
        $identityWindows = New-Object Security.Principal.WindowsIdentity($identity.Value)
        try {
          $identityPrincipal = New-Object Security.Principal.WindowsPrincipal($identityWindows)
          if ($identityPrincipal.IsInRole((New-Object Security.Principal.SecurityIdentifier($AdministratorsSid)))) { $trustedWrite = $true }
        } finally { $identityWindows.Dispose() }
      } catch { $trustedWrite = $false }
    }
    if (-not $trustedWrite) { throw "Refusing service startup from a path writable by untrusted identity '$($rule.IdentityReference)': $full" }
  }
}

function Write-JsonFile([string]$Path, $Value) {
  # Serialize before creating anything; the temporary file receives its
  # sensitive ACL at creation, before the first secret byte is written.
  $json = ($Value | ConvertTo-Json -Depth 10) + "`r`n"
  Write-ProtectedText $Path $json
}

function Assert-OwnedFileInventory($OwnedFiles) {
  if ($OwnedFiles -isnot [Array] -or @($OwnedFiles).Count -eq 0 -or @($OwnedFiles).Count -gt 10000) {
    throw 'Ownership marker ownedFiles must be a nonempty bounded array.'
  }
  $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  $canonicalFiles = New-Object 'System.Collections.Generic.List[string]'
  foreach ($relative in @($OwnedFiles)) {
    if ($relative -isnot [string]) { throw 'Ownership marker ownedFiles entries must be strings.' }
    $canonical = Assert-CanonicalRelativePath $relative
    if ($canonical -in @($MarkerName, 'panel.config.json', 'panel.log', 'panel.err.log') -or
        $canonical.StartsWith('data/', [StringComparison]::OrdinalIgnoreCase)) { throw "Ownership marker cannot claim reserved runtime/state path: $canonical" }
    if (-not $seen.Add($canonical)) { throw "Ownership marker contains a duplicate owned file: $canonical" }
    $canonicalFiles.Add($canonical)
  }
  return @($canonicalFiles.ToArray())
}

function Read-OwnershipMarker([string]$TargetDir, [string]$DataDir = '') {
  $target = Assert-SafeStatePath $TargetDir 'target'
  $markerPath = Join-Path $target $MarkerName
  $markerFileSystemPath = ConvertTo-FileSystemPath $markerPath
  if (-not (Test-Path -LiteralPath $markerFileSystemPath -PathType Leaf)) { throw "ATProxy ownership marker is missing: $markerPath" }
  try { $marker = Get-Content -LiteralPath $markerFileSystemPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop } catch { throw "ATProxy ownership marker is invalid: $($_.Exception.Message)" }
  if ($null -eq $marker -or -not ($marker -is [PSCustomObject]) -or
      ($marker.schemaVersion -isnot [int] -and $marker.schemaVersion -isnot [long]) -or [int]$marker.schemaVersion -ne 1 -or
      $marker.product -ne $ProductName -or $marker.version -isnot [string]) {
    throw 'ATProxy ownership marker has an unsupported schema or product.'
  }
  $id = [Guid]::Empty
  if (-not [Guid]::TryParse([string]$marker.installId, [ref]$id) -or $id -eq [Guid]::Empty) { throw 'ATProxy ownership marker has an invalid installId.' }
  if ($marker.targetDir -isnot [string] -or $marker.dataDir -isnot [string] -or
      -not [IO.Path]::IsPathRooted($marker.targetDir) -or -not [IO.Path]::IsPathRooted($marker.dataDir)) {
    throw 'ATProxy ownership marker paths must be absolute strings.'
  }
  $markerTarget = Assert-SafeStatePath $marker.targetDir 'marker target'
  $markerData = Assert-SafeStatePath $marker.dataDir 'marker data'
  if (-not $markerTarget.Equals($target, [StringComparison]::OrdinalIgnoreCase)) { throw 'Ownership marker targetDir does not match the requested TargetDir.' }
  if ($DataDir) {
    $requestedData = Assert-SafeStatePath $DataDir 'data'
    if (-not $markerData.Equals($requestedData, [StringComparison]::OrdinalIgnoreCase)) { throw 'Ownership marker dataDir does not match the requested DataDir.' }
  }
  if (Test-PathWithin $markerData $markerTarget -or Test-PathWithin $markerTarget $markerData) { throw 'TargetDir and DataDir must be separate, non-nested paths.' }
  if ($marker.taskName -isnot [string] -or $marker.taskName.Length -gt 238 -or $marker.taskName -match '[\x00-\x1f]' -or
      $marker.rulePrefix -isnot [string] -or [string]::IsNullOrWhiteSpace($marker.rulePrefix) -or $marker.rulePrefix.Length -gt 180 -or
      $marker.shortcutName -isnot [string] -or $marker.shortcutName -ne (Split-Path -Leaf $marker.shortcutName) -or
      $marker.shortcutName -notmatch '\.url$' -or $marker.shortcutUrl -isnot [string] -or
      $marker.shortcutUrl -notmatch '^https?://') {
    throw 'Ownership marker has invalid task, rule, or shortcut ownership names.'
  }
  if ($marker.firewallRules -isnot [Array]) { throw 'Ownership marker firewallRules must be an array.' }
  $expectedRuleNames = @("$($marker.rulePrefix)-HTTP", "$($marker.rulePrefix)-SOCKS")
  $actualRuleNames = New-Object 'System.Collections.Generic.List[string]'
  $seenRules = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  foreach ($owned in @($marker.firewallRules)) {
    if ($null -eq $owned -or -not ($owned -is [PSCustomObject]) -or $owned.name -isnot [string] -or
        ($owned.port -isnot [int] -and $owned.port -isnot [long]) -or [int]$owned.port -lt 1 -or [int]$owned.port -gt 65535 -or
        $owned.kind -isnot [string] -or $owned.kind -notin @('HTTP', 'SOCKS5')) { throw 'Ownership marker contains an invalid firewall rule.' }
    $name = [string]$owned.name
    $expectedKind = if ($name -eq "$($marker.rulePrefix)-HTTP") { 'HTTP' } elseif ($name -eq "$($marker.rulePrefix)-SOCKS") { 'SOCKS5' } else { '' }
    if (-not $expectedKind -or $owned.kind -ne $expectedKind -or -not $seenRules.Add($name)) { throw 'Ownership marker firewall rule names/kinds do not match its rulePrefix.' }
    $actualRuleNames.Add($name)
  }
  if ($actualRuleNames.Count -gt 2) { throw 'Ownership marker tracks too many proxy firewall rules.' }
  foreach ($expected in $expectedRuleNames) {
    if ($actualRuleNames.Count -eq 2 -and -not $seenRules.Contains($expected)) { throw 'Ownership marker firewall rule names do not match its rulePrefix.' }
  }
  if ($marker.PSObject.Properties['firewallProfile'] -and
      ($marker.firewallProfile -isnot [string] -or $marker.firewallProfile -notin @('Any', 'Private', 'Domain', 'Public'))) { throw 'Ownership marker firewall profile is invalid.' }
  if ($marker.PSObject.Properties['ownedFiles']) { [void](Assert-OwnedFileInventory $marker.ownedFiles) }
  return $marker
}

function Get-VerifiedPackageInventory([string]$TargetDir, $Manifest = $null) {
  $target = Assert-SafeStatePath $TargetDir 'target'
  if ($null -eq $Manifest) { $Manifest = Assert-PayloadManifest (Join-Path $target 'payload-manifest.json') $target }
  $files = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  foreach ($entry in @($Manifest.files)) { [void]$files.Add([string]$entry.path) }
  [void]$files.Add('payload-manifest.json')
  if ($Manifest.mode -eq 'release') { [void]$files.Add('release-metadata.ps1') }
  return @($files)
}

function Get-OwnedFileInventory($Marker, [string]$TargetDir) {
  $target = Assert-SafeStatePath $TargetDir 'target'
  # Both current inventories and the legacy absent-property fallback are
  # grounded in a fail-closed manifest, never in a recursive TargetDir claim.
  $required = @(Get-VerifiedPackageInventory $target)
  if ($Marker -and $Marker.PSObject.Properties['ownedFiles']) {
    $files = @(Assert-OwnedFileInventory $Marker.ownedFiles)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($relative in $files) { [void]$seen.Add($relative) }
    # A marker written by an older release may predate newly packaged files.
    # Those files are covered by the SHA-256-verified manifest and the marker
    # already passed its task/target/data ownership checks, so adopt them.
    $missing = @($required | Where-Object { -not $seen.Contains($_) })
    if ($missing.Count -eq 0) { return $files }
    Write-Warn ("Ownership marker predates packaged files; adding: " + ($missing -join ", "))
    return @(Assert-OwnedFileInventory @($files + $missing))
  }
  return $required
}

function Get-OwnedFilePath([string]$TargetDir, [string]$RelativePath) {
  $relative = Assert-CanonicalRelativePath $RelativePath
  $target = ConvertTo-CanonicalPath $TargetDir
  $path = [IO.Path]::GetFullPath((Join-Path $target ($relative.Replace('/', '\'))))
  if (-not (Test-PathWithin $path $target)) { throw "Owned path escapes TargetDir: $relative" }
  Assert-NoReparsePath $path
  return $path
}

function New-OwnershipMarker([string]$TargetDir, [string]$DataDir, [string]$InstallId, [string]$TaskName, [string]$RulePrefix, [string]$ShortcutName, [string]$ShortcutUrl, $FirewallRules, [string]$FirewallProfile = 'Private', [string[]]$OwnedFiles = @()) {
  $normalizedFirewallRules = @($FirewallRules)
  foreach ($rule in $normalizedFirewallRules) {
    if ($null -eq $rule) { throw 'Ownership marker firewall rules cannot contain null entries.' }
  }
  $owned = @(Assert-OwnedFileInventory $OwnedFiles | Sort-Object -Unique)
  $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  foreach ($relative in $owned) { [void]$seen.Add($relative) }
  foreach ($relative in @(Get-VerifiedPackageInventory $TargetDir)) {
    if (-not $seen.Contains($relative)) { throw "New ownership marker inventory does not cover verified package file: $relative" }
  }
  return [pscustomobject][ordered]@{
    schemaVersion = 1
    product = $ProductName
    installId = $InstallId
    version = $PanelVersion
    targetDir = (Assert-SafeStatePath $TargetDir 'target')
    dataDir = (Assert-SafeStatePath $DataDir 'data')
    taskName = $TaskName
    rulePrefix = $RulePrefix
    shortcutName = $ShortcutName
    shortcutUrl = $ShortcutUrl
    firewallRules = $normalizedFirewallRules
    firewallProfile = $FirewallProfile
    ownedFiles = @($owned)
    createdUtc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
  }
}

function Get-TaskXml([string]$Name) {
  # schtasks writes a normal diagnostic to stderr when a task is absent.
  # Windows PowerShell 5.1 otherwise promotes that native stderr to a
  # terminating error before the exit code can be inspected.
  $previous = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    $output = & schtasks.exe /Query /TN $Name /XML 2>&1 | Out-String
    $code = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $previous
  }
  if ($code -ne 0) { return $null }
  try { return [xml]$output } catch { throw "Scheduled task '$Name' exists but its XML is invalid." }
}

function Test-TaskOwnership([xml]$TaskXml, [string]$TargetDir, [string]$InstallId) {
  if ($null -eq $TaskXml) { return $false }
  $target = ConvertTo-CanonicalPath $TargetDir
  $description = @($TaskXml.GetElementsByTagName('Description')) | Select-Object -First 1
  $text = ''
  if ($null -ne $description) { $text = [string]$description.InnerText }
  $described = $InstallId -and $text -like "*ATProxy install $InstallId*"
  if (-not $described) {
    # Builds before this marker format wrote a generic description, but they
    # still named the task after the install id, so that name is proof enough.
    $provenBy = $false
    if ($InstallId -and $InstallId.Length -ge 8) {
      $uri = [string]$TaskXml.Task.RegistrationInfo.URI
      if ($uri) { $uri = $uri.Substring($uri.LastIndexOf('\') + 1) }
      $expectedName = 'ATProxy-' + $InstallId.Substring(0, 8)
      $provenBy = $text -like 'ATProxy panel and engine startup task*' -and $uri.Equals($expectedName, [StringComparison]::OrdinalIgnoreCase)
    }
    if (-not $provenBy) { return $false }
  }
  $principals = @($TaskXml.GetElementsByTagName('Principal'))
  if ($principals.Count -ne 1) { return $false }
  # The startup task runs as SYSTEM with the highest available privilege so the
  # engine can install the per-interface default routes it manages. Legacy
  # installs whose task ran as LocalService are still recognised so they can be
  # upgraded in place.
  $userId = [string]$principals[0].UserId
  $runLevel = [string]$principals[0].RunLevel
  $systemAccount = $userId -eq $SystemSid -or $userId -in @('NT AUTHORITY\SYSTEM')
  $localAccount = $userId -eq $LocalServiceSid -or $userId -in @('NT AUTHORITY\LocalService', 'NT AUTHORITY\LOCALSERVICE')
  $systemPrivilege = $systemAccount -and $runLevel -in @('', 'HighestAvailable')
  $legacyPrivilege = $localAccount -and $runLevel -in @('', 'LeastPrivilege')
  if (-not ($systemPrivilege -or $legacyPrivilege)) { return $false }
  $actions = @($TaskXml.GetElementsByTagName('Exec'))
  if ($actions.Count -ne 1) { return $false }
  $command = [string]$actions[0].Command
  $arguments = [string]$actions[0].Arguments
  $working = [string]$actions[0].WorkingDirectory
  if (-not $command.Equals((Join-Path $target 'node.exe'), [StringComparison]::OrdinalIgnoreCase)) { return $false }
  if (-not $working.Equals($target, [StringComparison]::OrdinalIgnoreCase)) { return $false }
  $parsed = @(Get-ProcessArguments ('"' + $command + '" ' + $arguments))
  return $parsed.Count -eq 2 -and $parsed[1].Equals((Join-Path $target 'server.js'), [StringComparison]::OrdinalIgnoreCase)
}

function Test-LegacyTaskOwnership([xml]$TaskXml, [string]$TargetDir) {
  if ($null -eq $TaskXml) { return $false }
  $actions = @($TaskXml.GetElementsByTagName('Exec'))
  if ($actions.Count -ne 1) { return $false }
  $command = [string]$actions[0].Command
  $arguments = [string]$actions[0].Arguments
  $working = [string]$actions[0].WorkingDirectory
  $target = ConvertTo-CanonicalPath $TargetDir
  if (-not $command.Equals((Join-Path $target 'node.exe'), [StringComparison]::OrdinalIgnoreCase)) { return $false }
  if (-not $working.Equals($target, [StringComparison]::OrdinalIgnoreCase)) { return $false }
  $parsed = @(Get-ProcessArguments ('"' + $command + '" ' + $arguments))
  return $parsed.Count -eq 2 -and $parsed[1].Equals((Join-Path $target 'server.js'), [StringComparison]::OrdinalIgnoreCase)
}

function Disable-OwnedTask([string]$Name, [string]$TargetDir, [string]$InstallId) {
  $xml = Get-TaskXml $Name
  if ($null -eq $xml) { return }
  if (-not (Test-TaskOwnership $xml $TargetDir $InstallId)) { throw "Refusing to change unrelated scheduled task '$Name'." }
  $code = Invoke-Native 'schtasks.exe' @('/Change', '/TN', $Name, '/Disable')
  if ($code -ne 0) { throw "Could not disable owned scheduled task '$Name' (exit $code)." }
}

function Remove-OwnedTask([string]$Name, [string]$TargetDir, [string]$InstallId) {
  $xml = Get-TaskXml $Name
  if ($null -eq $xml) { return }
  if (-not (Test-TaskOwnership $xml $TargetDir $InstallId)) { throw "Refusing to delete unrelated scheduled task '$Name'." }
  $code = Invoke-Native 'schtasks.exe' @('/Delete', '/TN', $Name, '/F')
  if ($code -ne 0) { throw "Could not delete owned scheduled task '$Name' (exit $code)." }
}

function Stop-OwnedProcesses([string]$TargetDir) {
  $nodeExe = Join-Path $TargetDir 'node.exe'
  $serverPath = Join-Path $TargetDir 'server.js'
  $engineExe = Join-Path $TargetDir 'atproxy-engine.exe'
  $processes = @(Get-CimInstance Win32_Process -ErrorAction Stop)
  $stopped = New-Object 'System.Collections.Generic.HashSet[int]'
  foreach ($process in $processes) {
    if (-not ((Test-OwnedPanelProcess $process $nodeExe $serverPath) -or (Test-OwnedEngineProcess $process $engineExe))) { continue }
    $current = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$process.ProcessId)" -ErrorAction SilentlyContinue
    if (-not ((Test-OwnedPanelProcess $current $nodeExe $serverPath) -or (Test-OwnedEngineProcess $current $engineExe))) { continue }
    Stop-Process -Id ([int]$process.ProcessId) -Force -ErrorAction Stop
    [void]$stopped.Add([int]$process.ProcessId)
  }
  foreach ($processId in $stopped) {
    for ($i = 0; $i -lt 20; $i++) {
      if (-not (Get-Process -Id $processId -ErrorAction SilentlyContinue)) { break }
      Start-Sleep -Milliseconds 100
    }
    if (Get-Process -Id $processId -ErrorAction SilentlyContinue) { throw "Owned process $processId did not stop." }
  }
}

function Install-StartupTask([string]$NodeExe, [string]$ServerPath, [string]$Name, [string]$InstallId) {
  $target = ConvertTo-CanonicalPath (Split-Path -Parent $NodeExe)
  $existingTask = Get-TaskXml $Name
  if ($null -ne $existingTask -and -not (Test-TaskOwnership $existingTask $target $InstallId)) {
    throw "Refusing to replace unrelated scheduled task '$Name'."
  }
  $escape = [Security.SecurityElement]::Escape
  $arguments = '"' + $ServerPath + '"'
  $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>ATProxy</Author>
    <Description>ATProxy install $InstallId</Description>
  </RegistrationInfo>
  <Triggers><BootTrigger><Enabled>true</Enabled><Delay>PT15S</Delay></BootTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author"><Exec><Command>$($escape.Invoke($NodeExe))</Command><Arguments>$($escape.Invoke($arguments))</Arguments><WorkingDirectory>$($escape.Invoke($target))</WorkingDirectory></Exec></Actions>
</Task>
"@
  $temp = Join-Path $env:TEMP ('atproxy-task-' + [Guid]::NewGuid().ToString('N') + '.xml')
  try {
    [IO.File]::WriteAllText($temp, $xml, [Text.Encoding]::Unicode)
    $code = Invoke-Native 'schtasks.exe' @('/Create', '/TN', $Name, '/XML', $temp, '/F')
    if ($code -ne 0) { throw "Could not register startup task '$Name' (exit $code)." }
    $registered = Get-TaskXml $Name
    if (-not (Test-TaskOwnership $registered $target $InstallId)) { throw "Registered task '$Name' failed its ownership/principal verification." }
  } finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue }
  }
}

function Remove-WatchdogTaskIfOwned([string]$Name, [string]$TargetDir, [string]$InstallId) {
  if ([string]::IsNullOrWhiteSpace($Name)) { return }
  $xml = Get-TaskXml $Name
  if ($null -eq $xml) { return }
  if (-not (Test-WatchdogTaskOwnership $xml $TargetDir $InstallId)) { throw "Refusing to delete unrelated scheduled task '$Name'." }
  $code = Invoke-Native 'schtasks.exe' @('/Delete', '/TN', $Name, '/F')
  if ($code -ne 0) { throw "Could not delete owned watchdog task '$Name' (exit $code)." }
}

function Test-WatchdogTaskOwnership([xml]$TaskXml, [string]$TargetDir, [string]$InstallId) {
  if ($null -eq $TaskXml) { return $false }
  $description = @($TaskXml.GetElementsByTagName('Description')) | Select-Object -First 1
  if ($null -eq $description -or $description.InnerText -notlike "*ATProxy watchdog install $InstallId*") { return $false }
  $principals = @($TaskXml.GetElementsByTagName('Principal'))
  if ($principals.Count -ne 1) { return $false }
  $userId = [string]$principals[0].UserId
  if (-not ($userId -eq $SystemSid -or $userId -in @('NT AUTHORITY\SYSTEM'))) { return $false }
  $actions = @($TaskXml.GetElementsByTagName('Exec'))
  if ($actions.Count -ne 1) { return $false }
  $arguments = [string]$actions[0].Arguments
  return $arguments -like ((Join-Path $TargetDir 'watchdog.ps1') + '*') -or $arguments -like '*watchdog.ps1*'
}

# The watchdog task supervises the panel itself: a scheduled task every minute
# that starts the panel when it has died, so "by any reason the service
# stopped" always heals within ~60 seconds even if the panel's own engine
# watchdog never got to run.
function Install-WatchdogTask([string]$TargetDir, [string]$Name, [string]$InstallId) {
  $watchdogScript = ConvertTo-CanonicalPath (Join-Path $TargetDir 'watchdog.ps1')
  if (-not (Test-Path -LiteralPath $watchdogScript -PathType Leaf)) { throw "Watchdog script missing: $watchdogScript" }
  $existingTask = Get-TaskXml $Name
  if ($null -ne $existingTask -and -not (Test-WatchdogTaskOwnership $existingTask $TargetDir $InstallId)) {
    throw "Refusing to replace unrelated scheduled task '$Name'."
  }
  $escape = [Security.SecurityElement]::Escape
  $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $arguments = '-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionTimeLimit 120 -File "' + $watchdogScript + '" -TargetDir "' + (ConvertTo-CanonicalPath $TargetDir) + '" -Once'
  $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>ATProxy</Author>
    <Description>ATProxy watchdog install $InstallId - supervises the ATProxy panel process</Description>
  </RegistrationInfo>
  <Triggers><TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary><Enabled>true</Enabled><Repetition><Interval>PT1M</Interval><Duration>P9999D</Duration><StopAtDurationEnd>false</StopAtDurationEnd></Repetition></TimeTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>
    <ExecutionTimeLimit>PT2M</ExecutionTimeLimit><Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author"><Exec><Command>$($escape.Invoke($psExe))</Command><Arguments>$($escape.Invoke($arguments))</Arguments><WorkingDirectory>$($escape.Invoke((ConvertTo-CanonicalPath $TargetDir)))</WorkingDirectory></Exec></Actions>
</Task>
"@
  $temp = Join-Path $env:TEMP ('atproxy-watchdog-task-' + [Guid]::NewGuid().ToString('N') + '.xml')
  try {
    [IO.File]::WriteAllText($temp, $xml, [Text.Encoding]::Unicode)
    $code = Invoke-Native 'schtasks.exe' @('/Create', '/TN', $Name, '/XML', $temp, '/F')
    if ($code -ne 0) { throw "Could not register watchdog task '$Name' (exit $code)." }
    $registered = Get-TaskXml $Name
    if (-not (Test-WatchdogTaskOwnership $registered $TargetDir $InstallId)) { throw "Registered watchdog task '$Name' failed its ownership verification." }
  } finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue }
  }
}

function Test-FirewallRuleOwnership($Rule, [string]$ExpectedName, [int]$ExpectedPort, [string]$EngineExe, [string]$ExpectedProfile = '') {
  if ($null -eq $Rule) { return $false }
  $portFilter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $Rule -ErrorAction SilentlyContinue
  $addressFilter = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $Rule -ErrorAction SilentlyContinue
  $interfaceFilter = Get-NetFirewallInterfaceTypeFilter -AssociatedNetFirewallRule $Rule -ErrorAction SilentlyContinue
  $applicationFilter = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $Rule -ErrorAction SilentlyContinue
  if (-not $portFilter -or -not $addressFilter -or -not $interfaceFilter -or -not $applicationFilter) { return $false }
  $localAddresses = @($addressFilter.LocalAddress | ForEach-Object { [string]$_ })
  $remoteAddresses = @($addressFilter.RemoteAddress | ForEach-Object { [string]$_ })
  return $Rule.DisplayName -eq $ExpectedName -and $Rule.Direction -eq 'Inbound' -and $Rule.Action -eq 'Allow' -and
         [string]$portFilter.Protocol -eq 'TCP' -and
         [string]$Rule.Enabled -eq 'True' -and [string]$portFilter.LocalPort -eq [string]$ExpectedPort -and
         (-not $ExpectedProfile -or [string]$Rule.Profile -eq $ExpectedProfile) -and
         [string]$interfaceFilter.InterfaceType -eq 'Any' -and
         ($localAddresses.Count -eq 1 -and $localAddresses[0] -eq 'Any') -and
         ($remoteAddresses.Count -eq 1 -and $remoteAddresses[0] -eq 'Any') -and
         ([string]$Rule.EdgeTraversalPolicy -in @('NotConfigured', 'Block')) -and
         $applicationFilter.Program -and $applicationFilter.Program.Equals((ConvertTo-CanonicalPath $EngineExe), [StringComparison]::OrdinalIgnoreCase)
}

function Get-ExactFirewallRules([string]$Name) {
  return @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { "$($_.DisplayName)" -eq "$Name" })
}

function Get-ProxyFirewallSpecs($Config, [string]$RulePrefix, [int]$HttpPort, [int]$SocksPort) {
  $specs = @()
  if ($Config.httpEnabled -ne $false) { $specs += [pscustomobject]@{ name = "$RulePrefix-HTTP"; port = $HttpPort; kind = 'HTTP' } }
  if ($Config.socksEnabled -ne $false) { $specs += [pscustomobject]@{ name = "$RulePrefix-SOCKS"; port = $SocksPort; kind = 'SOCKS5' } }
  return @($specs)
}

function Remove-OwnedFirewallRules($FirewallRules, [string]$EngineExe, [string]$Profile = '') {
  foreach ($owned in @($FirewallRules)) {
    $rules = @(Get-ExactFirewallRules ([string]$owned.name))
    foreach ($rule in $rules) {
      if (-not (Test-FirewallRuleOwnership $rule ([string]$owned.name) ([int]$owned.port) $EngineExe $Profile)) {
        throw "Refusing to remove unrelated or modified firewall rule '$($owned.name)'."
      }
      Remove-NetFirewallRule -InputObject $rule -ErrorAction Stop
    }
  }
}

function Set-ProxyFirewallRules([string]$EngineExe, [string]$RulePrefix, [int]$HttpPort, [int]$SocksPort, [string]$Profile, $PreviousRules, [bool]$HttpEnabled = $true, [bool]$SocksEnabled = $true, [string]$PreviousProfile = '') {
  Remove-OwnedFirewallRules $PreviousRules $EngineExe $(if ($PreviousProfile) { $PreviousProfile } else { $Profile })
  $specs = @()
  if ($HttpEnabled) { $specs += [pscustomobject]@{ name = "$RulePrefix-HTTP"; port = $HttpPort; kind = 'HTTP' } }
  if ($SocksEnabled) { $specs += [pscustomobject]@{ name = "$RulePrefix-SOCKS"; port = $SocksPort; kind = 'SOCKS5' } }
  foreach ($owned in @($specs)) {
    if (@(Get-ExactFirewallRules ([string]$owned.name)).Count -gt 0) { throw "Firewall rule name is already in use by another installation: $($owned.name)" }
    New-NetFirewallRule -DisplayName ([string]$owned.name) -Direction Inbound -Action Allow -Protocol TCP -LocalPort ([int]$owned.port) -Profile $Profile -Program $EngineExe -EdgeTraversalPolicy Block -ErrorAction Stop | Out-Null
    $matches = @(Get-ExactFirewallRules ([string]$owned.name))
    if ($matches.Count -ne 1 -or -not (Test-FirewallRuleOwnership $matches[0] ([string]$owned.name) ([int]$owned.port) $EngineExe $Profile)) {
      throw "Created firewall rule '$($owned.name)' failed exact verification."
    }
  }
  return @($specs)
}

function Test-LegacyFirewallProgram($Rule, [string]$ExpectedProgram) {
  # NetFirewallRule does not expose Program directly; it belongs to the
  # associated application filter. Missing filter data must fail closed.
  $filter = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $Rule -ErrorAction SilentlyContinue
  if ($null -eq $filter) { return $false }
  $program = [string]$filter.Program
  return [string]::IsNullOrEmpty($program) -or $program -eq 'Any' -or
         $program.Equals((ConvertTo-CanonicalPath $ExpectedProgram), [StringComparison]::OrdinalIgnoreCase)
}

function Remove-LegacyFirewallRules([string]$NodeExe, [string]$EngineExe, [int]$PanelPort, [int]$HttpPort, [int]$SocksPort) {
  $specs = @(
    @{ Name = 'ATProxy'; Port = $PanelPort; Program = $NodeExe; Panel = $true },
    @{ Name = 'ATProxy HTTP'; Port = $HttpPort; Program = $EngineExe; Panel = $false },
    @{ Name = 'ATProxy SOCKS5'; Port = $SocksPort; Program = $EngineExe; Panel = $false }
  )
  foreach ($spec in $specs) {
    $rules = @(Get-NetFirewallRule -DisplayName $spec.Name -ErrorAction SilentlyContinue)
    foreach ($rule in $rules) {
      if ($rule.Direction -ne 'Inbound' -or $rule.Action -ne 'Allow') { continue }
      # Protocol and LocalPort belong to the associated port filter, not the rule.
      $portFilter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue
      if ($null -eq $portFilter -or [string]$portFilter.Protocol -ne 'TCP' -or [string]$portFilter.LocalPort -ne [string]$spec.Port) { continue }
      $programMatches = Test-LegacyFirewallProgram $rule ([string]$spec.Program)
      if (-not $programMatches) {
        if ($spec.Panel) { throw "Refusing to remove a panel-port firewall rule owned by another program: $($spec.Name)" }
        continue
      }
      # Legacy rules had no Program restriction. Exact product name, protocol,
      # direction, action, and configured port establish migration ownership.
      Remove-NetFirewallRule -InputObject $rule -ErrorAction Stop
    }
  }
}

function Remove-StalePanelFirewallRules([string]$RulePrefix, [string]$NodeExe, [int[]]$PanelPorts) {
  # The management port is loopback-only and remote access is meant to go
  # through a TLS reverse proxy, so this installer never opens it. Older builds
  # did create '<prefix>-Panel'; an in-place upgrade has to close it again, and
  # only when the rule is provably ours.
  if ([string]::IsNullOrWhiteSpace($RulePrefix)) { return }
  $name = "$RulePrefix-Panel"
  $ports = @($PanelPorts | Where-Object { $_ -ge 1 -and $_ -le 65535 } | ForEach-Object { [int]$_ })
  foreach ($rule in @(Get-ExactFirewallRules $name)) {
    $portFilter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue
    $applicationFilter = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue
    $program = [string]$applicationFilter.Program
    if ($program -and $program -ne 'Any' -and -not $program.Equals((ConvertTo-CanonicalPath $NodeExe), [StringComparison]::OrdinalIgnoreCase)) {
      throw "Refusing to remove a panel-port firewall rule owned by another program: $name"
    }
    $ours = $rule.Direction -eq 'Inbound' -and $rule.Action -eq 'Allow' -and $null -ne $portFilter -and
      [string]$portFilter.Protocol -eq 'TCP' -and $ports -contains [int]([string]$portFilter.LocalPort)
    if (-not $ours) { throw "Refusing to remove a modified panel firewall rule: $name" }
    Remove-NetFirewallRule -InputObject $rule -ErrorAction Stop
    Write-Warn "Removed the stale inbound panel firewall rule '$name'; the management port stays loopback-only."
  }
}
function Backup-Config([string]$ConfigPath, [string]$DataDir, [string]$Reason) {
  if (-not (Test-Path -LiteralPath (ConvertTo-FileSystemPath $ConfigPath) -PathType Leaf)) { return $null }
  $backupDir = Join-Path $DataDir 'backups'
  [void][IO.Directory]::CreateDirectory((ConvertTo-FileSystemPath $backupDir))
  $stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
  $backup = Join-Path $backupDir ('panel.config.json.' + $stamp + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.bak')
  Copy-ProtectedFile $ConfigPath $backup
  Write-Warn "$Reason; original config backed up to $backup"
  return $backup
}

function Assert-ExistingConfig($Config) {
  if ($null -eq $Config -or -not ($Config -is [PSCustomObject])) { throw 'Existing panel config must be a JSON object.' }
  foreach ($name in @('dataDir', 'filterDir', 'engineConfigPath', 'tlsCert', 'tlsKey', 'bind', 'password', 'passwordHash')) {
    $property = $Config.PSObject.Properties[$name]
    if ($property -and $null -ne $property.Value -and $property.Value -isnot [string]) { throw "Existing config property '$name' must be a string." }
  }
  if ($Config.PSObject.Properties['port']) {
    $port = 0
    if (-not [int]::TryParse([string]$Config.port, [ref]$port) -or $port -lt 1 -or $port -gt 65535) { throw 'Existing config port is invalid.' }
  }
  foreach ($name in @('httpListen', 'socksListen', 'adminListen')) {
    if ($Config.PSObject.Properties[$name] -and $Config.$name) { [void](Get-ListenPort ([string]$Config.$name) 0) }
  }
  foreach ($name in @('forcePasswordChange', 'allowInsecureRemote', 'autoStartEngineOnBoot', 'httpEnabled', 'socksEnabled')) {
    $property = $Config.PSObject.Properties[$name]
    if ($property -and $property.Value -isnot [bool]) { throw "Existing config property '$name' must be a boolean." }
  }
}

function Assert-LegacyStateDestination([string]$Source, [string]$Destination, [string]$Kind) {
  $destination = ConvertTo-CanonicalPath $Destination
  if (-not [string]::IsNullOrWhiteSpace($Source)) {
    $source = ConvertTo-CanonicalPath $Source
    if ($source.Equals($destination, [StringComparison]::OrdinalIgnoreCase)) { return }
    $sourceFileSystemPath = ConvertTo-FileSystemPath $source
    if (Test-Path -LiteralPath $sourceFileSystemPath) {
      Assert-NoReparsePath $source
      if (-not (Test-Path -LiteralPath $sourceFileSystemPath -PathType Container)) { throw "Legacy $Kind source is not a directory: $source" }
    }
  }
  $destinationFileSystemPath = ConvertTo-FileSystemPath $destination
  if (-not (Test-Path -LiteralPath $destinationFileSystemPath)) { return }
  Assert-NoReparsePath $destination
  if (-not (Test-Path -LiteralPath $destinationFileSystemPath -PathType Container)) {
    throw "Protected $Kind destination is not a directory: $destination"
  }
  if (@(Get-ChildItem -LiteralPath $destinationFileSystemPath -Force -ErrorAction Stop).Count -gt 0) {
    throw "Refusing to use nonempty protected $Kind destination '$destination' without an ownership marker. Choose an empty DataDir; existing state is never silently replaced or ignored."
  }
}

function Assert-LegacyStateNoCollisions([string]$Source, [string]$Destination) {
  $source = ConvertTo-CanonicalPath $Source
  $destination = ConvertTo-CanonicalPath $Destination
  if ($source.Equals($destination, [StringComparison]::OrdinalIgnoreCase)) { return }
  $sourceFileSystemPath = ConvertTo-FileSystemPath $source
  if (-not (Test-Path -LiteralPath $sourceFileSystemPath)) { return }
  Assert-NoReparsePath $source
  if (-not (Test-Path -LiteralPath $sourceFileSystemPath -PathType Container)) { throw "Legacy state source is not a directory: $source" }
  $destinationFileSystemPath = ConvertTo-FileSystemPath $destination
  if (Test-Path -LiteralPath $destinationFileSystemPath) {
    Assert-NoReparsePath $destination
    if (-not (Test-Path -LiteralPath $destinationFileSystemPath -PathType Container)) {
      throw "Legacy state destination is not a directory: $destination"
    }
  }
  foreach ($item in @(Get-ChildItem -LiteralPath $sourceFileSystemPath -Force -ErrorAction Stop)) {
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Refusing to migrate reparse point: $($item.FullName)" }
    $target = Join-Path $destination $item.Name
    $targetFileSystemPath = ConvertTo-FileSystemPath $target
    if (-not (Test-Path -LiteralPath $targetFileSystemPath)) { continue }
    Assert-NoReparsePath $target
    if ($item.PSIsContainer -and (Test-Path -LiteralPath $targetFileSystemPath -PathType Container)) {
      Assert-LegacyStateNoCollisions $item.FullName $target
    } else {
      throw "Refusing to overwrite a colliding legacy state path: $target"
    }
  }
}

function Copy-LegacyState([string]$Source, [string]$Destination, $CreatedFiles) {
  $source = ConvertTo-CanonicalPath $Source
  $destination = ConvertTo-CanonicalPath $Destination
  if ($source.Equals($destination, [StringComparison]::OrdinalIgnoreCase)) { return }
  Assert-LegacyStateNoCollisions $source $destination
  $sourceFileSystemPath = ConvertTo-FileSystemPath $source
  $destinationFileSystemPath = ConvertTo-FileSystemPath $destination
  if (-not (Test-Path -LiteralPath $sourceFileSystemPath)) { return }
  $existed = Test-Path -LiteralPath $destinationFileSystemPath -PathType Container
  [void][IO.Directory]::CreateDirectory($destinationFileSystemPath)
  if ($CreatedFiles -and -not $existed) { [void]$CreatedFiles.Add($destination) }
  foreach ($item in @(Get-ChildItem -LiteralPath $sourceFileSystemPath -Force -ErrorAction Stop)) {
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Refusing to migrate reparse point: $($item.FullName)" }
    $target = Join-Path $destination $item.Name
    $targetFileSystemPath = ConvertTo-FileSystemPath $target
    if (Test-Path -LiteralPath $targetFileSystemPath) {
      Assert-NoReparsePath $target
      if ($item.PSIsContainer -and (Test-Path -LiteralPath $targetFileSystemPath -PathType Container)) {
        Copy-LegacyState $item.FullName $target $CreatedFiles
      } else {
        throw "Refusing to overwrite a colliding legacy state path: $target"
      }
      continue
    }
    if ($item.PSIsContainer) { Copy-LegacyState $item.FullName $target $CreatedFiles } else { Copy-Item -LiteralPath (ConvertTo-FileSystemPath $item.FullName) -Destination $targetFileSystemPath -ErrorAction Stop; if ($CreatedFiles) { [void]$CreatedFiles.Add($target) } }
  }
}

function Seed-Sites([string]$PayloadDir, [string]$FilterDir, [bool]$Fresh) {
  $payload = ConvertTo-CanonicalPath $PayloadDir
  $filter = ConvertTo-CanonicalPath $FilterDir
  [void][IO.Directory]::CreateDirectory((ConvertTo-FileSystemPath $filter))
  $seedNames = @()
  $seedNames += @(Get-ChildItem -LiteralPath (ConvertTo-FileSystemPath $payload) -Filter '*.txt' -File -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
  foreach ($name in @('Generate-ProxyPac.ps1', 'proxy.pac')) {
    if (Test-Path -LiteralPath (ConvertTo-FileSystemPath (Join-Path $payload $name)) -PathType Leaf) { $seedNames += $name }
  }
  $created = New-Object 'System.Collections.Generic.List[string]'
  foreach ($name in ($seedNames | Sort-Object -Unique)) {
    $destination = Join-Path $filter $name
    if ($Fresh -or -not (Test-Path -LiteralPath (ConvertTo-FileSystemPath $destination))) {
      Copy-Item -LiteralPath (ConvertTo-FileSystemPath (Join-Path $payload $name)) -Destination (ConvertTo-FileSystemPath $destination) -ErrorAction Stop
      $created.Add($destination)
    }
  }
  return @($created.ToArray())
}

function Test-InstallDependencies([string]$PayloadDir, [string]$TargetDir, [bool]$FirewallNeeded) {
  $problems = New-Object 'System.Collections.Generic.List[string]'
  if ([Environment]::OSVersion.Version.Major -lt 10) { $problems.Add('Windows 10 / Server 2016 or newer is required.') }
  $services = @('Schedule')
  if ($FirewallNeeded) { $services += 'MpsSvc' }
  foreach ($name in $services) {
    $service = Get-Service -Name $name -ErrorAction SilentlyContinue
    if (-not $service) { $problems.Add("Windows service '$name' is missing.") }
    elseif ($service.StartType -eq 'Disabled') { $problems.Add("Windows service '$name' is disabled.") }
  }
  $nodeExe = Join-Path $PayloadDir 'node.exe'
  $engineExe = Join-Path $PayloadDir 'atproxy-engine.exe'
  if (-not (Test-Path -LiteralPath (ConvertTo-FileSystemPath $nodeExe) -PathType Leaf)) { $problems.Add('Bundled node.exe is missing.') }
  if (-not (Test-Path -LiteralPath (ConvertTo-FileSystemPath $engineExe) -PathType Leaf)) { $problems.Add('Bundled atproxy-engine.exe is missing.') }
  if ($problems.Count -eq 0) {
  $previous = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    & $nodeExe -e "require('node:sqlite')" 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { $problems.Add('Bundled Node.js cannot load node:sqlite.') }
    & $engineExe -version 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { $problems.Add('Bundled engine did not run -version.') }
  } finally {
    $ErrorActionPreference = $previous
  }
  }
  $root = [IO.Path]::GetPathRoot((ConvertTo-FileSystemPath $TargetDir))
  try {
    $free = (New-Object IO.DriveInfo($root)).AvailableFreeSpace
    if ($free -lt 300MB) { $problems.Add("Less than 300 MB free on $root.") }
  } catch { $problems.Add("Could not read free space on $root.") }
  return [string[]]$problems.ToArray()
}

function Invoke-DatabaseUpgrade([string]$NodeExe, [string]$DatabaseModule, [string]$DataPath) {
  $live = Join-Path $DataPath 'atproxy.db'
  if (-not (Test-Path -LiteralPath (ConvertTo-FileSystemPath $live) -PathType Leaf)) { return }
  $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss')
  $stage = Join-Path $DataPath ('.atproxy-dbstage-' + [Guid]::NewGuid().ToString('N'))
  [void][IO.Directory]::CreateDirectory((ConvertTo-FileSystemPath $stage))
  $backup = Join-Path $DataPath "atproxy.db.pre-upgrade-$stamp"
  try {
    # The stage sits inside the protected data directory so the final swap is a
    # same-volume rename, but it receives the same explicit inheritable ACL: a
    # tightened parent can then never deny the SQLite worker its working file.
    Set-AclRules -Path $stage -Directory -Sensitive
    # Consistent copy (includes WAL), migrated by the NEW panel's own schema
    # code, and integrity-checked before the live database is touched.
    $script = Join-Path $stage 'dbupgrade.js'
    Set-Content -LiteralPath (ConvertTo-FileSystemPath $script) -Encoding ASCII -Value @'
const path = require('path');
const fs = require('fs');
const os = require('os');
const { DatabaseSync } = require('node:sqlite');
const [src, stageDir, moduleFile] = process.argv.slice(2);
const copy = path.join(stageDir, 'atproxy.db');

// A freshly created file in a protected directory can briefly lose to a
// scanner or indexer holding it open, so a failed create is worth a retry.
function pause(ms) { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); }

function diagnose() {
  const info = { dest: copy, dirExists: fs.existsSync(stageDir), destExists: fs.existsSync(copy) };
  try { info.user = os.userInfo().username; } catch (err) { info.user = '?'; }
  try {
    const probe = path.join(stageDir, '.write-probe');
    fs.writeFileSync(probe, 'probe');
    fs.rmSync(probe, { force: true });
    info.writable = true;
  } catch (err) { info.writable = false; info.writeError = String(err.code || err.message); }
  return JSON.stringify(info);
}

let copyError = null;
for (let attempt = 1; attempt <= 3; attempt += 1) {
  try {
    const source = new DatabaseSync(src);
    try {
      source.exec('PRAGMA busy_timeout = 5000');
      source.exec("VACUUM INTO '" + copy.replace(/'/g, "''") + "'");
    } finally { source.close(); }
    copyError = null;
    break;
  } catch (err) {
    copyError = err;
    try { fs.rmSync(copy, { force: true }); } catch (cleanupError) { /* retried below */ }
    if (attempt < 3) { pause(700 * attempt); }
  }
}
if (copyError) {
  console.error('could not copy the database: ' + copyError.message);
  console.error('diagnostics: ' + diagnose());
  process.exit(2);
}

const db = require(moduleFile);
db.open(stageDir);
const row = db.handle().prepare('PRAGMA integrity_check').get();
const result = String(Object.values(row)[0]);
db.handle().close();
if (result !== 'ok') { console.error('integrity_check: ' + result); process.exit(3); }
'@
    $code = 0
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
      $output = & $NodeExe $script $live $stage $DatabaseModule 2>&1
      $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previous }
    if ($code -ne 0) {
      # Parent-side control: if this process can still create files here while
      # the child cannot, the child token is the difference, not the folder.
      $parentWrite = @{}
      foreach ($probeName in @('.parent-probe', 'atproxy.db')) {
        $probePath = Join-Path $stage $probeName
        try {
          Set-Content -LiteralPath (ConvertTo-FileSystemPath $probePath) -Value 'probe' -ErrorAction Stop
          $parentWrite[$probeName] = 'ok'
        } catch { $parentWrite[$probeName] = $_.Exception.Message }
        try { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $probePath) -Force -ErrorAction SilentlyContinue } catch { }
      }
      $stageAcl = $null
      try { $stageAcl = Get-Acl -LiteralPath (ConvertTo-FileSystemPath $stage) } catch { }
      $stageOwner = $null
      $stageSddl = $null
      if ($stageAcl) { $stageOwner = $stageAcl.Owner; $stageSddl = $stageAcl.Sddl }
      $diagnostic = @{
        identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        owner = $stageOwner
        sddl = $stageSddl
        parentWrites = $parentWrite
        dataAcl = (Get-Acl -LiteralPath (ConvertTo-FileSystemPath $DataPath)).Sddl
      } | ConvertTo-Json -Compress
      $hint = ''
      if ($diagnostic -match 'EPERM') { $hint = ' A software-restriction or antivirus policy is blocking the database worker from writing to the data directory.' }
      throw "Database upgrade check failed (exit $code):$hint $diagnostic :: $($output -join ' ')"
    }
    Write-Step 'Upgrading the database (old copy kept)'
    Move-Item -LiteralPath (ConvertTo-FileSystemPath $live) -Destination (ConvertTo-FileSystemPath $backup) -Force -ErrorAction Stop
    foreach ($suffix in @('-wal', '-shm')) {
      $sidecar = $live + $suffix
      if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $sidecar)) {
        Move-Item -LiteralPath (ConvertTo-FileSystemPath $sidecar) -Destination (ConvertTo-FileSystemPath ($backup + $suffix)) -Force -ErrorAction Stop
      }
    }
    try {
      Move-Item -LiteralPath (ConvertTo-FileSystemPath (Join-Path $stage 'atproxy.db')) -Destination (ConvertTo-FileSystemPath $live) -ErrorAction Stop
    } catch {
      # Put the untouched original back: a failed swap must never lose data.
      foreach ($suffix in @('', '-wal', '-shm')) {
        $original = $backup + $suffix
        if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $original)) {
          Move-Item -LiteralPath (ConvertTo-FileSystemPath $original) -Destination (ConvertTo-FileSystemPath ($live + $suffix)) -Force -ErrorAction SilentlyContinue
        }
      }
      throw
    }
    Write-Ok "Database upgraded; previous copy kept as $(Split-Path -Leaf $backup)"
    # Retain only the five newest pre-upgrade copies.
    $old = @(Get-ChildItem -LiteralPath (ConvertTo-FileSystemPath $DataPath) -Filter 'atproxy.db.pre-upgrade-*' -File |
      Where-Object { $_.Name -match '^atproxy\.db\.pre-upgrade-\d{14}$' } | Sort-Object Name -Descending | Select-Object -Skip 5)
    foreach ($file in $old) {
      foreach ($suffix in @('', '-wal', '-shm')) {
        Remove-Item -LiteralPath (ConvertTo-FileSystemPath ($file.FullName + $suffix)) -Force -ErrorAction SilentlyContinue
      }
    }
  } finally {
    if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $stage)) { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $stage) -Recurse -Force -ErrorAction SilentlyContinue }
  }
}

function Remove-Shortcut([string]$Path, [string]$ExpectedUrl) {
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
  $content = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
  if ($content -notmatch [Regex]::Escape($ExpectedUrl)) { throw "Refusing to remove unrelated shortcut: $Path" }
  Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
}

function Remove-LegacyShortcuts([int]$Port) {
  $expected = "http://localhost:$Port/"
  foreach ($folder in @([Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('Desktop'))) {
    $path = Join-Path $folder 'ATProxy.url'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
    $content = Get-Content -LiteralPath $path -Raw -ErrorAction Stop
    if ($content -match [Regex]::Escape($expected)) { Remove-Item -LiteralPath $path -Force -ErrorAction Stop }
  }
}

function Export-InstallData([string]$DataDir, [string]$ConfigPath, [string]$ExportPath, [switch]$KeepData) {
  if ($KeepData) { Write-Ok "Data preserved without an export at $DataDir (-KeepData)."; return $null }
  $zipPath = $ExportPath
  if (-not $zipPath) {
    $exportRoot = Join-Path $env:ProgramData 'ATProxy-exports'
    [void][IO.Directory]::CreateDirectory($exportRoot)
    Set-SensitiveAcl $exportRoot
    $zipPath = Join-Path $exportRoot ('ATProxy-data-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.zip')
  }
  $zipPath = Assert-SafeStatePath $zipPath 'data export'
  if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $zipPath)) { throw "Refusing to overwrite an existing data export: $zipPath" }
  if (Test-PathWithin $zipPath $DataDir) { throw 'Data export cannot be placed inside DataDir.' }
  # Windows PowerShell 5.1 does not load ZipArchiveMode transitively when only
  # the FileSystem facade is imported. Load the defining assembly first.
  Add-Type -AssemblyName System.IO.Compression
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  # The empty archive exists with Administrators/SYSTEM/LocalService-only ACL
  # before any database, list, credential, or config bytes are written. ZipFile.Open
  # with Create refuses an existing path, so wrap that protected file in a stream.
  New-SensitiveFile $zipPath
  $archive = $null
  $archiveStream = $null
  try {
    $archiveStream = [IO.File]::Open(
      (ConvertTo-FileSystemPath $zipPath),
      [IO.FileMode]::Open,
      [IO.FileAccess]::ReadWrite,
      [IO.FileShare]::None
    )
    $archive = [IO.Compression.ZipArchive]::new($archiveStream, [IO.Compression.ZipArchiveMode]::Create, $false)
    if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $DataDir) -PathType Container) {
      $dataRoot = (ConvertTo-CanonicalPath $DataDir).TrimEnd('\')
      foreach ($file in @(Get-ChildItem -LiteralPath (ConvertTo-FileSystemPath $DataDir) -Recurse -File -Force -ErrorAction Stop)) {
        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Refusing to export reparse point: $($file.FullName)" }
        $filePath = ConvertTo-CanonicalPath $file.FullName
        $relative = $filePath.Substring($dataRoot.Length + 1).Replace('\', '/')
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, (ConvertTo-FileSystemPath $filePath), $relative, [IO.Compression.CompressionLevel]::Optimal)
      }
    }
    if (Test-Path -LiteralPath $ConfigPath -PathType Leaf) {
      [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, (ConvertTo-FileSystemPath $ConfigPath), 'panel.config.json', [IO.Compression.CompressionLevel]::Optimal)
    }
  } catch {
    if ($archive) { $archive.Dispose(); $archive = $null }
    if ($archiveStream) { $archiveStream.Dispose(); $archiveStream = $null }
    Remove-Item -LiteralPath (ConvertTo-FileSystemPath $zipPath) -Force -ErrorAction SilentlyContinue
    throw
  } finally {
    if ($archive) { $archive.Dispose() }
    if ($archiveStream) { $archiveStream.Dispose() }
  }
  Set-SensitiveAcl $zipPath
  Write-Ok "Data exported to $zipPath; DataDir was preserved."
  return $zipPath
}

function Set-SafeUninstallLocation {
  $temp = Assert-SafeStatePath ([IO.Path]::GetTempPath()) 'temporary uninstall'
  Set-Location -LiteralPath (ConvertTo-FileSystemPath $temp) -ErrorAction Stop
}

function Remove-OwnedInstallFiles($Marker, [string]$TargetDir) {
  $target = Assert-SafeStatePath $TargetDir 'target'
  $files = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  foreach ($relative in @(Get-OwnedFileInventory $Marker $target)) { [void]$files.Add($relative) }
  foreach ($relative in @('panel.config.json', 'panel.log', 'panel.err.log')) { [void]$files.Add($relative) }
  $directories = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  foreach ($relative in @($files)) {
    $path = Get-OwnedFilePath $target $relative
    if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $path) -PathType Container) { throw "Refusing to delete an unexpected directory at an owned file path: $path" }
    if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $path) -PathType Leaf) { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $path) -Force -ErrorAction Stop }
    $parent = Split-Path -Parent $relative
    while ($parent) {
      [void]$directories.Add($parent)
      $next = Split-Path -Parent $parent
      if (-not $next -or $next -eq $parent) { break }
      $parent = $next
    }
  }
  # Prune only directories derived from owned files, and only while empty.
  # Unknown files and unknown directories are never followed or removed.
  foreach ($relative in @($directories | Sort-Object Length -Descending)) {
    $path = Get-OwnedFilePath $target $relative
    if (-not (Test-Path -LiteralPath (ConvertTo-FileSystemPath $path) -PathType Container)) { continue }
    if (@(Get-ChildItem -LiteralPath (ConvertTo-FileSystemPath $path) -Force -ErrorAction Stop).Count -eq 0) {
      Remove-Item -LiteralPath (ConvertTo-FileSystemPath $path) -Force -ErrorAction Stop
    }
  }
  $markerPath = Get-OwnedFilePath $target $MarkerName
  if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $markerPath) -PathType Leaf) { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $markerPath) -Force -ErrorAction Stop }
  # The install root is not an owned file, but it is safe to remove once every
  # owned entry and the marker are gone and the directory is completely empty.
  # Any unknown file or directory still prevents removal.
  $targetFileSystemPath = ConvertTo-FileSystemPath $target
  if ((Test-Path -LiteralPath $targetFileSystemPath -PathType Container) -and (@(Get-ChildItem -LiteralPath $targetFileSystemPath -Force -ErrorAction Stop).Count -eq 0)) {
    Remove-Item -LiteralPath $targetFileSystemPath -Force -ErrorAction Stop
  }
}

function Uninstall-Panel {
  Write-Step 'Removing ATProxy'
  Set-SafeUninstallLocation
  $target = Assert-SafeStatePath $TargetDir 'target'
  $marker = Read-OwnershipMarker $target $DataDir
  $data = Assert-SafeStatePath ([string]$marker.dataDir) 'data'
  $configPath = Join-Path $target 'panel.config.json'
  if ($marker.taskName) { Disable-OwnedTask ([string]$marker.taskName) $target ([string]$marker.installId) }
  $watchdogTask = if ($marker.taskName) { "$([string]$marker.taskName)-Watchdog" } else { '' }
  if ($watchdogTask) {
    $wdXml = Get-TaskXml $watchdogTask
    if ($null -ne $wdXml) {
      if (-not (Test-WatchdogTaskOwnership $wdXml $target ([string]$marker.installId))) { throw "Refusing to change unrelated scheduled task '$watchdogTask'." }
      $code = Invoke-Native 'schtasks.exe' @('/Change', '/TN', $watchdogTask, '/Disable')
      if ($code -ne 0) { throw "Could not disable watchdog task (exit $code)." }
    }
  }
  Stop-OwnedProcesses $target
  Export-InstallData $data $configPath $ExportPath -KeepData:$KeepData

  $errors = New-Object 'System.Collections.Generic.List[string]'
  if ($marker.taskName) { try { Remove-OwnedTask ([string]$marker.taskName) $target ([string]$marker.installId) } catch { $errors.Add($_.Exception.Message) } }
  if ($watchdogTask) {
    try {
      $wdXml = Get-TaskXml $watchdogTask
      if ($null -ne $wdXml) {
        if (-not (Test-WatchdogTaskOwnership $wdXml $target ([string]$marker.installId))) { throw "Refusing to delete unrelated scheduled task '$watchdogTask'." }
        $code = Invoke-Native 'schtasks.exe' @('/Delete', '/TN', $watchdogTask, '/F')
        if ($code -ne 0) { throw "Could not delete watchdog task (exit $code)." }
      }
    } catch { $errors.Add($_.Exception.Message) }
  }
  $profile = if ($marker.PSObject.Properties['firewallProfile']) { [string]$marker.firewallProfile } else { '' }
  try { Remove-OwnedFirewallRules $marker.firewallRules (Join-Path $target 'atproxy-engine.exe') $profile } catch { $errors.Add($_.Exception.Message) }
  try { Remove-StalePanelFirewallRules ([string]$marker.rulePrefix) (Join-Path $target 'node.exe') @([int]$Port) } catch { $errors.Add($_.Exception.Message) }
  $shortcut = Join-Path ([Environment]::GetFolderPath('Programs')) ([string]$marker.shortcutName)
  try { Remove-Shortcut $shortcut ([string]$marker.shortcutUrl) } catch { $errors.Add($_.Exception.Message) }
  if ($errors.Count -gt 0) { throw ('Uninstall stopped before file deletion: ' + ($errors -join '; ')) }

  $markerAgain = Read-OwnershipMarker $target $data
  if ($markerAgain.installId -ne $marker.installId) { throw 'Ownership marker changed during uninstall; refusing to delete files.' }
  Assert-NoReparsePath $target
  Remove-OwnedInstallFiles $markerAgain $target
  foreach ($relative in @('INITIAL-PASSWORD.txt', 'panel.log', 'panel.err.log')) {
    $artifact = Get-OwnedFilePath $data $relative
    if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $artifact) -PathType Leaf) { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $artifact) -Force -ErrorAction Stop }
  }
  Write-Ok "Owned application files removed; unknown files were preserved. Data remains at $data."
}

function Get-OwnedProcessState([string]$TargetDir) {
  $target = ConvertTo-CanonicalPath $TargetDir
  $nodeExe = Join-Path $target 'node.exe'
  $serverPath = Join-Path $target 'server.js'
  $engineExe = Join-Path $target 'atproxy-engine.exe'
  $panel = New-Object 'System.Collections.Generic.List[object]'
  $engine = New-Object 'System.Collections.Generic.List[object]'
  foreach ($process in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
    $kind = ''
    if (Test-OwnedPanelProcess $process $nodeExe $serverPath) { $kind = 'panel' }
    elseif (Test-OwnedEngineProcess $process $engineExe) { $kind = 'engine' }
    if (-not $kind) { continue }
    $parsed = @(Get-ProcessArguments ([string]$process.CommandLine))
    $arguments = if ($parsed.Count -gt 1) { @($parsed[1..($parsed.Count - 1)]) } else { @() }
    $record = [pscustomobject]@{ executable = [string]$process.ExecutablePath; arguments = @($arguments); commandLine = [string]$process.CommandLine }
    if ($kind -eq 'panel') { $panel.Add($record) } else { $engine.Add($record) }
  }
  return [pscustomobject]@{ Panel = @($panel.ToArray()); Engine = @($engine.ToArray()) }
}

function Get-FirewallRuleSnapshot($Rule, [bool]$Owned) {
  $portFilter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $Rule -ErrorAction SilentlyContinue
  $appFilter = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $Rule -ErrorAction SilentlyContinue
  $addressFilter = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $Rule -ErrorAction SilentlyContinue
  $interfaceFilter = Get-NetFirewallInterfaceTypeFilter -AssociatedNetFirewallRule $Rule -ErrorAction SilentlyContinue
  return [pscustomobject]@{
    owned = $Owned
    name = [string]$Rule.DisplayName
    direction = [string]$Rule.Direction
    action = [string]$Rule.Action
    protocol = if ($portFilter) { [string]$portFilter.Protocol } else { [string]$Rule.Protocol }
    localPort = if ($portFilter) { [string]$portFilter.LocalPort } else { [string]$Rule.LocalPort }
    profile = [string]$Rule.Profile
    enabled = [string]$Rule.Enabled
    program = if ($appFilter) { [string]$appFilter.Program } else { [string]$Rule.Program }
    localAddress = if ($addressFilter) { @($addressFilter.LocalAddress) } else { @('Any') }
    remoteAddress = if ($addressFilter) { @($addressFilter.RemoteAddress) } else { @('Any') }
    interfaceType = if ($interfaceFilter) { [string]$interfaceFilter.InterfaceType } else { 'Any' }
    edgeTraversalPolicy = [string]$Rule.EdgeTraversalPolicy
    description = [string]$Rule.Description
  }
}

function Test-FirewallSnapshotCurrent($Snapshot, $Rule) {
  if ($null -eq $Rule -or $null -eq $Snapshot) { return $false }
  $portFilter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $Rule -ErrorAction SilentlyContinue
  $appFilter = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $Rule -ErrorAction SilentlyContinue
  $addressFilter = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $Rule -ErrorAction SilentlyContinue
  $interfaceFilter = Get-NetFirewallInterfaceTypeFilter -AssociatedNetFirewallRule $Rule -ErrorAction SilentlyContinue
  if (-not $portFilter -or -not $appFilter -or -not $addressFilter -or -not $interfaceFilter) { return $false }
  $program = [string]$appFilter.Program
  $expectedProgram = [string]$Snapshot.program
  $programMatches = if ($expectedProgram -eq 'Any') { $program -eq 'Any' -or -not $program } elseif ($expectedProgram) { $program -and $program.Equals((ConvertTo-CanonicalPath $expectedProgram), [StringComparison]::OrdinalIgnoreCase) } else { -not $program }
  $localAddress = @($addressFilter.LocalAddress | ForEach-Object { [string]$_ })
  $remoteAddress = @($addressFilter.RemoteAddress | ForEach-Object { [string]$_ })
  return [string]$Rule.DisplayName -eq [string]$Snapshot.name -and [string]$Rule.Direction -eq [string]$Snapshot.direction -and
         [string]$Rule.Action -eq [string]$Snapshot.action -and
         [string]$portFilter.Protocol -eq [string]$Snapshot.protocol -and [string]$portFilter.LocalPort -eq [string]$Snapshot.localPort -and
         [string]$Rule.Profile -eq [string]$Snapshot.profile -and [string]$Rule.Enabled -eq [string]$Snapshot.enabled -and $programMatches -and
         ($localAddress -join ',') -ceq (@($Snapshot.localAddress) -join ',') -and
         ($remoteAddress -join ',') -ceq (@($Snapshot.remoteAddress) -join ',') -and
         [string]$interfaceFilter.InterfaceType -eq [string]$Snapshot.interfaceType -and
         [string]$Rule.EdgeTraversalPolicy -eq [string]$Snapshot.edgeTraversalPolicy -and
         [string]$Rule.Description -eq [string]$Snapshot.description
}

function Restore-FirewallSnapshot($Snapshot) {
  if (-not $Snapshot.owned) { return }
  $existing = @(Get-ExactFirewallRules ([string]$Snapshot.name))
  if ($existing.Count -gt 1) { throw "Multiple firewall rules named '$($Snapshot.name)' prevent rollback." }
  if ($existing.Count -eq 1) {
    if (Test-FirewallSnapshotCurrent $Snapshot $existing[0]) { return }
    throw "Firewall rule '$($Snapshot.name)' changed during installation; refusing to overwrite it during rollback."
  }
  $parameters = @{
    DisplayName = [string]$Snapshot.name
    Direction = [string]$Snapshot.direction
    Action = [string]$Snapshot.action
    Protocol = [string]$Snapshot.protocol
    LocalPort = [string]$Snapshot.localPort
    Profile = [string]$Snapshot.profile
    Enabled = [string]$Snapshot.enabled
    Description = [string]$Snapshot.description
  }
  if ($Snapshot.program -eq 'Any') { $parameters.Program = 'Any' } elseif ($Snapshot.program) { $parameters.Program = (ConvertTo-CanonicalPath ([string]$Snapshot.program)) }
  if (@($Snapshot.localAddress) -and (@($Snapshot.localAddress) -join ',') -ne 'Any') { $parameters.LocalAddress = @($Snapshot.localAddress) }
  if (@($Snapshot.remoteAddress) -and (@($Snapshot.remoteAddress) -join ',') -ne 'Any') { $parameters.RemoteAddress = @($Snapshot.remoteAddress) }
  if ($Snapshot.interfaceType -and $Snapshot.interfaceType -ne 'Any') { $parameters.InterfaceType = [string]$Snapshot.interfaceType }
  if ($Snapshot.PSObject.Properties['edgeTraversalPolicy'] -and $Snapshot.edgeTraversalPolicy -and $Snapshot.edgeTraversalPolicy -ne 'NotConfigured') { $parameters.EdgeTraversalPolicy = [string]$Snapshot.edgeTraversalPolicy }
  New-NetFirewallRule @parameters -ErrorAction Stop | Out-Null
  $created = @(Get-ExactFirewallRules ([string]$Snapshot.name))
  if ($created.Count -ne 1) { throw "Could not restore firewall rule '$($Snapshot.name)'." }
  if (-not (Test-FirewallSnapshotCurrent $Snapshot $created[0])) { throw "Restored firewall rule '$($Snapshot.name)' does not exactly match its snapshot." }
}

function New-InstallTransaction([string]$TargetDir, [string]$DataDir, $Manifest, $PreviousMarker, $ExistingConfig, [string]$InstallId, [string]$EngineConfigPath, [string[]]$TaskNames) {
  $target = Assert-SafeStatePath $TargetDir 'target'
  $data = Assert-SafeStatePath $DataDir 'data'
  $snapshotRoot = Join-Path $data ('.atproxy-transaction-' + [Guid]::NewGuid().ToString('N'))
  [void][IO.Directory]::CreateDirectory((ConvertTo-FileSystemPath $snapshotRoot))
  try {
  Set-SensitiveAcl $snapshotRoot
  $filesRoot = Join-Path $snapshotRoot 'files'
  [void][IO.Directory]::CreateDirectory((ConvertTo-FileSystemPath $filesRoot))
  $extraRoot = Join-Path $snapshotRoot 'extra'
  [void][IO.Directory]::CreateDirectory((ConvertTo-FileSystemPath $extraRoot))

  $relativeFiles = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  if ($PreviousMarker) { foreach ($relative in @(Get-OwnedFileInventory $PreviousMarker $target)) { [void]$relativeFiles.Add($relative) } }
  foreach ($entry in @($Manifest.files)) { [void]$relativeFiles.Add([string]$entry.path) }
  foreach ($relative in @('payload-manifest.json', $MarkerName, 'panel.config.json', 'panel.log', 'panel.err.log')) { [void]$relativeFiles.Add($relative) }
  if ($Manifest.mode -eq 'release') { [void]$relativeFiles.Add('release-metadata.ps1') }
  $fileRecords = New-Object 'System.Collections.Generic.List[object]'
  foreach ($relative in @($relativeFiles)) {
    $source = Get-OwnedFilePath $target $relative
    $existed = Test-Path -LiteralPath (ConvertTo-FileSystemPath $source) -PathType Leaf
    if (-not $existed -and (Test-Path -LiteralPath (ConvertTo-FileSystemPath $source) -PathType Container)) { throw "An owned file destination is unexpectedly a directory: $source" }
    $snapshot = Join-Path $filesRoot ($relative.Replace('/', '\'))
    if ($existed) {
      [void][IO.Directory]::CreateDirectory((ConvertTo-FileSystemPath (Split-Path -Parent $snapshot)))
      Copy-ProtectedFile $source $snapshot
    }
    $fileRecords.Add([pscustomobject]@{
      relative = $relative
      existed = $existed
      snapshot = if ($existed) { $snapshot } else { '' }
      sddl = if ($existed) { (Get-Acl -LiteralPath (ConvertTo-FileSystemPath $source) -ErrorAction Stop).Sddl } else { '' }
    })
  }

  $extraPaths = @($EngineConfigPath, (Join-Path $data 'INITIAL-PASSWORD.txt'), (Join-Path $data 'panel.log'), (Join-Path $data 'panel.err.log'))
  $extraRecords = New-Object 'System.Collections.Generic.List[object]'
  for ($i = 0; $i -lt $extraPaths.Count; $i++) {
    $source = ConvertTo-CanonicalPath $extraPaths[$i]
    $existed = Test-Path -LiteralPath (ConvertTo-FileSystemPath $source) -PathType Leaf
    $snapshot = Join-Path $extraRoot ("$i.bin")
    if ($existed) { Copy-ProtectedFile $source $snapshot }
    $extraRecords.Add([pscustomobject]@{
      path = $source
      existed = $existed
      snapshot = if ($existed) { $snapshot } else { '' }
      sddl = if ($existed) { (Get-Acl -LiteralPath (ConvertTo-FileSystemPath $source) -ErrorAction Stop).Sddl } else { '' }
    })
  }

  $taskSnapshots = New-Object 'System.Collections.Generic.List[object]'
  $runningTaskNames = New-Object 'System.Collections.Generic.List[string]'
  $seenTasks = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  foreach ($name in @($TaskNames)) {
    if ([string]::IsNullOrWhiteSpace($name) -or -not $seenTasks.Add([string]$name)) { continue }
    $xml = Get-TaskXml ([string]$name)
    if ($null -eq $xml) { continue }
    $owned = (Test-TaskOwnership $xml $target $InstallId) -or (Test-LegacyTaskOwnership $xml $target)
    $state = ''
    try { $state = [string](Get-ScheduledTask -TaskName ([string]$name) -ErrorAction Stop).State } catch { $state = '' }
    $settings = @($xml.GetElementsByTagName('Settings')) | Select-Object -First 1
    $enabled = $true
    if ($settings -and $settings[0].Enabled) { $enabled = [string]$settings[0].Enabled -ne 'false' }
    $taskSnapshots.Add([pscustomobject]@{ name = [string]$name; xml = $xml.OuterXml; enabled = $enabled; owned = $owned; state = $state })
    if ($owned -and $state -eq 'Running') { $runningTaskNames.Add([string]$name) }
  }

  $engineExe = Join-Path $target 'atproxy-engine.exe'
  $nodeExe = Join-Path $target 'node.exe'
  $profile = if ($PreviousMarker -and $PreviousMarker.PSObject.Properties['firewallProfile']) { [string]$PreviousMarker.firewallProfile } else { '' }
  $firewallSnapshots = New-Object 'System.Collections.Generic.List[object]'
  if ($PreviousMarker) {
    foreach ($owned in @($PreviousMarker.firewallRules)) {
      foreach ($rule in @(Get-ExactFirewallRules ([string]$owned.name))) {
        $isOwned = Test-FirewallRuleOwnership $rule ([string]$owned.name) ([int]$owned.port) $engineExe $profile
        $firewallSnapshots.Add((Get-FirewallRuleSnapshot $rule $isOwned))
      }
    }
  }
  if ($ExistingConfig) {
    $legacySpecs = @(
      @{ Name = 'ATProxy'; Port = [int]$ExistingConfig.port; Program = $nodeExe; Panel = $true },
      @{ Name = 'ATProxy HTTP'; Port = (Get-ListenPort ([string]$ExistingConfig.httpListen) 8080); Program = $engineExe; Panel = $false },
      @{ Name = 'ATProxy SOCKS5'; Port = (Get-ListenPort ([string]$ExistingConfig.socksListen) 1080); Program = $engineExe; Panel = $false }
    )
    foreach ($spec in $legacySpecs) {
      foreach ($rule in @(Get-ExactFirewallRules ([string]$spec.Name))) {
        if ($rule.Direction -ne 'Inbound' -or $rule.Action -ne 'Allow') { continue }
        $portFilter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue
        if ($null -eq $portFilter -or [string]$portFilter.Protocol -ne 'TCP' -or [string]$portFilter.LocalPort -ne [string]$spec.Port) { continue }
        $programMatches = Test-LegacyFirewallProgram $rule ([string]$spec.Program)
        if (-not $programMatches -and $spec.Panel) { continue }
        $firewallSnapshots.Add((Get-FirewallRuleSnapshot $rule $programMatches))
      }
    }
  }

  $transaction = [pscustomobject]@{
    target = $target
    data = $data
    snapshotRoot = $snapshotRoot
    targetExisted = Test-Path -LiteralPath (ConvertTo-FileSystemPath $target) -PathType Container
    dataExisted = Test-Path -LiteralPath (ConvertTo-FileSystemPath $data) -PathType Container
    targetSddl = if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $target) -PathType Container) { (Get-Acl -LiteralPath (ConvertTo-FileSystemPath $target) -ErrorAction Stop).Sddl } else { '' }
    dataSddl = ''
    files = @($fileRecords.ToArray())
    extraFiles = @($extraRecords.ToArray())
    taskSnapshots = @($taskSnapshots.ToArray())
    taskNames = @($TaskNames | Where-Object { $_ } | Select-Object -Unique)
    installId = $InstallId
    runningTaskNames = @($runningTaskNames.ToArray())
    firewallSnapshots = @($firewallSnapshots.ToArray())
    firewallProfile = $profile
    desiredFirewallSpecs = @()
    processState = Get-OwnedProcessState $target
    createdDataPaths = New-Object 'System.Collections.Generic.List[string]'
    seededFiles = New-Object 'System.Collections.Generic.List[string]'
    dataPathExisted = Test-Path -LiteralPath (ConvertTo-FileSystemPath (Join-Path $data 'data')) -PathType Container
    filterDirExisted = Test-Path -LiteralPath (ConvertTo-FileSystemPath (Join-Path $data 'Sites')) -PathType Container
    mutableStateSnapshotted = $false
    mutableFiles = @()
    mutableDirectories = @()
    aclSnapshots = @()
  }
  Write-JsonFile (Join-Path $snapshotRoot 'transaction.json') $transaction
  return $transaction
  } catch {
    try { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $snapshotRoot) -Recurse -Force -ErrorAction Stop } catch { Write-Warn "Could not remove incomplete transaction snapshot at $snapshotRoot" }
    throw
  }
}

function Save-InstallTransaction($Transaction) {
  Write-JsonFile (Join-Path $Transaction.snapshotRoot 'transaction.json') $Transaction
}

function Save-MutableStateDirectory([string]$Directory, [string]$SnapshotFilesRoot, $FileRecords, $DirectoryRecords) {
  $full = ConvertTo-CanonicalPath $Directory
  Assert-NoReparsePath $full
  $DirectoryRecords.Add([pscustomobject]@{
    path = $full
    existed = $true
    sddl = (Get-Acl -LiteralPath (ConvertTo-FileSystemPath $full) -ErrorAction Stop).Sddl
  })
  foreach ($item in @(Get-ChildItem -LiteralPath (ConvertTo-FileSystemPath $full) -Force -ErrorAction Stop)) {
    $itemPath = ConvertTo-CanonicalPath $item.FullName
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Refusing to snapshot a reparse point in mutable state: $itemPath" }
    if ($item.PSIsContainer) {
      Save-MutableStateDirectory $itemPath $SnapshotFilesRoot $FileRecords $DirectoryRecords
      continue
    }
    $snapshot = Join-Path $SnapshotFilesRoot ("$($FileRecords.Count).bin")
    Copy-ProtectedFile $itemPath $snapshot
    $FileRecords.Add([pscustomobject]@{
      path = $itemPath
      existed = $true
      snapshot = $snapshot
      sddl = (Get-Acl -LiteralPath (ConvertTo-FileSystemPath $itemPath) -ErrorAction Stop).Sddl
    })
  }
}

function Save-MutableStateSnapshot($Transaction) {
  if ($Transaction.mutableStateSnapshotted) { return }
  $mutableRoot = Join-Path $Transaction.snapshotRoot 'mutable'
  [void][IO.Directory]::CreateDirectory((ConvertTo-FileSystemPath $mutableRoot))
  Set-SensitiveAcl $mutableRoot
  $filesRoot = Join-Path $mutableRoot 'files'
  [void][IO.Directory]::CreateDirectory((ConvertTo-FileSystemPath $filesRoot))
  $fileRecords = New-Object 'System.Collections.Generic.List[object]'
  $directoryRecords = New-Object 'System.Collections.Generic.List[object]'
  $roots = @(
    [pscustomobject]@{ path = (Join-Path $Transaction.data 'data'); existed = [bool]$Transaction.dataPathExisted },
    [pscustomobject]@{ path = (Join-Path $Transaction.data 'Sites'); existed = [bool]$Transaction.filterDirExisted }
  )
  foreach ($root in $roots) {
    $rootPath = ConvertTo-CanonicalPath $root.path
    Assert-NoReparsePath $rootPath
    if ($root.existed) {
      # Recursive coverage includes atproxy.db, atproxy.db-wal,
      # atproxy.db-shm, and every mutable Sites list/export.
      Save-MutableStateDirectory $rootPath $filesRoot $fileRecords $directoryRecords
    } else {
      $directoryRecords.Add([pscustomobject]@{ path = $rootPath; existed = $false; sddl = '' })
    }
  }
  $Transaction.mutableFiles = @($fileRecords.ToArray())
  $Transaction.mutableDirectories = @($directoryRecords.ToArray())
  $Transaction.mutableStateSnapshotted = $true
  Save-InstallTransaction $Transaction
}

function Remove-NewMutableStateTree([string]$Directory, $KnownFiles, $KnownDirectories) {
  $full = ConvertTo-CanonicalPath $Directory
  if (-not (Test-Path -LiteralPath (ConvertTo-FileSystemPath $full) -PathType Container)) { return }
  Assert-NoReparsePath $full
  foreach ($item in @(Get-ChildItem -LiteralPath (ConvertTo-FileSystemPath $full) -Force -ErrorAction Stop)) {
    $itemPath = ConvertTo-CanonicalPath $item.FullName
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Refusing to roll back through a reparse point in mutable state: $itemPath" }
    if ($item.PSIsContainer) {
      Remove-NewMutableStateTree $itemPath $KnownFiles $KnownDirectories
    } elseif (-not $KnownFiles.Contains($itemPath)) {
      # The pre-install inventory proves this exact path was absent. No
      # wildcard, directory-wide claim, or unrecorded runtime file is removed.
      Remove-Item -LiteralPath (ConvertTo-FileSystemPath $itemPath) -Force -ErrorAction Stop
    }
  }
  if (-not $KnownDirectories.Contains($full) -and
      @(Get-ChildItem -LiteralPath (ConvertTo-FileSystemPath $full) -Force -ErrorAction Stop).Count -eq 0) {
    Remove-Item -LiteralPath (ConvertTo-FileSystemPath $full) -Force -ErrorAction Stop
  }
}

function Restore-MutableStateSnapshot($Transaction) {
  $knownFiles = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  $knownDirectories = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  foreach ($record in @($Transaction.mutableFiles)) { [void]$knownFiles.Add([string]$record.path) }
  foreach ($record in @($Transaction.mutableDirectories)) { [void]$knownDirectories.Add([string]$record.path) }
  $mutableRoots = @(
    (ConvertTo-CanonicalPath (Join-Path $Transaction.data 'data')),
    (ConvertTo-CanonicalPath (Join-Path $Transaction.data 'Sites'))
  )
  foreach ($root in $mutableRoots) {
    if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $root) -PathType Container) {
      Remove-NewMutableStateTree $root $knownFiles $knownDirectories
    }
  }

  $directories = @($Transaction.mutableDirectories | Sort-Object { ([string]$_.path).Length })
  foreach ($record in $directories) {
    $path = [string]$record.path
    $allowed = $false
    foreach ($root in $mutableRoots) { if (Test-PathWithin $path $root) { $allowed = $true; break } }
    if (-not $allowed) { throw "Mutable-state directory escapes the protected roots: $path" }
    Assert-NoReparsePath $path
    if ($record.existed) {
      if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $path) -PathType Leaf) { throw "Refusing to replace a mutable-state file with a directory: $path" }
      [void][IO.Directory]::CreateDirectory((ConvertTo-FileSystemPath $path))
      if ($record.sddl) { Set-AclFromSddl -Path $path -Sddl ([string]$record.sddl) }
    } elseif (Test-Path -LiteralPath (ConvertTo-FileSystemPath $path)) {
      if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $path) -PathType Leaf) {
        Remove-Item -LiteralPath (ConvertTo-FileSystemPath $path) -Force -ErrorAction Stop
      } elseif (@(Get-ChildItem -LiteralPath (ConvertTo-FileSystemPath $path) -Force -ErrorAction Stop).Count -eq 0) {
        Remove-Item -LiteralPath (ConvertTo-FileSystemPath $path) -Force -ErrorAction Stop
      } else { throw "Refusing to remove a nonempty directory that was absent before install: $path" }
    }
  }
  foreach ($record in @($Transaction.mutableFiles)) {
    $path = [string]$record.path
    $allowed = $false
    foreach ($root in $mutableRoots) { if (Test-PathWithin $path $root) { $allowed = $true; break } }
    if (-not $allowed) { throw "Mutable-state file escapes the protected roots: $path" }
    if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $path) -PathType Container) { throw "Refusing to replace a mutable-state directory with a file: $path" }
    [void][IO.Directory]::CreateDirectory((ConvertTo-FileSystemPath (Split-Path -Parent $path)))
    Copy-ProtectedFile ([string]$record.snapshot) $path
    if ($record.sddl) { Set-AclFromSddl -Path $path -Sddl ([string]$record.sddl) }
  }
}

function Start-TransactionProcess($Record, [string]$TargetDir) {
  $arguments = @($Record.arguments | ForEach-Object {
    if ($_ -match '[\s"]') { '"' + ([string]$_).Replace('"', '\"') + '"' } else { [string]$_ }
  })
  Start-Process -FilePath ([string]$Record.executable) -ArgumentList ($arguments -join ' ') -WorkingDirectory $TargetDir -WindowStyle Hidden -ErrorAction Stop | Out-Null
}

function Restore-OwnedProcessState($Transaction) {
  $state = $Transaction.processState
  $panelRunning = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { Test-OwnedPanelProcess $_ (Join-Path $Transaction.target 'node.exe') (Join-Path $Transaction.target 'server.js') })
  if ($panelRunning.Count -eq 0) {
    $startedByTask = $false
    foreach ($name in @($Transaction.runningTaskNames)) {
      $xml = Get-TaskXml ([string]$name)
      if ($null -eq $xml) { continue }
      $code = Invoke-Native 'schtasks.exe' @('/Run', '/TN', [string]$name)
      if ($code -ne 0) { throw "Could not restart prior running task '$name' (exit $code)." }
      $startedByTask = $true
      break
    }
    if (-not $startedByTask) {
      foreach ($record in @($state.Panel)) { Start-TransactionProcess $record $Transaction.target }
    }
    Start-Sleep -Milliseconds 750
  }
  $engineRunning = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { Test-OwnedEngineProcess $_ (Join-Path $Transaction.target 'atproxy-engine.exe') })
  if ($engineRunning.Count -eq 0) {
    foreach ($record in @($state.Engine)) { Start-TransactionProcess $record $Transaction.target }
  }
}

function Invoke-InstallTestFailure([string]$Phase) {
  $configured = [string]$env:ATP_INSTALL_TEST_FAIL_AFTER
  if ($configured -and $configured -eq $Phase) {
    throw "Controlled installer rollback requested after $Phase (ATP_INSTALL_TEST_FAIL_AFTER)."
  }
}

function Restore-InstallTransaction($Transaction) {
  $errors = New-Object 'System.Collections.Generic.List[string]'
  try { Stop-OwnedProcesses $Transaction.target } catch { $errors.Add($_.Exception.Message) }
  $critical = $errors.Count

  $orderedFiles = @($Transaction.files | Where-Object { $_.relative -ne $MarkerName })
  $orderedFiles += @($Transaction.files | Where-Object { $_.relative -eq $MarkerName })
  foreach ($record in @($orderedFiles)) {
    try {
      $path = Get-OwnedFilePath $Transaction.target ([string]$record.relative)
      if ($record.existed) {
        [void][IO.Directory]::CreateDirectory((ConvertTo-FileSystemPath (Split-Path -Parent $path)))
        Copy-ProtectedFile ([string]$record.snapshot) $path
        if ($record.sddl) { Set-AclFromSddl -Path $path -Sddl ([string]$record.sddl) }
      } elseif (Test-Path -LiteralPath (ConvertTo-FileSystemPath $path) -PathType Container) {
        throw "Refusing to remove unexpected directory during rollback: $path"
      } elseif (Test-Path -LiteralPath (ConvertTo-FileSystemPath $path) -PathType Leaf) {
        Remove-Item -LiteralPath (ConvertTo-FileSystemPath $path) -Force -ErrorAction Stop
      }
    } catch { $errors.Add("file $($record.relative): $($_.Exception.Message)") }
  }
  foreach ($record in @($Transaction.extraFiles)) {
    try {
      $path = [string]$record.path
      if ($record.existed) {
        Copy-ProtectedFile ([string]$record.snapshot) $path
        if ($record.sddl) { Set-AclFromSddl -Path $path -Sddl ([string]$record.sddl) }
      } elseif (Test-Path -LiteralPath (ConvertTo-FileSystemPath $path) -PathType Container) {
        throw "Refusing to remove unexpected state directory during rollback: $path"
      } elseif (Test-Path -LiteralPath (ConvertTo-FileSystemPath $path) -PathType Leaf) {
        Remove-Item -LiteralPath (ConvertTo-FileSystemPath $path) -Force -ErrorAction Stop
      }
    } catch { $errors.Add("state ${path}: $($_.Exception.Message)") }
  }

  if ($Transaction.PSObject.Properties['mutableStateSnapshotted'] -and $Transaction.mutableStateSnapshotted) {
    try { Restore-MutableStateSnapshot $Transaction } catch { $errors.Add("mutable database/list state: $($_.Exception.Message)") }
  }

  foreach ($path in @($Transaction.createdDataPaths | Sort-Object Length -Descending)) {
    try {
      if (-not (Test-PathWithin $path $Transaction.data) -or $path.Equals($Transaction.data, [StringComparison]::OrdinalIgnoreCase)) { continue }
      Assert-NoReparsePath $path
      if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $path) -PathType Container) {
        if (@(Get-ChildItem -LiteralPath (ConvertTo-FileSystemPath $path) -Force -ErrorAction Stop).Count -eq 0) { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $path) -Force -ErrorAction Stop }
      } elseif (Test-Path -LiteralPath (ConvertTo-FileSystemPath $path) -PathType Leaf) { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $path) -Force -ErrorAction Stop }
    } catch { $errors.Add("created data path ${path}: $($_.Exception.Message)") }
  }
  foreach ($path in $Transaction.seededFiles) {
    try {
      $full = Get-OwnedFilePath $Transaction.data ([string]$path)
      if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $full) -PathType Leaf) { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $full) -Force -ErrorAction Stop }
    } catch { $errors.Add("seeded list ${path}: $($_.Exception.Message)") }
  }

  foreach ($snapshot in @($Transaction.taskSnapshots)) {
    $name = [string]$snapshot.name
    try {
      if (-not $snapshot.owned) { continue }
      $current = Get-TaskXml $name
      if ($null -ne $current) {
        $description = @($current.GetElementsByTagName('Description')) | Select-Object -First 1
        $ours = $description -and $description.InnerText -like "*ATProxy install $($Transaction.installId)*"
        if (-not $ours -and -not (Test-LegacyTaskOwnership $current $Transaction.target) -and $current.OuterXml -ne [string]$snapshot.xml) { throw "Scheduled task '$name' changed ownership during installation." }
      }
      $temp = Join-Path $Transaction.snapshotRoot ('task-' + [Guid]::NewGuid().ToString('N') + '.xml')
      Write-ProtectedUnicodeText $temp ([string]$snapshot.xml)
      try {
        $code = Invoke-Native 'schtasks.exe' @('/Create', '/TN', $name, '/XML', $temp, '/F')
        if ($code -ne 0) { throw "Could not restore scheduled task '$name' (exit $code)." }
      } finally { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $temp) -Force -ErrorAction SilentlyContinue }
      if ($snapshot.enabled) { $code = Invoke-Native 'schtasks.exe' @('/Change', '/TN', $name, '/Enable') } else { $code = Invoke-Native 'schtasks.exe' @('/Change', '/TN', $name, '/Disable') }
      if ($code -ne 0) { throw "Could not restore enabled state for task '$name' (exit $code)." }
    } catch { $errors.Add("task ${name}: $($_.Exception.Message)") }
  }
  # A task created by this transaction had no prior snapshot. Remove it only
  # when its description still carries this exact install ID.
  foreach ($name in @($Transaction.taskNames)) {
    if (@($Transaction.taskSnapshots | Where-Object { $_.name -eq $name }).Count -gt 0) { continue }
    try {
      $current = Get-TaskXml ([string]$name)
      if ($null -eq $current) { continue }
      $description = @($current.GetElementsByTagName('Description')) | Select-Object -First 1
      if ($description -and $description.InnerText -like "*ATProxy install $($Transaction.installId)*") {
        $code = Invoke-Native 'schtasks.exe' @('/Delete', '/TN', [string]$name, '/F')
        if ($code -ne 0) { throw "Could not remove task created by failed install (exit $code)." }
      }
    } catch { $errors.Add("new task ${name}: $($_.Exception.Message)") }
  }

  foreach ($spec in @($Transaction.desiredFirewallSpecs)) {
    try {
      foreach ($rule in @(Get-ExactFirewallRules ([string]$spec.name))) {
        if (Test-FirewallRuleOwnership $rule ([string]$spec.name) ([int]$spec.port) (Join-Path $Transaction.target 'atproxy-engine.exe') ([string]$Transaction.firewallProfile)) {
          Remove-NetFirewallRule -InputObject $rule -ErrorAction Stop
        } else {
          throw "Rollback left firewall rule '$($spec.name)' in place because it failed ownership verification."
        }
      }
    } catch { $errors.Add("new firewall rule $($spec.name): $($_.Exception.Message)") }
  }
  foreach ($snapshot in @($Transaction.firewallSnapshots)) {
    try { Restore-FirewallSnapshot $snapshot } catch { $errors.Add("firewall $($snapshot.name): $($_.Exception.Message)") }
  }

  if ($Transaction.dataExisted) {
    try { if ($Transaction.dataSddl) { Set-AclFromSddl -Path $Transaction.data -Sddl ([string]$Transaction.dataSddl) } } catch { $errors.Add("data ACL: $($_.Exception.Message)") }
  }
  if ($Transaction.targetExisted) {
    try { if ($Transaction.targetSddl) { Set-AclFromSddl -Path $Transaction.target -Sddl ([string]$Transaction.targetSddl) } } catch { $errors.Add("target ACL: $($_.Exception.Message)") }
  } else {
    $directories = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($record in @($Transaction.files)) {
      $parent = Split-Path -Parent ([string]$record.relative)
      while ($parent) { [void]$directories.Add($parent); $parent = Split-Path -Parent $parent }
    }
    foreach ($relative in @($directories | Sort-Object Length -Descending)) {
      try {
        $path = Get-OwnedFilePath $Transaction.target $relative
        if ((Test-Path -LiteralPath (ConvertTo-FileSystemPath $path) -PathType Container) -and @(Get-ChildItem -LiteralPath (ConvertTo-FileSystemPath $path) -Force -ErrorAction Stop).Count -eq 0) { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $path) -Force -ErrorAction Stop }
      } catch { $errors.Add("empty directory ${relative}: $($_.Exception.Message)") }
    }
    try {
      if ((Test-Path -LiteralPath (ConvertTo-FileSystemPath $Transaction.target) -PathType Container) -and @(Get-ChildItem -LiteralPath (ConvertTo-FileSystemPath $Transaction.target) -Force -ErrorAction Stop).Count -eq 0) { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $Transaction.target) -Force -ErrorAction Stop }
    } catch { $errors.Add("fresh target cleanup: $($_.Exception.Message)") }
  }

  foreach ($message in @(Restore-TransactionAclSnapshots $Transaction)) { $errors.Add($message) }

  if ($errors.Count -eq $critical) {
    try { Restore-OwnedProcessState $Transaction } catch { $errors.Add("prior running state: $($_.Exception.Message)") }
  }
  return @($errors.ToArray())
}

if ($DefinitionsOnly) { return }

$PayloadDir = ConvertTo-CanonicalPath $PSScriptRoot
if (-not (Test-Path -LiteralPath (ConvertTo-FileSystemPath (Join-Path $PayloadDir 'server.js')))) {
  $candidate = Join-Path $PSScriptRoot 'build\payload'
  if (Test-Path -LiteralPath (ConvertTo-FileSystemPath (Join-Path $candidate 'server.js'))) { $PayloadDir = $candidate }
}

if ($Uninstall) {
  if (-not (Test-Admin)) { throw 'Run the uninstaller as administrator.' }
  # Direct invocation of the installed install.ps1 must also release its own
  # file before deletion. The normal wrapper already runs from a temp stage.
  $wrapperPath = Join-Path $PSScriptRoot 'uninstall.ps1'
  $invokedPath = [string]$MyInvocation.MyCommand.Path
  if ($invokedPath -and (Test-Path -LiteralPath (ConvertTo-FileSystemPath $wrapperPath) -PathType Leaf)) {
    $requestedTarget = Assert-SafeStatePath $TargetDir 'target'
    if (Test-PathWithin $invokedPath $requestedTarget) {
      & $wrapperPath -TargetDir $TargetDir -DataDir $DataDir -ExportPath $ExportPath -KeepData:$KeepData -Quiet:$Quiet
      exit $LASTEXITCODE
    }
  }
  $mutex = New-Object Threading.Mutex($false, 'Global\ATProxy-Installer')
  $mutexAcquired = $false
  try {
    try { $mutexAcquired = $mutex.WaitOne(300000) } catch [Threading.AbandonedMutexException] { $mutexAcquired = $true }
    if (-not $mutexAcquired) { throw 'Another ATProxy install, upgrade, or uninstall is already running.' }
    Uninstall-Panel
    exit 0
  } finally {
    if ($mutexAcquired) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
  }
}

if ($Verify) {
  & (Join-Path $PSScriptRoot 'verify.ps1') -TargetDir $TargetDir -DataDir $DataDir -Port $Port -TaskName $TaskName -RulePrefix $RulePrefix -Quiet:$Quiet -SkipTask:$NoTask -SkipFirewall:$NoFirewall -SkipHttp:($NoStart -or $NoTask) -SkipPorts:($NoStart -or $NoTask)
  exit $LASTEXITCODE
}

if (-not (Test-Admin)) { throw 'This installer must run as administrator.' }
$testFailAfter = [string]$env:ATP_INSTALL_TEST_FAIL_AFTER
if ($testFailAfter -and $testFailAfter -notin @('copy', 'task', 'start', 'verify')) { throw 'ATP_INSTALL_TEST_FAIL_AFTER must be copy, task, start, or verify.' }
if ($ResetPassword -and $Quiet) { throw '-ResetPassword cannot be used with -Quiet.' }
$TargetDir = Assert-SafeStatePath $TargetDir 'target'
Assert-NoReparsePath $TargetDir

$mutex = New-Object Threading.Mutex($false, 'Global\ATProxy-Installer')
$mutexAcquired = $false
try {
  try { $mutexAcquired = $mutex.WaitOne(300000) } catch [Threading.AbandonedMutexException] { $mutexAcquired = $true }
  if (-not $mutexAcquired) { throw 'Another ATProxy install, upgrade, or uninstall is already running.' }

  Write-Host ''
  Write-Host "  $AppName setup" -ForegroundColor White
  Write-Host '  ------------------------------------' -ForegroundColor DarkGray
  Write-Step 'Verifying the package contents'
  $manifestPath = Join-Path $PayloadDir 'payload-manifest.json'
  $requiredPayload = @('server.js', 'package.json', 'node.exe', 'atproxy-engine.exe', 'install.ps1', 'install.cmd', 'uninstall.ps1', 'uninstall.cmd', 'verify.ps1', 'watchdog.ps1', 'index.html', 'app.js', 'styles.css', 'atproxy-db.js', 'atproxy-normalize.js', 'atproxy-engine.js', 'Block.txt', 'Generate-ProxyPac.ps1', 'proxy.pac')
  $manifest = Assert-PayloadManifest $manifestPath $PayloadDir $requiredPayload
  $PanelVersion = [string]$manifest.version
  if ($manifest.mode -eq 'release') {
    $metadataPath = Join-Path $PayloadDir 'release-metadata.ps1'
    if (-not (Test-Path -LiteralPath $metadataPath -PathType Leaf)) { throw 'Release payload is missing signed release-metadata.ps1.' }
    $metadata = Read-ReleaseMetadata $metadataPath
    if ($metadata.schemaVersion -ne 1 -or $metadata.product -ne $ProductName -or $metadata.mode -ne 'release' -or
        $metadata.version -ne $PanelVersion -or $metadata.thumbprint -notmatch '^[0-9A-Fa-f]{40}$' -or $metadata.timestampUrl -notlike 'https://*' -or
        $metadata.payloadManifestSha256 -ne (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant() -or
        $metadata.engineSha256 -ne (Get-FileHash -LiteralPath (Join-Path $PayloadDir 'atproxy-engine.exe') -Algorithm SHA256).Hash.ToLowerInvariant() -or
        $metadata.nodeSha256 -ne (Get-FileHash -LiteralPath (Join-Path $PayloadDir 'node.exe') -Algorithm SHA256).Hash.ToLowerInvariant() -or
        $metadata.nodeVersion -ne $manifest.node.version) {
      throw 'Release metadata does not match the payload manifest, engine, or bundled Node.'
    }
    foreach ($relative in @('release-metadata.ps1', 'atproxy-engine.exe')) {
      $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $PayloadDir $relative)
      if ($signature.Status -ne 'Valid') { throw "Release file is not validly signed: $relative" }
      if ($signature.SignerCertificate.Thumbprint -ne $metadata.thumbprint) { throw "Release signer does not match metadata: $relative" }
    }
    $nodeSignature = Get-AuthenticodeSignature -LiteralPath (Join-Path $PayloadDir 'node.exe')
    if ($nodeSignature.Status -ne 'Valid') { throw 'Bundled Node.js does not have a valid distribution signature.' }
  } else {
    Write-Warn 'DEVELOPMENT BUILD: unsigned non-release package.'
  }
  Write-Ok "All $(@($manifest.files).Count) packaged files match SHA-256"
  $dependencyProblems = @(Test-InstallDependencies $PayloadDir $TargetDir (-not $NoFirewall))
  if ($dependencyProblems.Count -gt 0) { throw ("Dependency check failed: " + ($dependencyProblems -join " ")) }
  Write-Ok "Dependencies checked"

  $marker = $null
  $markerPath = Join-Path $TargetDir $MarkerName
  if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $markerPath)) { $marker = Read-OwnershipMarker $TargetDir $DataDir }
  $configPath = Join-Path $TargetDir 'panel.config.json'
  $existing = $null
  $fresh = $false
  if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $configPath)) {
    try {
      $existing = Get-Content -LiteralPath (ConvertTo-FileSystemPath $configPath) -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
      Assert-ExistingConfig $existing
    } catch {
      $safeData = if ($DataDir) { Assert-SafeStatePath $DataDir 'data' } elseif ($marker) { Assert-SafeStatePath $marker.dataDir 'data' } else { Join-Path $env:ProgramData 'ATProxy' }
      Backup-Config $configPath $safeData 'Existing panel config is malformed; refusing to reset it'
      throw
    }
  } elseif ($marker) {
    throw 'Ownership marker exists but panel.config.json is missing. Restore a protected backup before upgrading.'
  } elseif ((Test-Path -LiteralPath (ConvertTo-FileSystemPath $TargetDir)) -and @(Get-ChildItem -LiteralPath (ConvertTo-FileSystemPath $TargetDir) -Force -ErrorAction SilentlyContinue).Count -gt 0) {
    throw 'TargetDir is non-empty and has no ATProxy ownership marker or panel config. Choose an empty directory to avoid overwriting another product.'
  } else {
    $fresh = $true
  }

  $runtimeConfigPath = $null
  $runtimeConfigExisted = $false
  if ($marker) {
    $ownedDataDir = Assert-SafeStatePath ([string]$marker.dataDir) 'data'
    $runtimeConfigPath = Join-Path $ownedDataDir 'data\panel.config.json'
    if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $runtimeConfigPath) -PathType Leaf) {
      try {
        $runtimeExisting = Get-Content -LiteralPath (ConvertTo-FileSystemPath $runtimeConfigPath) -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        Assert-ExistingConfig $runtimeExisting
        $runtimeDataDir = [string]$runtimeExisting.dataDir
        if (-not [IO.Path]::IsPathRooted($runtimeDataDir)) { $runtimeDataDir = Join-Path $TargetDir $runtimeDataDir }
        $runtimeDataDir = Assert-SafeStatePath $runtimeDataDir 'runtime data'
        if (-not $runtimeDataDir.Equals((Join-Path $ownedDataDir 'data'), [StringComparison]::OrdinalIgnoreCase)) {
          throw 'Protected runtime panel config dataDir does not match the ownership marker.'
        }
        # The runtime file is authoritative after the first service start. Never
        # replace persisted password/settings changes with the stale app seed.
        $existing = $runtimeExisting
        $runtimeConfigExisted = $true
      } catch {
        Backup-Config $runtimeConfigPath $ownedDataDir 'Existing runtime panel config is invalid; refusing to reset it'
        throw
      }
    }
  }

  $legacyDataDir = $null; $legacyFilterDir = $null; $legacyEngineConfig = $null
  if ($existing -and $existing.dataDir) {
    $legacyDataDir = [string]$existing.dataDir
    if (-not [IO.Path]::IsPathRooted($legacyDataDir)) { $legacyDataDir = Join-Path $TargetDir $legacyDataDir }
    $legacyDataDir = Assert-SafeStatePath $legacyDataDir 'legacy data'
  }
  if ($existing -and $existing.filterDir) {
    $legacyFilterDir = [string]$existing.filterDir
    if (-not [IO.Path]::IsPathRooted($legacyFilterDir)) { $legacyFilterDir = Join-Path $TargetDir $legacyFilterDir }
    $legacyFilterDir = Assert-SafeStatePath $legacyFilterDir 'legacy filters'
  }
  if ($existing -and $existing.engineConfigPath) {
    $legacyEngineConfig = [string]$existing.engineConfigPath
    if (-not [IO.Path]::IsPathRooted($legacyEngineConfig)) { $legacyEngineConfig = Join-Path $TargetDir $legacyEngineConfig }
    $legacyEngineConfig = Assert-SafeStatePath $legacyEngineConfig 'legacy engine config'
  }
  if ($marker) {
    $DataDir = [string]$marker.dataDir
  } elseif ($DataDir) {
    $DataDir = Assert-SafeStatePath $DataDir 'data'
  } else {
    $DataDir = Assert-SafeStatePath (Join-Path $env:ProgramData 'ATProxy') 'data'
  }
  $DataDir = Assert-SafeStatePath $DataDir 'data'
  if (Test-PathWithin $DataDir $TargetDir -or Test-PathWithin $TargetDir $DataDir) { throw 'TargetDir and DataDir must be separate, non-nested paths.' }
  if ($fresh -and (Test-Path -LiteralPath (ConvertTo-FileSystemPath $DataDir)) -and @(Get-ChildItem -LiteralPath (ConvertTo-FileSystemPath $DataDir) -Force -ErrorAction SilentlyContinue).Count -gt 0) {
    throw "DataDir already exists and is not owned by this installation: $DataDir. Choose an empty DataDir; existing data is never adopted or overwritten."
  }
  $dataPath = Join-Path $DataDir 'data'
  $runtimeConfigPath = Join-Path $dataPath 'panel.config.json'
  $filterDir = Join-Path $DataDir 'Sites'
  $engineConfigPath = Join-Path $DataDir 'engine.config.json'
  $dataPathExisted = Test-Path -LiteralPath (ConvertTo-FileSystemPath $dataPath) -PathType Container
  $filterDirExisted = Test-Path -LiteralPath (ConvertTo-FileSystemPath $filterDir) -PathType Container
  if ($legacyDataDir -and (Test-PathWithin $dataPath $legacyDataDir -or Test-PathWithin $legacyDataDir $dataPath) -and
      -not $legacyDataDir.Equals($dataPath, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Legacy dataDir and the selected protected data directory must not be nested.'
  }
  if ($legacyFilterDir -and (Test-PathWithin $filterDir $legacyFilterDir -or Test-PathWithin $legacyFilterDir $filterDir) -and
      -not $legacyFilterDir.Equals($filterDir, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Legacy filterDir and the selected protected filter directory must not be nested.'
  }
  if (-not $marker) {
    # A legacy config is not proof that an unrelated protected database/list
    # tree belongs to this product. Reject nonempty migration destinations
    # before creating directories, changing ACLs, staging, or backing up data.
    $legacyDataStateSource = $null
    if ($legacyDataDir) {
      $legacyDataStateSource = $legacyDataDir
    } elseif ($existing -and (Test-Path -LiteralPath (ConvertTo-FileSystemPath (Join-Path $TargetDir 'data')) -PathType Container)) {
      $legacyDataStateSource = Join-Path $TargetDir 'data'
    }
    $legacyFilterStateSource = $null
    if ($legacyFilterDir) {
      $legacyFilterStateSource = $legacyFilterDir
    } elseif ($existing -and (Test-Path -LiteralPath (ConvertTo-FileSystemPath (Join-Path $TargetDir 'Sites')) -PathType Container)) {
      $legacyFilterStateSource = Join-Path $TargetDir 'Sites'
    }
    Assert-LegacyStateDestination $legacyDataStateSource $dataPath 'database state'
    Assert-LegacyStateDestination $legacyFilterStateSource $filterDir 'filter/list state'
  }
  $targetExisted = Test-Path -LiteralPath (ConvertTo-FileSystemPath $TargetDir) -PathType Container
  $dataDirExisted = Test-Path -LiteralPath (ConvertTo-FileSystemPath $DataDir) -PathType Container
  $dataDirSddl = if ($dataDirExisted) { (Get-Acl -LiteralPath (ConvertTo-FileSystemPath $DataDir) -ErrorAction Stop).Sddl } else { '' }

  if (-not $Port) {
    if ($existing -and $existing.port) { $Port = [int]$existing.port } else { $Port = 8090 }
  }
  if ($Port -lt 1 -or $Port -gt 65535) { throw 'Port must be between 1 and 65535.' }
  if (-not $HttpPort) { $HttpPort = Get-ListenPort $existing.httpListen 8080 }
  if (-not $SocksPort) { $SocksPort = Get-ListenPort $existing.socksListen 1080 }
  if ($HttpPort -lt 1 -or $HttpPort -gt 65535 -or $SocksPort -lt 1 -or $SocksPort -gt 65535) { throw 'Proxy ports must be between 1 and 65535.' }
  $httpEnabled = if ($existing -and $existing.PSObject.Properties['httpEnabled']) { [bool]$existing.httpEnabled } else { $true }
  $socksEnabled = if ($existing -and $existing.PSObject.Properties['socksEnabled']) { [bool]$existing.socksEnabled } else { $true }
  $activeProxyPorts = @()
  if ($httpEnabled) { $activeProxyPorts += $HttpPort }
  if ($socksEnabled) { $activeProxyPorts += $SocksPort }
  if ($fresh) {
    if (-not (Test-PortFree $Port $TargetDir)) { $Port = Resolve-FreePort ($Port + 1) $TargetDir }
    if ($httpEnabled -and -not (Test-PortFree $HttpPort $TargetDir)) { $HttpPort = Resolve-FreePort ($HttpPort + 1) $TargetDir }
    if ($socksEnabled -and -not (Test-PortFree $SocksPort $TargetDir)) { $SocksPort = Resolve-FreePort ($SocksPort + 1) $TargetDir }
  } else {
    foreach ($candidate in @(@($Port) + $activeProxyPorts)) {
      if (-not (Test-PortFree $candidate $TargetDir)) { throw "Configured TCP port $candidate is used by an unrelated process; free it or choose a new port explicitly." }
    }
  }
  if ($httpEnabled -and $socksEnabled -and $HttpPort -eq $SocksPort) { throw 'Enabled HTTP and SOCKS5 ports must be distinct.' }
  if (($httpEnabled -and $Port -eq $HttpPort) -or ($socksEnabled -and $Port -eq $SocksPort)) { throw 'The panel port must be distinct from enabled proxy ports.' }

  if ($Bind) { $managementBind = $Bind } elseif ($existing -and $existing.bind) { $managementBind = [string]$existing.bind } else { $managementBind = '127.0.0.1' }
  $tlsCert = if ($TlsCertPath) { Assert-SafeStatePath $TlsCertPath 'TLS certificate' } elseif ($existing) { [string]$existing.tlsCert } else { '' }
  $tlsKey = if ($TlsKeyPath) { Assert-SafeStatePath $TlsKeyPath 'TLS key' } elseif ($existing) { [string]$existing.tlsKey } else { '' }
  if ($tlsCert -and -not [IO.Path]::IsPathRooted($tlsCert)) { $tlsCert = Assert-SafeStatePath (Join-Path $TargetDir $tlsCert) 'TLS certificate' }
  if ($tlsKey -and -not [IO.Path]::IsPathRooted($tlsKey)) { $tlsKey = Assert-SafeStatePath (Join-Path $TargetDir $tlsKey) 'TLS key' }
  if ($tlsCert -or $tlsKey) {
    if (-not $tlsCert -or -not $tlsKey) { throw 'Both -TlsCertPath and -TlsKeyPath (or both existing tlsCert/tlsKey values) are required.' }
    if (-not (Test-Path -LiteralPath (ConvertTo-FileSystemPath $tlsCert) -PathType Leaf) -or -not (Test-Path -LiteralPath (ConvertTo-FileSystemPath $tlsKey) -PathType Leaf)) { throw 'TLS certificate or key file does not exist.' }
  }
  if (-not (Test-LoopbackBind $managementBind) -and (-not $tlsCert -or -not $tlsKey)) {
    throw "Non-loopback management bind '$managementBind' requires TLS. Supply -TlsCertPath and -TlsKeyPath, or use 127.0.0.1/::1."
  }
  $adminListen = if ($existing -and $existing.adminListen) { [string]$existing.adminListen } else { '127.0.0.1:18080' }
  if (-not (Test-LoopbackBind (Get-ListenHost $adminListen '127.0.0.1'))) {
    throw "The engine admin listener must remain loopback; non-loopback adminListen '$adminListen' is not allowed."
  }
  $adminPort = Get-ListenPort $adminListen 18080
  if ($adminPort -eq $Port -or ($httpEnabled -and $adminPort -eq $HttpPort) -or ($socksEnabled -and $adminPort -eq $SocksPort)) {
    throw 'The loopback engine admin port must be distinct from panel and enabled proxy ports.'
  }

  $installId = if ($marker) { [string]$marker.installId } else { [Guid]::NewGuid().ToString('D') }
  $shortId = $installId.Replace('-', '').Substring(0, 8)
  $effectiveTaskName = if ($NoTask) { '' } elseif ($TaskName) { $TaskName } elseif ($marker -and $marker.taskName) { [string]$marker.taskName } else { "ATProxy-$shortId" }
  $watchdogTaskName = if ($NoTask) { '' } else { "$effectiveTaskName-Watchdog" }
  $effectiveRulePrefix = if ($RulePrefix) { $RulePrefix } elseif ($marker) { [string]$marker.rulePrefix } else { "ATProxy-$shortId" }
  $shortcutName = if ($marker) { [string]$marker.shortcutName } else { "ATProxy-$shortId.url" }
  $scheme = if ($tlsCert) { 'https' } else { 'http' }
  $shortcutUrl = "${scheme}://localhost:$Port/"
  $previousFirewallProfile = if ($marker -and $marker.PSObject.Properties['firewallProfile'] -and $marker.firewallProfile) { [string]$marker.firewallProfile } else { '' }
  $effectiveFirewallProfile = if ($PSBoundParameters.ContainsKey('FirewallProfile')) { $FirewallProfile } elseif ($previousFirewallProfile) { $previousFirewallProfile } else { $FirewallProfile }
  # Assign an actual empty array. A PowerShell if statement that emits no
  # objects assigns $null, which would serialize as a one-element [null] array.
  $firewallRules = @()
  if (-not $NoFirewall) {
    $firewallRules = @(Get-ProxyFirewallSpecs ([pscustomobject]@{
      httpEnabled = $httpEnabled
      socksEnabled = $socksEnabled
    }) $effectiveRulePrefix $HttpPort $SocksPort)
  }
  $packageOwned = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  foreach ($entry in @($manifest.files)) { [void]$packageOwned.Add([string]$entry.path) }
  [void]$packageOwned.Add('payload-manifest.json')
  if ($manifest.mode -eq 'release') { [void]$packageOwned.Add('release-metadata.ps1') }
  if ($marker) { foreach ($relative in @(Get-OwnedFileInventory $marker $TargetDir)) { [void]$packageOwned.Add($relative) } }

  $stage = $null; $transaction = $null
  $installSucceeded = $false; $rollbackSucceeded = $false
  $createdStatePaths = New-Object 'System.Collections.Generic.List[string]'
  try {
    if (-not $dataDirExisted) { [void][IO.Directory]::CreateDirectory((ConvertTo-FileSystemPath $DataDir)) }
    # Defer DataDir ACL changes until transaction and descendant ACL snapshots
    # exist. Staging and recovery files are protected at creation time.
    foreach ($directory in @($dataPath, $filterDir)) {
      if (-not (Test-Path -LiteralPath (ConvertTo-FileSystemPath $directory) -PathType Container)) {
        [void][IO.Directory]::CreateDirectory((ConvertTo-FileSystemPath $directory))
        $createdStatePaths.Add($directory)
      }
    }

    Write-Step 'Staging and re-verifying the payload'
    $stage = Join-Path $DataDir ('.atproxy-stage-' + [Guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory((ConvertTo-FileSystemPath $stage))
    Set-SensitiveAcl $stage
    foreach ($entry in @($manifest.files)) {
      $relative = [string]$entry.path
      $source = Join-Path $PayloadDir ($relative.Replace('/', '\'))
      $destination = Get-OwnedFilePath $stage $relative
      [void][IO.Directory]::CreateDirectory((ConvertTo-FileSystemPath (Split-Path -Parent $destination)))
      Copy-Item -LiteralPath (ConvertTo-FileSystemPath $source) -Destination (ConvertTo-FileSystemPath $destination) -Force -ErrorAction Stop
    }
    Copy-Item -LiteralPath (ConvertTo-FileSystemPath $manifestPath) -Destination (ConvertTo-FileSystemPath (Join-Path $stage 'payload-manifest.json')) -Force -ErrorAction Stop
    if ($manifest.mode -eq 'release') { Copy-Item -LiteralPath (ConvertTo-FileSystemPath (Join-Path $PayloadDir 'release-metadata.ps1')) -Destination (ConvertTo-FileSystemPath (Join-Path $stage 'release-metadata.ps1')) -Force -ErrorAction Stop }
    $manifest = Assert-PayloadManifest (Join-Path $stage 'payload-manifest.json') $stage $requiredPayload
    Write-Ok "Staged $(@($manifest.files).Count) files match SHA-256"

    if ($existing) { Backup-Config $configPath $DataDir 'Backing up config before upgrade' }
    if ($runtimeConfigExisted) { Backup-Config $runtimeConfigPath $DataDir 'Backing up runtime config before upgrade' }
    $taskNames = @($effectiveTaskName, $watchdogTaskName, 'ATProxy')
    if ($marker -and $marker.taskName) { $taskNames += [string]$marker.taskName; $taskNames += "$([string]$marker.taskName)-Watchdog" }
    $transaction = New-InstallTransaction $TargetDir $DataDir $manifest $marker $existing $installId $engineConfigPath $taskNames
    $transaction.dataExisted = $dataDirExisted
    $transaction.dataSddl = $dataDirSddl
    $transaction.dataPathExisted = $dataPathExisted
    $transaction.filterDirExisted = $filterDirExisted
    $transaction.firewallProfile = $effectiveFirewallProfile
    $transaction.desiredFirewallSpecs = @($firewallRules)
    $transaction.createdDataPaths = $createdStatePaths
    # Stop the prior runtime before snapshotting or migrating SQLite/list state
    # so the main database, WAL, SHM, and Sites files form a consistent baseline.
    Stop-OwnedProcesses $TargetDir
    Save-MutableStateSnapshot $transaction
    Set-TransactionSensitiveAcl $transaction $DataDir

    if ($legacyDataDir) {
      if (-not $legacyDataDir.Equals($dataPath, [StringComparison]::OrdinalIgnoreCase)) { Copy-LegacyState $legacyDataDir $dataPath $transaction.createdDataPaths }
    } elseif ($existing -and (Test-Path -LiteralPath (ConvertTo-FileSystemPath (Join-Path $TargetDir 'data')))) {
      Copy-LegacyState (Join-Path $TargetDir 'data') $dataPath $transaction.createdDataPaths
    }
    if ($legacyEngineConfig) {
      if (-not $legacyEngineConfig.Equals($engineConfigPath, [StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath (ConvertTo-FileSystemPath $legacyEngineConfig) -PathType Leaf) -and -not (Test-Path -LiteralPath (ConvertTo-FileSystemPath $engineConfigPath))) {
        Copy-ProtectedFile $legacyEngineConfig $engineConfigPath
      }
    } elseif ($existing -and (Test-Path -LiteralPath (ConvertTo-FileSystemPath (Join-Path $TargetDir 'engine.config.json'))) -and -not (Test-Path -LiteralPath (ConvertTo-FileSystemPath $engineConfigPath))) {
      Copy-ProtectedFile (Join-Path $TargetDir 'engine.config.json') $engineConfigPath
    }
    if ($legacyFilterDir) {
      if (-not $legacyFilterDir.Equals($filterDir, [StringComparison]::OrdinalIgnoreCase)) { Copy-LegacyState $legacyFilterDir $filterDir $transaction.createdDataPaths }
    } elseif ($existing -and (Test-Path -LiteralPath (ConvertTo-FileSystemPath (Join-Path $TargetDir 'Sites')))) {
      Copy-LegacyState (Join-Path $TargetDir 'Sites') $filterDir $transaction.createdDataPaths
    }

    # Prefer the manifest-verified copy just staged into the install target: it
    # sits at the managed path, so a software-restriction policy that treats
    # user-writable locations as untrusted cannot strip the worker of the right
    # to write beside the database it is migrating.
    $databaseNode = Join-Path $PayloadDir "node.exe"
    $stagedNode = Join-Path $TargetDir "node.exe"
    if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $stagedNode) -PathType Leaf) { $databaseNode = $stagedNode }
    Invoke-DatabaseUpgrade $databaseNode (Join-Path $PayloadDir "atproxy-db.js") $dataPath

    $legacyTaskOwned = $false
    $removeLegacyTask = $false
    if ($NoTask -and $marker -and $marker.taskName) {
      Disable-OwnedTask ([string]$marker.taskName) $TargetDir $installId
      Remove-OwnedTask ([string]$marker.taskName) $TargetDir $installId
      Remove-WatchdogTaskIfOwned "$([string]$marker.taskName)-Watchdog" $TargetDir $installId
    } elseif (-not $NoTask -and $effectiveTaskName -and $marker) {
      $oldTaskName = [string]$marker.taskName
      if ($oldTaskName -and -not $oldTaskName.Equals($effectiveTaskName, [StringComparison]::OrdinalIgnoreCase)) {
        Disable-OwnedTask $oldTaskName $TargetDir $installId
        Remove-OwnedTask $oldTaskName $TargetDir $installId
        $oldWatchdog = "$oldTaskName-Watchdog"
        if (-not $oldWatchdog.Equals($watchdogTaskName, [StringComparison]::OrdinalIgnoreCase)) {
          Remove-WatchdogTaskIfOwned $oldWatchdog $TargetDir $installId
        }
      } else { Disable-OwnedTask $effectiveTaskName $TargetDir $installId }
    }

    # Legacy ATProxy task ownership is independent of the effective task name.
    # In particular, -NoTask must not leave an owned legacy task running.
    $legacyTask = Get-TaskXml 'ATProxy'
    if ($null -ne $legacyTask) {
      $legacyTaskOwned = (Test-TaskOwnership $legacyTask $TargetDir $installId) -or (Test-LegacyTaskOwnership $legacyTask $TargetDir)
      if ($legacyTaskOwned) {
        $code = Invoke-Native 'schtasks.exe' @('/Change', '/TN', 'ATProxy', '/Disable')
        if ($code -ne 0) { throw 'Could not disable the legacy ATProxy task.' }
        if ($NoTask) {
          $legacyAgain = Get-TaskXml 'ATProxy'
          if ($null -ne $legacyAgain) {
            if (-not ((Test-TaskOwnership $legacyAgain $TargetDir $installId) -or (Test-LegacyTaskOwnership $legacyAgain $TargetDir))) { throw 'Legacy task changed ownership; refusing to delete it.' }
            $code = Invoke-Native 'schtasks.exe' @('/Delete', '/TN', 'ATProxy', '/F')
            if ($code -ne 0) { throw "Could not delete the owned legacy task (exit $code)." }
          }
        } elseif (-not 'ATProxy'.Equals($effectiveTaskName, [StringComparison]::OrdinalIgnoreCase)) {
          $removeLegacyTask = $true
        }
      } elseif (-not $NoTask -and $effectiveTaskName -eq 'ATProxy') {
        throw 'Refusing to replace unrelated scheduled task ATProxy.'
      }
    }

    foreach ($legacySensitive in @($legacyDataDir, $legacyFilterDir, $legacyEngineConfig)) {
      if ($legacySensitive -and (Test-PathWithin $legacySensitive $TargetDir) -and (Test-Path -LiteralPath (ConvertTo-FileSystemPath $legacySensitive))) { Set-TransactionSensitiveAcl $transaction $legacySensitive }
    }

    Write-Step "Installing to $TargetDir"
    [void][IO.Directory]::CreateDirectory((ConvertTo-FileSystemPath $TargetDir))
    foreach ($entry in @($manifest.files)) {
      $relative = [string]$entry.path
      $source = Get-OwnedFilePath $stage $relative
      $destination = Get-OwnedFilePath $TargetDir $relative
      if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $destination) -PathType Container) { throw "Refusing to replace a directory with an owned file: $destination" }
      [void][IO.Directory]::CreateDirectory((ConvertTo-FileSystemPath (Split-Path -Parent $destination)))
      Copy-Item -LiteralPath (ConvertTo-FileSystemPath $source) -Destination (ConvertTo-FileSystemPath $destination) -Force -ErrorAction Stop
    }
    Copy-Item -LiteralPath (ConvertTo-FileSystemPath (Join-Path $stage 'payload-manifest.json')) -Destination (ConvertTo-FileSystemPath (Join-Path $TargetDir 'payload-manifest.json')) -Force -ErrorAction Stop
    if ($manifest.mode -eq 'release') { Copy-Item -LiteralPath (ConvertTo-FileSystemPath (Join-Path $stage 'release-metadata.ps1')) -Destination (ConvertTo-FileSystemPath (Join-Path $TargetDir 'release-metadata.ps1')) -Force -ErrorAction Stop }
    Save-InstallTransaction $transaction
    Invoke-InstallTestFailure 'copy'
    if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $configPath)) { Set-SensitiveAcl $configPath -ServiceReadOnly }
    Set-AppAcl $TargetDir @($manifest.files | ForEach-Object { [string]$_.path })
    Set-SensitiveAcl $configPath -ServiceReadOnly
    $nodeExe = Join-Path $TargetDir 'node.exe'
    $engineExe = Join-Path $TargetDir 'atproxy-engine.exe'
    $nodeVersion = Get-NodeVersion $nodeExe
    Write-Ok "Bundled Node.js $($nodeVersion.Text); no system Node fallback is used"

    foreach ($seeded in @(Seed-Sites $stage $filterDir $fresh)) { $transaction.seededFiles.Add((Split-Path -Leaf $seeded)) }
    $config = [ordered]@{}
    if ($existing) { foreach ($property in $existing.PSObject.Properties) { $config[$property.Name] = $property.Value } }
    $config.port = $Port
    $config.bind = $managementBind
    $config.dataDir = $dataPath
    $config.filterDir = $filterDir
    $config.engineConfigPath = $engineConfigPath
    $config.autostartTask = $effectiveTaskName
    $config.httpListen = Format-ListenAddress $existing.httpListen $HttpPort '0.0.0.0'
    $config.socksListen = Format-ListenAddress $existing.socksListen $SocksPort '0.0.0.0'
    $config.adminListen = $adminListen
    $config.tlsCert = $tlsCert
    $config.tlsKey = $tlsKey
    $config.allowInsecureRemote = $false
    if (-not $config.Contains('autoStartEngineOnBoot')) { $config.autoStartEngineOnBoot = $true }
    if (-not $config.Contains('httpEnabled')) { $config.httpEnabled = $true }
    if (-not $config.Contains('socksEnabled')) { $config.socksEnabled = $true }
    if ($fresh -or $ResetPassword) {
      $config.forcePasswordChange = $true
    } elseif ($existing -and $existing.PSObject.Properties['forcePasswordChange']) {
      $config.forcePasswordChange = [bool]$existing.forcePasswordChange
    } else {
      $config.forcePasswordChange = $false
    }
    $bootstrapSecret = $null
    $hasPasswordHash = $config.passwordHash -is [string] -and $config.passwordHash.Trim().Length -gt 0
    if ($ResetPassword) {
      $bootstrapSecret = Read-ConfirmedPassword
      $config.Remove('passwordHash')
    } elseif ($fresh -or (-not $hasPasswordHash -and -not $config.password)) {
      $bootstrapSecret = New-RandomPassword
      $config.forcePasswordChange = $true
    } elseif ($config.password -and -not $hasPasswordHash) { $bootstrapSecret = [string]$config.password }
    if ($bootstrapSecret) {
      # Hash before the service starts. The LocalService task can update the
      # protected runtime config but cannot create atomic-write temp files in
      # the read-only application directory.
      $config.passwordHash = Get-PanelPasswordHash $nodeExe (Join-Path $TargetDir 'atproxy-auth.js') $bootstrapSecret
      $config.Remove('password')
    } elseif ($hasPasswordHash) {
      # Never carry a legacy plaintext password forward when a hash exists.
      $config.Remove('password')
    }
    $runtimeConfigPath = Join-Path $dataPath 'panel.config.json'
    Write-JsonFile $configPath $config
    Write-JsonFile $runtimeConfigPath $config
    Set-SensitiveAcl $configPath -ServiceReadOnly
    Set-SensitiveAcl $runtimeConfigPath
    foreach ($logRoot in @($TargetDir, $DataDir)) {
      foreach ($logName in @('panel.log', 'panel.err.log')) {
        $logPath = Join-Path $logRoot $logName
        if (-not (Test-Path -LiteralPath (ConvertTo-FileSystemPath $logPath))) { New-SensitiveFile $logPath }
        Set-SensitiveAcl $logPath
      }
    }
    $bootstrapPath = Join-Path $DataDir 'INITIAL-PASSWORD.txt'
    if ($bootstrapSecret) {
      $bootstrapPath = Write-BootstrapCredential $DataDir $bootstrapSecret
      # Path only: quiet/unattended logs must never contain the password.
      Write-Host "  Initial panel credential file: $bootstrapPath" -ForegroundColor Yellow
      Write-Host '  The file is ACL-restricted; the password was not written to normal logs.' -ForegroundColor DarkGray
    } elseif ($existing -and $existing.passwordHash -and (Test-Path -LiteralPath (ConvertTo-FileSystemPath $bootstrapPath) -PathType Leaf)) {
      Remove-Item -LiteralPath (ConvertTo-FileSystemPath $bootstrapPath) -Force -ErrorAction Stop
    }
    $bootstrapSecret = $null

    $ownedMarker = New-OwnershipMarker $TargetDir $DataDir $installId $effectiveTaskName $effectiveRulePrefix $shortcutName $shortcutUrl $firewallRules $effectiveFirewallProfile @($packageOwned)
    Write-JsonFile $markerPath $ownedMarker
    Set-SensitiveAcl $markerPath
    Set-TransactionSensitiveAcl $transaction $DataDir
    if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $engineConfigPath)) { Set-SensitiveAcl $engineConfigPath }
    if ($tlsKey) { Set-SensitiveAcl $tlsKey }
    $previousRules = if ($marker) { $marker.firewallRules } else { @() }
    # Legacy rule cleanup is independent of whether new proxy rules are
    # requested. This also removes the old inbound panel rule after checking
    # its product name, direction, action, protocol, port, and program.
    if ($existing) {
      $legacyPanelPort = if ($existing.port) { [int]$existing.port } else { $Port }
      $legacyHttpPort = Get-ListenPort $existing.httpListen 8080
      $legacySocksPort = Get-ListenPort $existing.socksListen 1080
      Remove-LegacyFirewallRules $nodeExe $engineExe $legacyPanelPort $legacyHttpPort $legacySocksPort
    Remove-StalePanelFirewallRules $effectiveRulePrefix $nodeExe @([int]$Port, [int]$legacyPanelPort)
      Remove-LegacyShortcuts $legacyPanelPort
    }
    if ($NoFirewall) {
      Remove-OwnedFirewallRules $previousRules $engineExe $(if ($previousFirewallProfile) { $previousFirewallProfile } else { $effectiveFirewallProfile })
    } else {
      $firewallRules = Set-ProxyFirewallRules $engineExe $effectiveRulePrefix $HttpPort $SocksPort $effectiveFirewallProfile $previousRules $httpEnabled $socksEnabled $previousFirewallProfile
    }

    if (-not $NoTask) {
      Assert-TrustedServicePath $TargetDir
      Assert-TrustedServicePath $DataDir
      Install-StartupTask $nodeExe (Join-Path $TargetDir 'server.js') $effectiveTaskName $installId
      Install-WatchdogTask $TargetDir $watchdogTaskName $installId
      Write-Ok "Watchdog task '$watchdogTaskName' supervises the panel every minute."
      if ($removeLegacyTask) {
        $legacyAgain = Get-TaskXml 'ATProxy'
        if ($null -ne $legacyAgain) {
          if (-not ((Test-TaskOwnership $legacyAgain $TargetDir $installId) -or (Test-LegacyTaskOwnership $legacyAgain $TargetDir))) { throw 'Legacy task changed ownership; refusing to delete it.' }
          $code = Invoke-Native 'schtasks.exe' @('/Delete', '/TN', 'ATProxy', '/F')
          if ($code -ne 0) { throw "Could not delete the owned legacy task (exit $code)." }
        }
      }
      Write-Ok "Startup task '$effectiveTaskName' runs as NT AUTHORITY\SYSTEM."
    }
    Save-InstallTransaction $transaction
    Invoke-InstallTestFailure 'task'
    if ($NoShortcut -and $marker -and $marker.shortcutName) {
      Remove-Shortcut (Join-Path ([Environment]::GetFolderPath('Programs')) ([string]$marker.shortcutName)) ([string]$marker.shortcutUrl)
    }
    if (-not $NoShortcut) {
      $urlPath = Join-Path ([Environment]::GetFolderPath('Programs')) $shortcutName
      if (Test-Path -LiteralPath $urlPath) {
        $oldUrl = if ($marker) { [string]$marker.shortcutUrl } else { '' }
        if (-not $oldUrl) { throw "Refusing to overwrite unrelated shortcut: $urlPath" }
        Remove-Shortcut $urlPath $oldUrl
      }
      "[InternetShortcut]`r`nURL=$shortcutUrl`r`n" | Set-Content -LiteralPath $urlPath -Encoding ASCII -ErrorAction Stop
    }

    $runtimeStarted = $false
    if (-not $NoStart) {
      if (-not $NoTask -and $effectiveTaskName) {
        Write-Step 'Starting the panel and engine'
        Stop-OwnedProcesses $TargetDir
        $code = Invoke-Native 'schtasks.exe' @('/Run', '/TN', $effectiveTaskName)
        if ($code -ne 0) { throw "Could not start the owned startup task '$effectiveTaskName' (exit $code)." }
        Start-Sleep -Milliseconds 1500
        $runtimeStarted = $true
        Save-InstallTransaction $transaction
        Invoke-InstallTestFailure 'start'
      } else {
        Write-Warn 'Automatic start suppressed: -NoTask (or no owned startup task) provides no safe elevated host.'
      }
    }

    Write-Step 'Verifying the installation'
    & (Join-Path $PSScriptRoot 'verify.ps1') -TargetDir $TargetDir -DataDir $DataDir -Port $Port -TaskName $effectiveTaskName -RulePrefix $effectiveRulePrefix -Quiet:$Quiet -SkipTask:$NoTask -SkipFirewall:$NoFirewall -SkipHttp:(-not $runtimeStarted) -SkipPorts:(-not $runtimeStarted)
    $verifyExit = $LASTEXITCODE
    if ($verifyExit -ne 0) { throw "Installation verification failed (exit $verifyExit). Review the errors above; rollback will restore the prior state." }
    Save-InstallTransaction $transaction
    Invoke-InstallTestFailure 'verify'
    if (-not $Quiet) {
      Write-Host ''
      Write-Host "  Ready. Open $shortcutUrl" -ForegroundColor Green
      if ($httpEnabled) { Write-Host "  HTTP Proxy: $HttpPort" -ForegroundColor Green }
      if ($socksEnabled) { Write-Host "  SOCKS5 Proxy: $SocksPort" -ForegroundColor Green }
      Write-Host '  No inbound panel firewall rule was created. Proxy rules follow the effective configuration.' -ForegroundColor DarkGray
      Write-Host ''
    }
    if ($runtimeStarted -and -not $NoBrowser -and -not $Quiet) { Start-Process $shortcutUrl -ErrorAction Stop }
    $installSucceeded = $true
    exit 0
  } catch {
    $failure = $_
    $rollbackErrors = @()
    if ($transaction) {
      try {
        $rollbackErrors = @(Restore-InstallTransaction $transaction)
        $rollbackSucceeded = $rollbackErrors.Count -eq 0
      } catch { $rollbackErrors = @($_.Exception.Message) }
    } else {
      $rollbackSucceeded = $true
      if ($dataDirExisted -and $dataDirSddl) {
        try { Set-AclFromSddl -Path $DataDir -Sddl $dataDirSddl } catch { $rollbackErrors += $_.Exception.Message; $rollbackSucceeded = $false }
      }
    }
    foreach ($message in @($rollbackErrors)) { Write-Warn "Rollback issue: $message" }
    if ($rollbackSucceeded) { throw "Installation failed: $($failure.Exception.Message) Previous installation/running state was restored." }
    if ($transaction) { Write-Warn "Rollback is incomplete; protected recovery snapshot retained at $($transaction.snapshotRoot)" }
    throw "Installation failed: $($failure.Exception.Message) Rollback was incomplete; review the errors above."
  } finally {
    try { if ($stage -and (Test-Path -LiteralPath (ConvertTo-FileSystemPath $stage))) { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $stage) -Recurse -Force -ErrorAction Stop } } catch { Write-Warn "Could not remove payload staging directory: $($_.Exception.Message)" }
    if ($transaction -and ($installSucceeded -or $rollbackSucceeded)) {
      try { if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $transaction.snapshotRoot)) { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $transaction.snapshotRoot) -Recurse -Force -ErrorAction Stop } } catch { Write-Warn "Could not remove transaction snapshot: $($_.Exception.Message)" }
    }
    if (-not $dataDirExisted -and -not $installSucceeded -and ($rollbackSucceeded -or -not $transaction)) {
      foreach ($path in @($createdStatePaths | Sort-Object Length -Descending)) {
        try {
          if (Test-Path -LiteralPath (ConvertTo-FileSystemPath $path) -PathType Container) {
            if (@(Get-ChildItem -LiteralPath (ConvertTo-FileSystemPath $path) -Force -ErrorAction Stop).Count -eq 0) { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $path) -Force -ErrorAction SilentlyContinue }
          }
        } catch { }
      }
      try {
        if ((Test-Path -LiteralPath (ConvertTo-FileSystemPath $DataDir) -PathType Container) -and @(Get-ChildItem -LiteralPath (ConvertTo-FileSystemPath $DataDir) -Force -ErrorAction Stop).Count -eq 0) { Remove-Item -LiteralPath (ConvertTo-FileSystemPath $DataDir) -Force -ErrorAction SilentlyContinue }
      } catch { }
    }
  }
} finally {
  if ($mutexAcquired) { $mutex.ReleaseMutex() }
  $mutex.Dispose()
}
