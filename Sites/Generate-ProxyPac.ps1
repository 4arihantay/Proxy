#Requires -Version 5.1
<#
.SYNOPSIS
Generates a proxy.pac file from India/USA domain lists.

.DESCRIPTION
Proxy endpoints are mandatory so the generated file never silently points
remote clients at 127.0.0.1. The control panel uses its native generator for
normal operation; this script remains available for standalone deployments.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
  [Parameter(Mandatory = $true)]
  [string]$IndiaProxy,

  [Parameter(Mandatory = $true)]
  [string]$UsaProxy,

  [ValidatePattern('^(DIRECT|PROXY .+)$')]
  [string]$DefaultReturn = 'DIRECT',

  [string]$IndiaListFile = 'india-sites.txt',
  [string]$UsaListFile = 'usa-sites.txt',
  [string]$OutputPacFile = 'proxy.pac'
)

$ErrorActionPreference = 'Stop'
$ScriptFolder = $PSScriptRoot

function Test-ProxyEndpoint {
  param([Parameter(Mandatory = $true)][string]$Value)

  if ($Value -notmatch '^(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+):(\d{1,5})$') {
    throw "Invalid proxy endpoint '$Value'. Expected host:port or [IPv6]:port."
  }
  $port = [int]$Matches[1]
  if ($port -lt 1 -or $port -gt 65535) {
    throw "Invalid proxy port in '$Value'."
  }

  $hostText = $Value.Substring(0, $Value.LastIndexOf(':'))
  if ($hostText.StartsWith('[')) {
    $addressText = $hostText.Substring(1, $hostText.Length - 2)
    $parsedAddress = $null
    if (-not [System.Net.IPAddress]::TryParse($addressText, [ref]$parsedAddress) -or
        $parsedAddress.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
      throw "Invalid IPv6 proxy endpoint '$Value'."
    }
  } else {
    foreach ($label in $hostText.Split('.')) {
      if ($label.Length -gt 63 -or $label -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$') {
        throw "Invalid proxy hostname in '$Value'."
      }
    }
  }
}

function Resolve-InputPath {
  param([Parameter(Mandatory = $true)][string]$Name)

  $path = Join-Path $ScriptFolder $Name
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
    throw "Input list not found: $path"
  }
  return $path
}

function Convert-ToDomainList {
  param([Parameter(Mandatory = $true)][string]$FilePath)

  $fileName = Split-Path -Leaf $FilePath
  $raw = Get-Content -LiteralPath $FilePath -Raw -Encoding UTF8
  if ([string]::IsNullOrWhiteSpace($raw)) { return @() }

  # Remove separator/zero-width/mojibake characters introduced by copy/paste.
  $raw = $raw -replace "[\p{Z}\u200B\uFEFF\u00A0\u00C2]", ""
  $raw = $raw -replace "`r", "`n"
  $raw = $raw -replace "[;,]", "`n"
  $raw = $raw -replace "\*", "`n"

  $domains = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  foreach ($line in ($raw -split "`n")) {
    $item = $line.Trim()
    if ([string]::IsNullOrWhiteSpace($item) -or $item.StartsWith('#') -or $item.StartsWith('//')) {
      continue
    }

    $item = ($item -split "\s+#")[0].Trim()
    $item = ($item -split "\s+//")[0].Trim()
    $item = $item.Trim('"').Trim("'").Trim().ToLowerInvariant()
    $item = $item -replace "^(?:https?|ftp)://", ""
    $item = ($item -split '/')[0]
    $item = ($item -split '\?')[0]
    $item = $item -replace ":\d+$", ""
    $item = $item -replace "\.$", ""
    $item = $item -replace "\s", ""

    if ([string]::IsNullOrWhiteSpace($item)) { continue }
    if ($item -match "^\d{1,3}(\.\d{1,3}){3}$") {
      throw "${fileName}: IP entry '$item' is not valid in this domain-based list. Use a domain name."
    }

    $hasSuffixPrefix = $item.StartsWith('.')
    $candidate = $item.TrimStart('.')
    $labels = $candidate.Split('.')
    $labelPattern = '^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$'
    $valid = $candidate.Length -le 253 -and
             $labels.Count -le 127 -and
             ($hasSuffixPrefix -or $labels.Count -ge 2) -and
             ($labels[$labels.Count - 1] -match '[a-z]')
    if ($valid) {
      foreach ($label in $labels) {
        if ($label.Length -gt 63 -or $label -notmatch $labelPattern) { $valid = $false; break }
      }
    }

    if (-not $valid) {
      throw "${fileName}: invalid entry '$item'. Correct the list before generating a PAC file."
    }

    [void]$domains.Add($item)
  }

  return @($domains | Sort-Object)
}

function Convert-ToJsArray {
  param(
    [string[]]$Domains,
    [Parameter(Mandatory = $true)][string]$ArrayName
  )

  $lines = New-Object 'System.Collections.Generic.List[string]'
  $lines.Add("var $ArrayName = [")
  for ($i = 0; $i -lt $Domains.Count; $i++) {
    $domain = $Domains[$i].Replace('\', '\\').Replace('"', '\"')
    $comma = if ($i -lt ($Domains.Count - 1)) { ',' } else { '' }
    $lines.Add('    "' + $domain + '"' + $comma)
  }
  $lines.Add('];')
  return ($lines -join "`r`n")
}

Test-ProxyEndpoint $IndiaProxy
Test-ProxyEndpoint $UsaProxy
if ($DefaultReturn -ne 'DIRECT') {
  $DefaultReturn = $DefaultReturn.Trim()
  if ($DefaultReturn -match '^PROXY\s+(.+)$') {
    Test-ProxyEndpoint $Matches[1]
  } else {
    throw "Invalid DefaultReturn '$DefaultReturn'. Use DIRECT or PROXY host:port without a DIRECT fallback."
  }
}

$indiaListPath = Resolve-InputPath $IndiaListFile
$usaListPath = Resolve-InputPath $UsaListFile
$outputPath = Join-Path $ScriptFolder $OutputPacFile

$indiaDomains = @(Convert-ToDomainList -FilePath $indiaListPath)
$usaDomains = @(Convert-ToDomainList -FilePath $usaListPath)
$overlap = @($indiaDomains | Where-Object { $usaDomains -contains $_ })

$indiaArrayJs = Convert-ToJsArray -Domains $indiaDomains -ArrayName 'indiaSites'
$usaArrayJs = Convert-ToJsArray -Domains $usaDomains -ArrayName 'usaSites'
$generatedTime = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

$pacContent = @"
/*
Generated by Generate-ProxyPac.ps1
Generated time: $generatedTime
India proxy: $IndiaProxy
USA proxy: $UsaProxy
India domains: $($indiaDomains.Count)
USA domains: $($usaDomains.Count)
*/

$indiaArrayJs

$usaArrayJs

function normalizeHost(host) {
  return host.toLowerCase().replace(/\.$/, '');
}

function domainMatch(host, rule) {
  host = normalizeHost(host);
  rule = normalizeHost(rule).replace(/^\./, '');
  return host === rule || (host.length > rule.length && host.slice(-(rule.length + 1)) === '.' + rule);
}

function listMatch(host, list) {
  for (var i = 0; i < list.length; i++) {
    if (domainMatch(host, list[i])) return true;
  }
  return false;
}

function isIpAddress(host) {
  var value = host.charAt(0) === '[' ? host.slice(1, -1) : host;
  if (value.indexOf(':') >= 0) return /^[0-9a-f:.]+$/i.test(value);
  var parts = value.split('.');
  if (parts.length !== 4) return false;
  for (var i = 0; i < parts.length; i++) {
    if (!/^\d{1,3}$/.test(parts[i]) || Number(parts[i]) > 255) return false;
  }
  return true;
}

function FindProxyForURL(url, host) {
  host = normalizeHost(host);

  if (isIpAddress(host)) {
    var ip = host.charAt(0) === '[' ? host.slice(1, -1) : host;
    var localV6 = ip === '::1' || /^f[cd][0-9a-f]{2}:/.test(ip) || /^fe[89ab][0-9a-f]:/.test(ip);
    if (localV6) return 'DIRECT';
    if (ip.indexOf(':') < 0 &&
        (isInNet(ip, '10.0.0.0', '255.0.0.0') ||
         isInNet(ip, '100.64.0.0', '255.192.0.0') ||
         isInNet(ip, '127.0.0.0', '255.0.0.0') ||
         isInNet(ip, '169.254.0.0', '255.255.0.0') ||
         isInNet(ip, '172.16.0.0', '255.240.0.0') ||
         isInNet(ip, '192.168.0.0', '255.255.0.0'))) {
      return 'DIRECT';
    }
    return '$DefaultReturn';
  }

  if (isPlainHostName(host)) return 'DIRECT';
  if (listMatch(host, indiaSites)) return 'PROXY $IndiaProxy';
  if (listMatch(host, usaSites)) return 'PROXY $UsaProxy';
  return '$DefaultReturn';
}
"@

if ($PSCmdlet.ShouldProcess($outputPath, 'Generate proxy.pac')) {
  $tempPath = $outputPath + '.tmp-' + $PID
  try {
    [System.IO.File]::WriteAllText($tempPath, $pacContent, (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $tempPath -Destination $outputPath -Force
  } finally {
    if (Test-Path -LiteralPath $tempPath) { Remove-Item -LiteralPath $tempPath -Force }
  }

  if ($overlap.Count -gt 0) {
    Write-Warning ("$($overlap.Count) domain(s) occur in both lists and will use the India proxy.")
  }

  Write-Host "PAC file generated: $outputPath"
  Write-Host "India domains: $($indiaDomains.Count); USA domains: $($usaDomains.Count)"
}
