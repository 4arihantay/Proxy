#Requires -Version 5.1
<#
  Dependency-free static/function tests. This file loads only function
  definitions from install.ps1; it never executes setup, uninstall, a build,
  a service/task/firewall change, or an installer.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$script:Passed = 0
function Assert-True($Condition, [string]$Message) {
  if (-not $Condition) { throw "ASSERTION FAILED: $Message" }
  $script:Passed++
}
function Assert-Throws([scriptblock]$Action, [string]$Message) {
  $threw = $false
  try { & $Action | Out-Null } catch { $threw = $true }
  Assert-True $threw $Message
}
function Write-TestFile([string]$Path, [string]$Content = 'test') {
  [IO.File]::WriteAllText($Path, $Content, (New-Object Text.UTF8Encoding($false)))
}
function New-TestManifest([string]$Root, $Files, [int]$SchemaVersion = 1) {
  $entries = @()
  foreach ($file in @($Files)) {
    $path = [string]$file.path
    $content = if ($null -ne $file.content) { [string]$file.content } else { 'test' }
    $full = Join-Path $Root ($path.Replace('/', '\'))
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $full))
    Write-TestFile $full $content
    $entries += [pscustomobject]@{
      path = $path
      sha256 = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()
      size = (Get-Item -LiteralPath $full).Length
    }
  }
  $manifest = [ordered]@{
    schemaVersion = $SchemaVersion
    name = 'ATProxy'
    version = '4.2.0'
    mode = 'development'
    files = @($entries)
  }
  $path = Join-Path $Root 'payload-manifest.json'
  [IO.File]::WriteAllText($path, ($manifest | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
  return $path
}

$installerPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'install.ps1'
$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($installerPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) { throw ("Installer parse errors: " + (($parseErrors | ForEach-Object { $_.Message }) -join '; ')) }
$definitions = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)
foreach ($definition in $definitions) { . ([scriptblock]::Create($definition.Extent.Text)) }
# Constants normally initialized by install.ps1 before its DefinitionsOnly return.
$ProductName = 'ATProxy'; $PanelVersion = '4.2.0'; $MarkerName = '.atproxy-owner.json'
$LocalServiceSid = 'S-1-5-19'; $SystemSid = 'S-1-5-18'; $AdministratorsSid = 'S-1-5-32-544'
$UsersSid = 'S-1-5-32-545'; $AuthenticatedUsersSid = 'S-1-5-11'; $EveryoneSid = 'S-1-1-0'

$temp = Join-Path $env:TEMP ('ATProxy-validation-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($temp)
try {
  # ---------------------------------------------------------------- manifest schema/path/hash
  $payload = Join-Path $temp 'payload'
  [void][IO.Directory]::CreateDirectory($payload)
  $valid = New-TestManifest $payload @(
    @{ path = 'a.txt'; content = 'alpha' },
    @{ path = 'dir/b.txt'; content = 'beta' }
  )
  $manifest = Assert-PayloadManifest $valid $payload @('a.txt')
  Assert-True ($manifest.files.Count -eq 2) 'valid sorted manifest is accepted'

  $outside = Join-Path $temp 'outside.txt'
  $outsideContent = 'do-not-touch'
  Write-TestFile $outside $outsideContent
  $outsideHash = (Get-FileHash -LiteralPath $outside -Algorithm SHA256).Hash
  # Build the hostile manifest inside the payload without letting the fixture
  # helper write through ../ before the preservation baseline is checked.
  $traversal = New-TestManifest $payload @(@{ path = 'placeholder.txt' })
  $object = Get-Content -LiteralPath $traversal -Raw | ConvertFrom-Json
  $object.files[0].path = '../outside.txt'
  [IO.File]::WriteAllText($traversal, ($object | ConvertTo-Json -Depth 5))
  Assert-Throws { Assert-PayloadManifest $traversal $payload } 'parent traversal is rejected'
  Assert-True ((Get-FileHash -LiteralPath $outside -Algorithm SHA256).Hash -ceq $outsideHash) 'traversal rejection preserved the exact outside-file hash'
  Assert-True ([IO.File]::ReadAllText($outside) -ceq $outsideContent) 'traversal rejection preserved the exact outside-file content'

  foreach ($badPath in @('C:\absolute.txt', '\\server\share\file.txt', 'dir\file.txt', '/absolute.txt', 'dir//file.txt', './file.txt', 'dir/../file.txt', 'dir/file:.txt', 'CON.txt')) {
    $bad = New-TestManifest $payload @(@{ path = 'placeholder.txt' })
    $object = Get-Content -LiteralPath $bad -Raw | ConvertFrom-Json
    $object.files[0].path = $badPath
    [IO.File]::WriteAllText($bad, ($object | ConvertTo-Json -Depth 5))
    Assert-Throws { Assert-PayloadManifest $bad $payload } "non-canonical manifest path is rejected: $badPath"
  }
  $duplicate = New-TestManifest $payload @(@{ path = 'Same.txt' }, @{ path = 'same.txt' })
  Assert-Throws { Assert-PayloadManifest $duplicate $payload } 'case-insensitive duplicate paths are rejected'
  $unsorted = New-TestManifest $payload @(@{ path = 'z.txt' }, @{ path = 'a.txt' })
  Assert-Throws { Assert-PayloadManifest $unsorted $payload } 'unsorted manifests are rejected'
  $badSchema = New-TestManifest $payload @(@{ path = 'a.txt' }) 2
  Assert-Throws { Assert-PayloadManifest $badSchema $payload } 'unsupported schemaVersion is rejected'
  $stringSchema = New-TestManifest $payload @(@{ path = 'a.txt' })
  $object = Get-Content -LiteralPath $stringSchema -Raw | ConvertFrom-Json
  $object.schemaVersion = '1'
  [IO.File]::WriteAllText($stringSchema, ($object | ConvertTo-Json -Depth 5))
  Assert-Throws { Assert-PayloadManifest $stringSchema $payload } 'string schemaVersion is rejected'
  $objectSchema = New-TestManifest $payload @(@{ path = 'a.txt' })
  $object = Get-Content -LiteralPath $objectSchema -Raw | ConvertFrom-Json
  $object.files = $object.files[0]
  [IO.File]::WriteAllText($objectSchema, ($object | ConvertTo-Json -Depth 5))
  Assert-Throws { Assert-PayloadManifest $objectSchema $payload } 'non-array files schema is rejected'
  $badHash = New-TestManifest $payload @(@{ path = 'a.txt' })
  $object = Get-Content -LiteralPath $badHash -Raw | ConvertFrom-Json
  $object.files[0].sha256 = '0' * 64
  [IO.File]::WriteAllText($badHash, ($object | ConvertTo-Json -Depth 5))
  Assert-Throws { Assert-PayloadManifest $badHash $payload } 'checksum mismatch is rejected'
  $badSize = New-TestManifest $payload @(@{ path = 'a.txt' })
  $object = Get-Content -LiteralPath $badSize -Raw | ConvertFrom-Json
  $object.files[0].size = [long]999999
  [IO.File]::WriteAllText($badSize, ($object | ConvertTo-Json -Depth 5))
  Assert-Throws { Assert-PayloadManifest $badSize $payload } 'size mismatch is rejected'
  $missingEntry = New-TestManifest $payload @(@{ path = 'a.txt' }, @{ path = 'missing.txt' })
  Remove-Item -LiteralPath (Join-Path $payload 'missing.txt') -Force
  Assert-Throws { Assert-PayloadManifest $missingEntry $payload } 'missing manifest file is rejected'
  Assert-Throws { Assert-PayloadManifest (Join-Path $payload 'absent.json') $payload } 'missing manifest fails closed'

  # ---------------------------------------------------------------- Windows PowerShell ACL restoration
  $aclDirectory = Join-Path $temp 'ACL roundtrip'
  [void][IO.Directory]::CreateDirectory($aclDirectory)
  $aclFile = Join-Path $aclDirectory 'secret.txt'
  Write-TestFile $aclFile 'private'
  foreach ($aclPath in @($aclDirectory, $aclFile)) {
    $original = (Get-Acl -LiteralPath $aclPath -ErrorAction Stop).Sddl
    Set-SensitiveAcl $aclPath
    $securedAcl = Get-Acl -LiteralPath $aclPath -ErrorAction Stop
    Assert-True (-not (Test-AclHasPublicRead $securedAcl)) "sensitive ACL excludes public identities for $(Split-Path -Leaf $aclPath)"
    Assert-True ($securedAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $AdministratorsSid) "installed ACL owner is normalized to Administrators for $(Split-Path -Leaf $aclPath)"
    Assert-True (Test-AclEssentials $aclPath -Sensitive) "sensitive ACL grants LocalService required mutable-state access for $(Split-Path -Leaf $aclPath)"
    Set-SensitiveAcl $aclPath -ServiceReadOnly
    Assert-True (Test-AclEssentials $aclPath -Sensitive -ServiceReadOnly) "seed ACL remains restricted while LocalService is read-only for $(Split-Path -Leaf $aclPath)"
    Assert-True (-not (Test-AceForSid (Get-Acl -LiteralPath $aclPath) $LocalServiceSid 'FullControl')) "seed ACL never grants LocalService write access for $(Split-Path -Leaf $aclPath)"
    Set-AclFromSddl -Path $aclPath -Sddl $original
    $restored = (Get-Acl -LiteralPath $aclPath -ErrorAction Stop).Sddl
    Assert-True ($restored -ceq $original) "SDDL restores exactly for $(Split-Path -Leaf $aclPath)"
  }
  Assert-Throws { Set-AclFromSddl -Path (Join-Path $temp 'missing-acl-path') -Sddl 'O:BAG:BAD' } 'ACL restoration fails closed when its target is missing'
  Set-SensitiveAcl $aclDirectory
  $servicePathAccepted = $false
  try { Assert-TrustedServicePath $aclDirectory; $servicePathAccepted = $true } catch { }
  Assert-True $servicePathAccepted 'normalized service-path ownership is accepted'

  # Data-preserving uninstall exports through the real function in this clean
  # PowerShell process. Windows PowerShell 5.1 needs both compression assemblies
  # loaded before ZipArchiveMode can be resolved.
  $exportData = Join-Path $temp 'export-data'
  $exportConfig = Join-Path $temp 'export-panel.config.json'
  $exportPath = Join-Path $temp 'export.zip'
  [void][IO.Directory]::CreateDirectory($exportData)
  Write-TestFile (Join-Path $exportData 'nested.txt') 'preserved-data'
  Write-TestFile $exportConfig '{"port":8090}'
  $createdExport = Export-InstallData $exportData $exportConfig $exportPath
  Assert-True ($createdExport -eq (ConvertTo-CanonicalPath $exportPath) -and (Test-Path -LiteralPath $exportPath -PathType Leaf)) 'data-preserving uninstall creates the requested export'
  $exportArchive = [IO.Compression.ZipFile]::OpenRead($exportPath)
  try {
    $exportNames = @($exportArchive.Entries | ForEach-Object { $_.FullName } | Sort-Object)
    Assert-True (($exportNames -join ',') -eq 'nested.txt,panel.config.json') 'data export contains the protected data tree and panel config'
  } finally { $exportArchive.Dispose() }

  $seedPayload = Join-Path $temp 'seed-payload'
  $seedDestination = Join-Path $temp 'seed-destination'
  [void][IO.Directory]::CreateDirectory($seedPayload)
  Write-TestFile (Join-Path $seedPayload 'seed.txt') 'seed'
  $seeded = @(Seed-Sites $seedPayload $seedDestination $true)
  Assert-True ($seeded.Count -eq 1 -and (Test-Path -LiteralPath (Join-Path $seedDestination 'seed.txt') -PathType Leaf)) 'site seeding returns an array and copies the canonical list'

  # ---------------------------------------------------------------- safe uninstall/install paths
  $safeTarget = Join-Path $temp 'Target [x] O''Brien 数据'
  $safeData = Join-Path $temp 'Data [x] O''Brien 数据'
  Assert-True ((Assert-SafeStatePath $safeTarget 'target') -eq (ConvertTo-CanonicalPath $safeTarget)) 'spaces/apostrophes/brackets/Unicode paths canonicalize safely'
  Assert-True ((Assert-SafeStatePath (Join-Path $safeTarget 'child\..') 'target') -eq (ConvertTo-CanonicalPath $safeTarget)) 'dot segments are canonicalized before validation'
  Assert-Throws { Assert-SafeStatePath (Join-Path $safeTarget 'trailing.') 'target' } 'trailing-dot Windows path aliases are rejected'
  Assert-Throws { Assert-SafeStatePath (Join-Path $safeTarget 'CON') 'target' } 'reserved device path segments are rejected'
  foreach ($unsafe in @([IO.Path]::GetPathRoot($env:SystemRoot), $env:SystemRoot, $env:ProgramFiles, $env:ProgramFilesX86, $env:ProgramData, $env:USERPROFILE)) {
    if ($unsafe) { Assert-Throws { Assert-SafeStatePath $unsafe 'uninstall' } "filesystem/system/profile root is refused: $unsafe" }
  }

  [void][IO.Directory]::CreateDirectory($safeTarget)
  [void][IO.Directory]::CreateDirectory($safeData)
  # Use the long form of any existing 8.3 ancestor so fixtures and installer
  # ownership comparisons exercise the same canonical executable paths.
  $safeTarget = ConvertTo-CanonicalPath $safeTarget
  $safeData = ConvertTo-CanonicalPath $safeData
  $installId = [Guid]::NewGuid().ToString('D')
  $marker = [pscustomobject]@{
    schemaVersion = 1; product = 'ATProxy'; installId = $installId; version = '4.2.0'
    targetDir = (ConvertTo-CanonicalPath $safeTarget); dataDir = (ConvertTo-CanonicalPath $safeData)
    taskName = 'ATProxy-test'; rulePrefix = 'ATProxy-test'; shortcutName = 'ATProxy-test.url'
    shortcutUrl = 'http://localhost:8090/'; firewallRules = @(); createdUtc = '2026-01-01T00:00:00Z'
  }
  $markerPath = Join-Path $safeTarget '.atproxy-owner.json'
  Write-JsonFile $markerPath $marker
  Assert-True ((Read-OwnershipMarker $safeTarget $safeData).installId -eq $installId) 'valid ownership marker is accepted'
  Assert-Throws { Read-OwnershipMarker $safeTarget (Join-Path $safeTarget 'other') } 'mismatched DataDir is rejected'
  $marker.targetDir = ConvertTo-CanonicalPath (Join-Path $temp 'other-target')
  Write-JsonFile $markerPath $marker
  Assert-Throws { Read-OwnershipMarker $safeTarget $safeData } 'forged marker targetDir is rejected'
  $marker.targetDir = ConvertTo-CanonicalPath $safeTarget
  $marker.dataDir = ConvertTo-CanonicalPath (Join-Path $safeTarget 'nested-data')
  Write-JsonFile $markerPath $marker
  Assert-Throws { Read-OwnershipMarker $safeTarget } 'nested TargetDir/DataDir is rejected'
  $marker.dataDir = ConvertTo-CanonicalPath $safeData
  $marker.installId = 'not-a-guid'
  Write-JsonFile $markerPath $marker
  Assert-Throws { Read-OwnershipMarker $safeTarget } 'invalid installId is rejected'
  Remove-Item -LiteralPath $markerPath -Force
  Assert-Throws { Read-OwnershipMarker $safeTarget } 'missing ownership marker fails closed'

  # A no-firewall installation must persist a real empty array, not [null].
  $markerFixtureTarget = Join-Path $temp 'Marker target'
  $markerFixtureData = Join-Path $temp 'Marker data'
  [void][IO.Directory]::CreateDirectory($markerFixtureTarget)
  [void][IO.Directory]::CreateDirectory($markerFixtureData)
  $markerFixtureManifest = Assert-PayloadManifest (New-TestManifest $markerFixtureTarget @(@{ path = 'marker-file.txt' })) $markerFixtureTarget
  $markerFixtureOwned = @($markerFixtureManifest.files | ForEach-Object { [string]$_.path })
  $markerFixtureOwned += 'payload-manifest.json'
  $emptyRuleMarker = New-OwnershipMarker $markerFixtureTarget $markerFixtureData ([Guid]::NewGuid().ToString('D')) '' 'ATProxy-no-firewall-test' 'ATProxy-no-firewall-test.url' 'http://localhost:8090/' @() 'Private' $markerFixtureOwned
  Assert-True ($emptyRuleMarker.firewallRules -is [Array] -and $emptyRuleMarker.firewallRules.Count -eq 0) 'new no-firewall ownership marker contains an actual empty array'
  Write-JsonFile (Join-Path $markerFixtureTarget '.atproxy-owner.json') $emptyRuleMarker
  $roundTrippedMarker = Read-OwnershipMarker $markerFixtureTarget $markerFixtureData
  Assert-True ($roundTrippedMarker.firewallRules -is [Array] -and $roundTrippedMarker.firewallRules.Count -eq 0) 'empty firewall rules survive marker JSON serialization and validation'
  Assert-Throws {
    New-OwnershipMarker $markerFixtureTarget $markerFixtureData ([Guid]::NewGuid().ToString('D')) '' 'ATProxy-null-firewall-test' 'ATProxy-null-firewall-test.url' 'http://localhost:8090/' $null 'Private' $markerFixtureOwned
  } 'null firewall-rule input is rejected before marker serialization'

  Remove-OwnedInstallFiles $roundTrippedMarker $markerFixtureTarget
  Assert-True (-not (Test-Path -LiteralPath $markerFixtureTarget)) 'uninstall removes the owned target directory after its last owned file and marker are removed'

  $unknownTarget = Join-Path $temp 'Unknown file target'
  $unknownData = Join-Path $temp 'Unknown file data'
  [void][IO.Directory]::CreateDirectory($unknownTarget)
  [void][IO.Directory]::CreateDirectory($unknownData)
  $unknownManifest = Assert-PayloadManifest (New-TestManifest $unknownTarget @(@{ path = 'owned.txt' })) $unknownTarget
  $unknownOwned = @($unknownManifest.files | ForEach-Object { [string]$_.path })
  $unknownOwned += 'payload-manifest.json'
  $unknownMarker = New-OwnershipMarker $unknownTarget $unknownData ([Guid]::NewGuid().ToString('D')) '' 'ATProxy-unknown-file-test' 'ATProxy-unknown-file-test.url' 'http://localhost:8090/' @() 'Private' $unknownOwned
  Write-JsonFile (Join-Path $unknownTarget '.atproxy-owner.json') $unknownMarker
  $unknownFile = Join-Path $unknownTarget 'user-owned.txt'
  Write-TestFile $unknownFile 'preserve-me'
  Remove-OwnedInstallFiles $unknownMarker $unknownTarget
  $unknownPreserved = (Test-Path -LiteralPath $unknownTarget -PathType Container) -and (Test-Path -LiteralPath $unknownFile -PathType Leaf) -and ((Get-Content -LiteralPath $unknownFile -Raw) -eq 'preserve-me')
  Assert-True $unknownPreserved 'uninstall preserves unknown files and their target directory'

  # Querying a task that does not exist yet must be a normal absent result,
  # not a terminating PowerShell 5.1 native-stderr error.
  $absentTaskName = 'ATProxy-validation-absent-' + [Guid]::NewGuid().ToString('N')
  Assert-True ($null -eq (Get-TaskXml $absentTaskName)) 'absent scheduled task query returns null without throwing'

  # Windows PowerShell 5.1 cannot reliably wrap generic List objects with @().
  # Exercise the real transaction constructor so every persisted collection is
  # proven to be an array before JSON serialization and rollback consume it.
  function Get-CimInstance { param($ClassName) return @() }
  $transactionFixture = New-InstallTransaction $safeTarget $safeData $manifest $null $null ([Guid]::NewGuid().ToString('D')) (Join-Path $safeData 'engine.config.json') @($absentTaskName)
  foreach ($property in @('files', 'extraFiles', 'taskSnapshots', 'firewallSnapshots', 'runningTaskNames')) {
    Assert-True ($transactionFixture.$property -is [Array]) "transaction $property is a PowerShell array"
  }
  Assert-True ($transactionFixture.processState.Panel -is [Array] -and $transactionFixture.processState.Engine -is [Array]) 'process-state collections are PowerShell arrays'
  Assert-True ($transactionFixture.taskSnapshots.Count -eq 0) 'transaction constructor tolerates a not-yet-created scheduled task'
  $transactionFixture.dataSddl = (Get-Acl -LiteralPath $safeData -ErrorAction Stop).Sddl
  Assert-True ($transactionFixture.dataSddl -is [string] -and $transactionFixture.dataSddl.Length -gt 0) 'transaction exposes a writable data ACL snapshot property'
  Assert-True (@($transactionFixture.files).Count -eq 7) 'transaction records every manifest and reserved installation file'
  Remove-Item -LiteralPath (ConvertTo-FileSystemPath $transactionFixture.snapshotRoot) -Recurse -Force

  # ---------------------------------------------------------------- exact task/rule ownership
  $node = Join-Path $safeTarget 'node.exe'
  $server = Join-Path $safeTarget 'server.js'
  $escape = [Security.SecurityElement]::Escape
  $taskText = @"
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>ATProxy install $installId</Description></RegistrationInfo>
<Principals><Principal><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Actions><Exec><Command>$($escape.Invoke($node))</Command><Arguments>$($escape.Invoke('"' + $server + '"'))</Arguments><WorkingDirectory>$($escape.Invoke($safeTarget))</WorkingDirectory></Exec></Actions>
</Task>
"@
  $task = [xml]$taskText
  Assert-True (Test-TaskOwnership $task $safeTarget $installId) 'exact SYSTEM task action is accepted'
  $task.Task.Principals.Principal.RunLevel = ''
  Assert-True (Test-TaskOwnership $task $safeTarget $installId) 'omitted task RunLevel is accepted as the highest-privilege default'
  $task.Task.Principals.Principal.RunLevel = 'LeastPrivilege'
  Assert-True (-not (Test-TaskOwnership $task $safeTarget $installId)) 'least-privilege RunLevel is rejected for the SYSTEM account'
  $task.Task.Principals.Principal.RunLevel = 'HighestAvailable'
  $task.Task.Principals.Principal.UserId = 'S-1-5-19'
  Assert-True (-not (Test-TaskOwnership $task $safeTarget $installId)) 'untrusted task principal is rejected'
  $task.Task.Principals.Principal.RunLevel = 'LeastPrivilege'
  Assert-True (Test-TaskOwnership $task $safeTarget $installId) 'legacy LocalService task is accepted for in-place upgrade'
  $task.Task.Principals.Principal.UserId = 'S-1-5-18'
  $task.Task.Principals.Principal.RunLevel = 'HighestAvailable'
  $task.Task.Actions.Exec.Arguments = '"' + $server + '.extra"'
  Assert-True (-not (Test-TaskOwnership $task $safeTarget $installId)) 'command-line substring match is rejected'
  $task.Task.Actions.Exec.Arguments = '"' + $server + '"'
  $task.Task.RegistrationInfo.Description = 'unrelated'
  Assert-True (-not (Test-TaskOwnership $task $safeTarget $installId)) 'task without install ownership is rejected'

  $engine = Join-Path $safeTarget 'atproxy-engine.exe'
  # Get-NetFirewallRule returns CimInstance objects whose Program/LocalPort
  # properties do not exist. Mock the associated filter cmdlets so this
  # dependency-free test validates real filter semantics without changing the
  # host firewall.
  $script:MockPortFilter = [pscustomobject]@{ Protocol = 'TCP'; LocalPort = 8080 }
  $script:MockAddressFilter = [pscustomobject]@{ LocalAddress = @('Any'); RemoteAddress = @('Any') }
  $script:MockInterfaceFilter = [pscustomobject]@{ InterfaceType = 'Any' }
  $script:MockApplicationFilter = [pscustomobject]@{ Program = $engine }
  function Get-NetFirewallPortFilter { param($AssociatedNetFirewallRule) return $script:MockPortFilter }
  function Get-NetFirewallAddressFilter { param($AssociatedNetFirewallRule) return $script:MockAddressFilter }
  function Get-NetFirewallInterfaceTypeFilter { param($AssociatedNetFirewallRule) return $script:MockInterfaceFilter }
  function Get-NetFirewallApplicationFilter { param($AssociatedNetFirewallRule) return $script:MockApplicationFilter }
  # Real NetFirewallRule objects do not expose Protocol; it is on the port filter.
  $rule = [pscustomobject]@{ DisplayName = 'ATProxy-test-HTTP'; Direction = 'Inbound'; Action = 'Allow'; Enabled = 'True'; EdgeTraversalPolicy = 'NotConfigured' }
  Assert-True (Test-FirewallRuleOwnership $rule 'ATProxy-test-HTTP' 8080 $engine) 'exact firewall properties and associated filters are accepted'
  $rule.EdgeTraversalPolicy = 'Block'
  Assert-True (Test-FirewallRuleOwnership $rule 'ATProxy-test-HTTP' 8080 $engine) 'Windows default edge-traversal Block policy is accepted'
  $rule.EdgeTraversalPolicy = 'Allow'
  Assert-True (-not (Test-FirewallRuleOwnership $rule 'ATProxy-test-HTTP' 8080 $engine)) 'permissive edge-traversal Allow policy is rejected'
  $rule.EdgeTraversalPolicy = 'NotConfigured'
  $script:MockApplicationFilter.Program = Join-Path $temp 'other.exe'
  Assert-True (-not (Test-FirewallRuleOwnership $rule 'ATProxy-test-HTTP' 8080 $engine)) 'firewall application filter for another program is rejected'
  $script:MockApplicationFilter.Program = $engine
  $script:MockPortFilter.LocalPort = 9090
  Assert-True (-not (Test-FirewallRuleOwnership $rule 'ATProxy-test-HTTP' 8080 $engine)) 'firewall port filter for another port is rejected'
  $script:MockPortFilter.LocalPort = 8080
  $script:MockApplicationFilter = $null
  Assert-True (-not (Test-FirewallRuleOwnership $rule 'ATProxy-test-HTTP' 8080 $engine)) 'missing firewall application filter fails closed'

  # Legacy rules expose their port/program only through associated filters.
  $script:LegacyFirewallFixtures = @{}
  foreach ($entry in @(
    @{ Name = 'ATProxy'; Port = 8090; Program = 'Any' },
    @{ Name = 'ATProxy HTTP'; Port = 8080; Program = 'Any' },
    @{ Name = 'ATProxy SOCKS5'; Port = 1080; Program = 'Any' }
  )) {
    $script:LegacyFirewallFixtures[$entry.Name] = [pscustomobject]@{
      rule = [pscustomobject]@{
        Name = [Guid]::NewGuid().ToString('D'); DisplayName = $entry.Name
        Direction = 'Inbound'; Action = 'Allow'; Enabled = 'True'
      }
      port = $entry.Port
      program = $entry.Program
      filterMissing = $false
    }
  }
  $script:RemovedLegacyRules = New-Object 'System.Collections.Generic.List[string]'
  function Get-NetFirewallRule { param([string]$DisplayName) $script:LegacyFirewallFixtures[$DisplayName].rule }
  function Get-NetFirewallPortFilter {
    param($AssociatedNetFirewallRule)
    $fixture = $script:LegacyFirewallFixtures[$AssociatedNetFirewallRule.DisplayName]
    if ($fixture.filterMissing) { return $null }
    return [pscustomobject]@{ Protocol = 'TCP'; LocalPort = $fixture.port }
  }
  function Get-NetFirewallApplicationFilter {
    param($AssociatedNetFirewallRule)
    $fixture = $script:LegacyFirewallFixtures[$AssociatedNetFirewallRule.DisplayName]
    if ($fixture.filterMissing) { return $null }
    return [pscustomobject]@{ Program = $fixture.program }
  }
  function Remove-NetFirewallRule { param($InputObject) [void]$script:RemovedLegacyRules.Add([string]$InputObject.DisplayName) }
  Remove-LegacyFirewallRules $node $engine 8090 8080 1080
  Assert-True ($script:RemovedLegacyRules.Count -eq 3 -and
              $script:RemovedLegacyRules.Contains('ATProxy') -and
              $script:RemovedLegacyRules.Contains('ATProxy HTTP') -and
              $script:RemovedLegacyRules.Contains('ATProxy SOCKS5')) 'legacy firewall cleanup uses associated port/program filters'
  $script:LegacyFirewallFixtures['ATProxy HTTP'].port = 8081
  $script:RemovedLegacyRules.Clear()
  Remove-LegacyFirewallRules $node $engine 8090 8080 1080
  Assert-True ($script:RemovedLegacyRules.Count -eq 2 -and -not $script:RemovedLegacyRules.Contains('ATProxy HTTP')) 'legacy cleanup preserves same-name rules on unrelated ports'
  $script:LegacyFirewallFixtures['ATProxy HTTP'].port = 8080
  $script:LegacyFirewallFixtures['ATProxy'].program = (Join-Path $temp 'other-node.exe')
  Assert-Throws { Remove-LegacyFirewallRules $node $engine 8090 8080 1080 } 'legacy panel rule owned by another program fails closed'
  $script:LegacyFirewallFixtures['ATProxy'].program = 'Any'
  $script:LegacyFirewallFixtures['ATProxy'].filterMissing = $true
  $script:RemovedLegacyRules.Clear()
  Remove-LegacyFirewallRules $node $engine 8090 8080 1080
  Assert-True ($script:RemovedLegacyRules.Count -eq 2 -and -not $script:RemovedLegacyRules.Contains('ATProxy')) 'missing legacy firewall filter data preserves the affected rule'
  $script:LegacyFirewallFixtures['ATProxy'].filterMissing = $false
  $script:LegacyFirewallFixtures['ATProxy HTTP'].program = (Join-Path $temp 'other-engine.exe')
  $script:RemovedLegacyRules.Clear()
  Remove-LegacyFirewallRules $node $engine 8090 8080 1080
  Assert-True ($script:RemovedLegacyRules.Count -eq 2 -and -not $script:RemovedLegacyRules.Contains('ATProxy HTTP')) 'legacy proxy rule owned by another program is preserved'

  # ---------------------------------------------------------------- unattended/static contract checks
  $installText = Get-Content -LiteralPath $installerPath -Raw
  $plaintextPasswordParams = @($ast.ParamBlock.Parameters | Where-Object {
    $_.Name.VariablePath.UserPath -eq 'Password' -and $_.StaticType -eq [string]
  })
  Assert-True ($plaintextPasswordParams.Count -eq 0) 'plaintext -Password installer parameter is absent'
  Assert-True ($installText -notmatch 'Set-Acl\s[^\r\n]*-Sddl') 'ACL restoration uses typed security objects instead of the unsupported Set-Acl SDDL parameter'
  Assert-True ($installText -match 'SetSecurityDescriptorSddlForm' -and $installText -match 'Set-Acl -LiteralPath \$fileSystemPath -AclObject') 'ACL restoration loads and applies a typed file-system descriptor'
  Assert-True ($installText -match 'Add-Type -AssemblyName System\.IO\.Compression\s+Add-Type -AssemblyName System\.IO\.Compression\.FileSystem') 'data export loads both compression assemblies before using ZipArchiveMode'
  Assert-True ($installText -match '(?m)^\s*\$firewallRules = @\(\)\r?\n\s*if \(-not \$NoFirewall\)') 'no-firewall rules are initialized as an actual empty array before conditional population'
  Assert-True ($installText -notmatch '\[int\]\$rule\.LocalPort') 'legacy firewall migration never reads LocalPort directly from a rule object'
  Assert-True ($installText -notmatch '\[string\]\$(?:Rule|rule)\.Protocol\s+-eq') 'firewall protocol checks use the associated port filter'
  Assert-True ($installText -match 'New-NetFirewallRule[^\r\n]*-EdgeTraversalPolicy Block') 'new proxy firewall rules explicitly block edge traversal'
  Assert-True ($installText -match 'Rollback left firewall rule[^\r\n]*failed ownership verification') 'rollback reports desired firewall rules that fail ownership verification'
  Assert-True ($installText -match "function Get-TaskXml[\s\S]*?\`$ErrorActionPreference = 'Continue'") 'absent scheduled-task queries suppress terminating native stderr'
  Assert-True ($installText -notmatch '@\(\$(?:fileRecords|extraRecords|taskSnapshots|firewallSnapshots|panel|engine|runningTaskNames|created)\)') 'generic lists are never wrapped with the Windows PowerShell 5.1-incompatible @() form'
  Assert-True ($installText -match 'files = @\(\$fileRecords\.ToArray\(\)\)' -and $installText -match 'Panel = @\(\$panel\.ToArray\(\)\)') 'transaction and process-state lists are materialized as arrays'
  Assert-True ($installText -match 'Read-Host[^\r\n]*-AsSecureString') 'interactive reset uses masked input'
  Assert-True ($installText -match 'New-RandomPassword' -and $installText -match 'forcePasswordChange') 'fresh installs generate a one-time password and force change'
  Assert-True ($installText -match 'function Get-PanelPasswordHash' -and $installText -match 'RedirectStandardInput = \$true' -and $installText -match 'StandardInput\.BaseStream\.Write' -and $installText -notmatch '\$start\.Arguments[^\r\n]*\$Password') 'installer hashes credentials through stdin instead of the command line'
  Assert-True ($installText -notmatch 'Standard(?:Input|Output|Error)Encoding') 'credential helper avoids ProcessStartInfo encoding properties unavailable in Windows PowerShell 5.1'
  Assert-True ($installText -match '\$config\.passwordHash = Get-PanelPasswordHash' -and $installText -notmatch '\$config\.password = \$bootstrapSecret') 'installer persists only a scrypt hash before service startup'
  Assert-True ($installText -match '\$runtimeConfigPath = Join-Path \$dataPath ''panel\.config\.json''' -and $installText -match 'Write-JsonFile \$runtimeConfigPath \$config') 'installer writes mutable panel configuration into protected state'
  Assert-True ($installText -match 'Set-SensitiveAcl \$configPath -ServiceReadOnly' -and $installText -match 'Set-SensitiveAcl \$runtimeConfigPath\r?\n') 'application seed is read-only to LocalService while runtime config remains mutable'
  Assert-True ($installText -match '\$existing = \$runtimeExisting' -and $installText -match 'Protected runtime panel config dataDir does not match the ownership marker') 'upgrades preserve the authoritative runtime config and reject state-path mismatches'
  Assert-True ($installText -match '<UserId>S-1-5-18</UserId>' -and $installText -match '<RunLevel>HighestAvailable</RunLevel>' -and $installText -notmatch '<UserId>S-1-5-19</UserId>') 'startup task runs as SYSTEM with the highest available privilege'
  Assert-True ($installText -match "managementBind = '127\.0\.0\.1'" -and $installText -notmatch 'New-NetFirewallRule[^\r\n]*-LocalPort \$Port') 'loopback panel and no panel firewall rule are defaults'
  foreach ($cmdName in @('install.cmd', 'uninstall.cmd')) {
    $cmd = Get-Content -LiteralPath (Join-Path (Split-Path -Parent $installerPath) $cmdName) -Raw
    Assert-True ($cmd -match '%SystemRoot%\\System32\\WindowsPowerShell\\v1\.0\\powershell\.exe') "$cmdName uses absolute system PowerShell"
    Assert-True ($cmd -match 'if defined QUIET goto noPause' -and $cmd -match ':noPause\s*exit /b %CODE%') "$cmdName has a non-pausing quiet path"
    Assert-True ($cmd -match '-Wait -PassThru' -and $cmd -match 'exit \[int\]\$p\.ExitCode') "$cmdName propagates elevated exit codes"
  }
  $uninstallText = Get-Content -LiteralPath (Join-Path (Split-Path -Parent $installerPath) 'uninstall.ps1') -Raw
  Assert-True ($uninstallText -match 'if \(\$process\.ExitCode -eq 0\)' -and $uninstallText -match 'Uninstall failed \(exit') 'uninstall wrapper reports worker failure instead of claiming completion'
  Assert-True ($uninstallText -match '\$installerArgs = @\{' -and
               $uninstallText -match 'TargetDir = \$TargetDir' -and
               $uninstallText -match '&\s+\(Join-Path \$StageDir ''install\.ps1''\) @installerArgs') 'uninstall worker binds installer arguments by name instead of shifting the target path into Port'
  $verifyPath = Join-Path (Split-Path -Parent $installerPath) 'verify.ps1'
  $verifyText = Get-Content -LiteralPath $verifyPath -Raw
  Assert-True ($verifyText -match '\$runtimeConfigPath = Join-Path \$DataDir' -and $verifyText -match 'data.panel\.config\.json' -and $verifyText -match 'protected runtime panel\.config\.json') 'verifier checks the effective protected runtime configuration'
  Assert-True ($verifyText -match 'Test-AclEssentials \$configPath -Sensitive -ServiceReadOnly' -and $verifyText -match 'application seed config is restricted and read-only for LocalService') 'verifier enforces read-only LocalService access to the application seed config'
  $verifyTokens = $null; $verifyParseErrors = $null
  $verifyAst = [System.Management.Automation.Language.Parser]::ParseFile($verifyPath, [ref]$verifyTokens, [ref]$verifyParseErrors)
  Assert-True ($verifyParseErrors.Count -eq 0) 'post-install verifier parses successfully'
  $bindFunction = @($verifyAst.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false) | Where-Object { $_.Name -eq 'Get-ManagementBindHost' })
  Assert-True ($bindFunction.Count -eq 1) 'verifier defines one management-bind normalizer'
  . ([scriptblock]::Create($bindFunction[0].Extent.Text))
  Assert-True ((Get-ManagementBindHost '127.0.0.1') -eq '127.0.0.1') 'verifier accepts a bare IPv4 management bind without host:port parsing'
  Assert-True ((Get-ManagementBindHost '[::1]') -eq '::1') 'verifier normalizes a bracketed IPv6 management bind'
  Assert-True ((Get-ManagementBindHost '') -eq '127.0.0.1') 'verifier defaults a blank management bind to loopback'
  $listenerFunction = @($verifyAst.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false) | Where-Object { $_.Name -eq 'Test-ListenerAddress' })
  Assert-True ($listenerFunction.Count -eq 1) 'verifier defines one listener-address comparator'
  . ([scriptblock]::Create($listenerFunction[0].Extent.Text))
  Assert-True (Test-ListenerAddress '127.0.0.1' '127.0.0.1') 'verifier compares identical IPv4 listener addresses correctly'
  Assert-True (Test-ListenerAddress '0.0.0.0' '0.0.0.0') 'verifier compares wildcard IPv4 listener addresses correctly'
  Assert-True (-not (Test-ListenerAddress '127.0.0.1' '192.0.2.1')) 'verifier rejects mismatched listener addresses'
  Assert-True ($listenerFunction[0].Extent.Text -match 'foreach \(\$expectedAddress in' -and $listenerFunction[0].Extent.Text -notmatch 'foreach \(\$expected in') 'listener comparison avoids case-insensitive typed-parameter variable collisions'
  Assert-True ($verifyText -notmatch '(?m)^\s*\$port\s*=\s*Get-ListenPort' -and $verifyText -notmatch 'foreach \(\$port in') 'verifier never overwrites its case-insensitive Port parameter with an engine listener port'
  Assert-True ($verifyText -match '\$enginePort = Get-ListenPort' -and $verifyText -match 'foreach \(\$enginePort in') 'verifier uses distinct engine-port variables for listener checks'
  $buildText = Get-Content -LiteralPath (Join-Path (Split-Path -Parent $installerPath) 'build.ps1') -Raw
  Assert-True ($buildText -match '&\s+\$go\.Source\s+build\s+-trimpath\s+-buildvcs=false') 'Go release build uses reproducible path/VCS flags'
  Assert-True ($buildText -match '-Release requires both -SignTool and -Thumbprint' -and $buildText -match 'trusted 64-character -NodeSha256') 'release mode requires signing and trusted Node inputs'
  Assert-True ($buildText -match "TimestampUrl = 'https://timestamp\.digicert\.com'" -and $buildText -match '/tr ' -and $buildText -match '/td SHA256' -and $buildText -match 'TimeStamperCertificate' -and $buildText -match '1\.3\.6\.1\.5\.5\.7\.3\.8' -and $buildText -match 'SHA256SUMS\.txt') 'release signing requires a valid HTTPS RFC 3161 timestamp countersignature and emits checksums'
  Assert-True ($buildText -match 'Clear-ManagedArtifacts \$OutputDir' -and $buildText -match 'Promoting validated managed artifacts' -and $buildText -match 'Move-Item -LiteralPath \(Join-Path \$stageDir') 'failed builds clear managed outputs and promote only a validated staged set'
  Assert-True ($buildText -match 'DEVELOPMENT BUILD: UNSIGNED NON-RELEASE artifacts') 'normal builds are explicitly labeled non-release'
  Assert-True ($buildText -match "Get-ChildItem[^\r\n]+-Filter '\*\.txt'" -and $buildText -match "'Generate-ProxyPac\.ps1'") 'build packages canonical Sites lists and PAC generator'
  Assert-True ($buildText -match "iexpressArguments = @\('/N', '/Q'" -and $buildText -match 'Start-Process -FilePath \$iexpress -ArgumentList \$iexpressArguments -Wait -PassThru -NoNewWindow') 'IExpress build uses documented /Q and waits noninteractively'
  Assert-True ($buildText -match 'IExpress did not complete noninteractively' -and $buildText -match 'IExpress finished without producing ATProxy-Setup\.exe') 'IExpress completion and output are asserted'
  Assert-True ($buildText -notmatch "ArgumentList[^\r\n]*'/quiet'") 'IExpress build never uses the undocumented /quiet spelling'
  $artifactPath = Join-Path (Split-Path -Parent $installerPath) 'tests/artifact.ps1'
  $artifactText = Get-Content -LiteralPath $artifactPath -Raw
  Assert-True ($artifactText -match 'expectedZipEntries' -and $artifactText -match 'unexpectedEntries' -and $artifactText -match 'exact set cardinality') 'artifact validation rejects ZIP extras and requires exact manifest set equality'
  Assert-True ($artifactText.Contains('Expand-IExpressPayload') -and $artifactText.Contains('LoadLibraryEx') -and
               $artifactText.Contains("FindResource(`$module, 'CABINET', [IntPtr]10)") -and
               $artifactText.Contains('System32\expand.exe') -and
               -not $artifactText.Contains('Start-Process -FilePath $Setup') -and
               $artifactText.Contains('IExpress extracted SHA-256 matches validated ZIP/manifest')) 'artifact validation statically extracts the IExpress CAB without launching setup and compares hashes'
  Assert-True ($artifactText -match 'TimeStamperCertificate' -and $artifactText -match 'RequireTimestamp' -and $artifactText -match '1\.3\.6\.1\.5\.5\.7\.3\.8') 'release artifact signatures require HTTPS timestamp countersignatures'
  $verifyPath = Join-Path (Split-Path -Parent $installerPath) 'verify.ps1'
  $verifyText = Get-Content -LiteralPath $verifyPath -Raw
  Assert-True ($verifyText -match 'function Test-HttpsTimestamp' -and $verifyText -match 'TimeStamperCertificate' -and $verifyText -match '1\.3\.6\.1\.5\.5\.7\.3\.8' -and $verifyText -match 'valid RFC 3161 HTTPS timestamp countersignature') 'installed-copy verification requires trusted HTTPS timestamp countersignatures'
  $ciPath = Join-Path (Split-Path -Parent (Split-Path -Parent $installerPath)) '.github/workflows/ci.yml'
  $ciText = Get-Content -LiteralPath $ciPath -Raw
  $actionRefs = @([regex]::Matches($ciText, 'uses:\s*actions/[^@]+@([^\s]+)'))
  Assert-True ($actionRefs.Count -gt 0 -and @($actionRefs | Where-Object { $_.Groups[1].Value -notmatch '^[0-9a-f]{40}$' }).Count -eq 0) 'all GitHub Actions are pinned to full commit SHAs'
  Assert-True ($ciText -notmatch "ArgumentList[^\r\n]*'/quiet'" -and $ciText -match 'installer/tests/lifecycle\.ps1') 'CI uses /Q lifecycle setup rather than /quiet'
  Assert-True ($ciText -match 'signed-release-validation:' -and $ciText -match 'environment: release-signing' -and $ciText -match 'inputs\.signed_release' -and $ciText -match 'ATPROXY_SIGNING_CERTIFICATE_BASE64' -and $ciText -match 'artifact\.ps1 -OutputDir \./installer/dist -Release') 'CI signed-release validation is manual protected and fails closed without signing secrets'
  $lifecyclePath = Join-Path (Split-Path -Parent $installerPath) 'tests/lifecycle.ps1'
  $lifecycleText = Get-Content -LiteralPath $lifecyclePath -Raw
  Assert-True ($lifecycleText -match "ArgumentList '/Q'" -and $lifecycleText -match 'ATP_INSTALL_TEST_FAIL_AFTER') 'lifecycle test uses /Q and exercises injected failures'
  Assert-True ($lifecycleText.Contains('Start-Process -FilePath $SetupPath') -and
               $lifecycleText.Contains("-ArgumentList '/Q'") -and $lifecycleText.Contains('-Wait -PassThru') -and
               $lifecycleText.Contains('quiet IExpress setup completed without an interactive wait')) 'lifecycle setup waits and asserts noninteractive completion'
  Assert-True ($lifecycleText.Contains("foreach (`$stage in @('copy', 'task', 'start', 'verify'))")) 'lifecycle test covers every rollback stage'
  Assert-True ($lifecycleText -match 'INITIAL-PASSWORD\.txt' -and $lifecycleText -match 'Get-DatabaseJson' -and $lifecycleText -match 'PasswordHash') 'lifecycle test checks bootstrap ACL and isolated SQLite/password state without login'
  Assert-True ($lifecycleText -match 'function Get-OwnedFirewallRules' -and $lifecycleText -match 'Get-NetFirewallRule -ErrorAction Stop' -and $lifecycleText -match 'actualRules\.Count -eq \$expectedNames\.Count' -and $lifecycleText -match 'Assert-FirewallAbsent \$baselineMarker' -and $lifecycleText -match 'Assert-FirewallAbsent \$customMarker') 'lifecycle enumerates all owned firewall rules and asserts exact transition/uninstall sets'
  Assert-True ($lifecycleText -notmatch '/api/login') 'lifecycle test does not perform credentialed login probes'
  $ignorePath = Join-Path (Split-Path -Parent (Split-Path -Parent $installerPath)) '.gitignore'
  $ignoreText = Get-Content -LiteralPath $ignorePath -Raw
  Assert-True ($ignoreText -match '(?m)^/panel/panel\.config\.json$' -and $ignoreText -match '(?m)^/panel/engine\.config\.json$' -and $ignoreText -match '(?m)^/panel/Sites/$') 'gitignore excludes panel configs and generated panel Sites output'
  Assert-True ($ignoreText -match '(?m)^/panel/panel\.config\.json\.tmp-\*$' -and $ignoreText -match '(?m)^/panel/engine\.config\.json\.tmp-\*$') 'gitignore excludes secret-bearing atomic config temporary files'
  Assert-True ($ignoreText -match '(?m)^\*\*/\.atproxy-owner\.json$' -and $ignoreText -match '(?m)^\*\*/INITIAL-PASSWORD\.txt$') 'gitignore excludes ownership markers and bootstrap credentials'
  Assert-True ($ignoreText -match '(?m)^\*\.log(?:\.\*)?$' -and $ignoreText -match '(?m)^panel/data/$') 'gitignore excludes logs and data'
  Assert-True ($ignoreText -match '(?m)^\*\.(pfx|p12|pem|key|pvk|snk|jks|keystore)$') 'gitignore excludes signing keys and keystores'
  Assert-True ($ignoreText -match '(?m)^!/Sites/\*\.txt$' -and $ignoreText -match '(?m)^!/Sites/Generate-ProxyPac\.ps1$' -and $ignoreText -notmatch '(?m)^/?Sites/$') 'gitignore retains canonical source Sites files'

  Write-Host "PASS: $script:Passed dependency-free installer assertions (no installer/build executed)." -ForegroundColor Green
  exit 0
} finally {
  if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue }
}
