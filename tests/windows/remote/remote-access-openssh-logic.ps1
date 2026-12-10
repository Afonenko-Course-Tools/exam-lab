
Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$helper = Join-Path $PSScriptRoot '../../../setup/remote/ssh/Prepare-ExamLabOpenSSH.ps1'
$parseErrors = $null
$ast = (Get-ExamLabTestAst ($helper) ([ref]$null) ([ref]$parseErrors))
if ($parseErrors.Count) { throw ($parseErrors -join [Environment]::NewLine) }
foreach ($definition in $ast.FindAll({ param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst]
}, $false)) {
    . ([scriptblock]::Create($definition.Extent.Text))
}

function Assert-Throws([scriptblock]$Action, [string]$Scenario) {
    $rejected = $false
    try { & $Action | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw "Не отклонён сценарий: $Scenario." }
}

$blob = [byte[]](0,0,0,11,115,115,104,45,101,100,50,53,53,49,57,0,0,0,32) + [byte[]](1..32)
$key = 'ssh-ed25519 ' + [Convert]::ToBase64String($blob)
if ((Get-ExamLabSshOperatorKey "$key fixture") -cne $key) { throw 'Изменён открытый ключ Ed25519.' }
$invalidBlob = [byte[]]$blob.Clone()
$invalidBlob[18] = 31
$invalidKey = 'ssh-ed25519 ' + [Convert]::ToBase64String($invalidBlob)
foreach ($line in @(
    " " + $key
    "from=`"10.135.250.231`" $key"
    "$key`n$key"
    "-----BEGIN OPENSSH PRIVATE KEY-----"
    $key -replace 'ssh-ed25519', 'ssh-rsa'
    $invalidKey
    "$key " + ('x' * 1024)
)) {
    Assert-Throws { Get-ExamLabSshOperatorKey $line } 'чужой формат ключа'
}

# The exact observed stock root ACE is safe for the directory only; no write/delete grants.
function New-AclFixture([string]$Sid, $Rights) {
    [pscustomobject]@{IdentityReference=[pscustomobject]@{Value=$Sid};AccessControlType='Allow';FileSystemRights=$Rights;
        IsInherited=$false;InheritanceFlags=3;PropagationFlags=0}
}
$full = [Security.AccessControl.FileSystemRights]::FullControl
$read = [Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [Security.AccessControl.FileSystemRights]::Synchronize
$privateAcl = @((New-AclFixture 'S-1-5-18' $full), (New-AclFixture 'S-1-5-32-544' $full))
$stockAcl = $privateAcl + @((New-AclFixture 'S-1-5-11' $read))
Assert-ExamLabSshAclRules 'S-1-5-32-544' $true $privateAcl
Assert-ExamLabSshAclRules 'S-1-5-32-544' $true $stockAcl -RootDirectory
Assert-Throws { Assert-ExamLabSshAclRules 'S-1-5-32-544' $true $stockAcl } 'read ACE на private файле'
foreach ($badRights in @([Security.AccessControl.FileSystemRights]::Write,
    ($read -bor [Security.AccessControl.FileSystemRights]::Delete),
    ($read -bor [Security.AccessControl.FileSystemRights]::CreateFiles))) {
    Assert-Throws { Assert-ExamLabSshAclRules 'S-1-5-32-544' $true ($privateAcl + @((New-AclFixture 'S-1-5-11' $badRights))) -RootDirectory } 'чужая запись/удаление в root'
}
Assert-Throws { Assert-ExamLabSshAclRules 'S-1-5-32-544' $false $stockAcl -RootDirectory } 'неprotected root'
Assert-Throws { Assert-ExamLabSshAclRules 'S-1-5-11' $true $stockAcl -RootDirectory } 'чужой owner root'

$config = (Get-ExamLabSshConfiguration 'Teacher') -split '\r?\n'
foreach ($expected in @('AddressFamily inet','Port 22','HostKey __PROGRAMDATA__/ssh/ssh_host_ed25519_key',
    'AuthenticationMethods publickey','PasswordAuthentication no','KbdInteractiveAuthentication no',
    'ChallengeResponseAuthentication no',
    'AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys',
    'AllowUsers teacher@10.135.250.231','DisableForwarding yes')) {
    if (@($config | Where-Object { $_ -ceq $expected }).Count -ne 1) {
        throw "Отсутствует точное ограничение OpenSSH: $expected."
    }
}
$legacy = (Get-ExamLabSshConfiguration 'Teacher' -Legacy) -split '\r?\n'
if (($legacy -join "`n") -cne (($config | Where-Object { $_ -cne 'ChallengeResponseAuthentication no' }) -join "`n")) {
    throw 'Изменилось точное содержимое прежней управляемой конфигурации OpenSSH.'
}

# These cmdlet substitutes check the readback logic only. They are not Windows networking tests.
function Get-NetFirewallPortFilter { process { $_ } }
function Get-NetFirewallAddressFilter { process { $_ } }
function Get-NetFirewallServiceFilter { process { $_ } }
function Get-NetFirewallApplicationFilter { process { $_ } }
function Get-NetFirewallInterfaceFilter { process { $_ } }
function Get-NetFirewallInterfaceTypeFilter { process { $_ } }

$rules = @(Get-ExamLabSshRules)
if ($rules.Count -ne 3 -or $rules[0].Action -ne 'Block' -or
    ($rules[0].RemoteAddress -join ',') -cne 'Any' -or
    ($rules[1].RemoteAddress -join ',') -cne '0.0.0.0-10.135.250.230,10.135.250.232-255.255.255.255,::/1,8000::/1' -or
    ($rules[2].RemoteAddress -join ',') -cne '10.135.250.231') {
    throw 'Область блокировки и разрешения SSH изменилась.'
}

function New-RuleFixture($Rule) {
    [pscustomobject]@{
        Name=$Rule.Name; Direction='Inbound'; Action=$Rule.Action; Profile='Any'
        Enabled='True'; EdgeTraversalPolicy='Block'; Protocol='TCP'; LocalPort='22'; RemotePort='Any'
        RemoteAddress=@($Rule.RemoteAddress); LocalAddress='Any'; Service='Any'; Program='Any'
        InterfaceAlias='Any'; InterfaceType='Any'
    }
}

foreach ($rule in $rules) { Assert-ExamLabSshFirewallRule (New-RuleFixture $rule) $rule }
$legacyBlock = New-RuleFixture $rules[1]
$legacyBlock.RemoteAddress = @('0.0.0.0-10.135.250.230', '10.135.250.232-255.255.255.255', '::/0')
Assert-ExamLabSshFirewallRule $legacyBlock $rules[1]
$legacyBlock.RemoteAddress = @('0.0.0.0-10.135.250.230', '10.135.250.232-255.255.255.255', '::/1')
Assert-Throws { Assert-ExamLabSshFirewallRule $legacyBlock $rules[1] } 'неполная блокировка IPv6'
$allow = $rules[2]
$expected = New-RuleFixture $allow
$expected.RemoteAddress = @('10.135.250.231/32')
Assert-ExamLabSshFirewallRule $expected $allow
foreach ($change in @{
    RemoteAddress=@('10.135.250.0/24'); LocalPort=@('22','23'); Direction='Outbound'
    Profile='Private'; Action='Block'; Enabled='False'; EdgeTraversalPolicy='Allow'
}.GetEnumerator()) {
    $wrong = New-RuleFixture $allow
    $wrong.($change.Key) = $change.Value
    Assert-Throws { Assert-ExamLabSshFirewallRule $wrong $allow } "изменение $($change.Key)"
}

$stores = @{ PersistentStore=@{}; ActiveStore=@{} }
$events = [Collections.Generic.List[string]]::new()
function Get-NetFirewallRule {
    [CmdletBinding()]param([string]$PolicyStore,[string]$Name)
    if ($stores[$PolicyStore].ContainsKey($Name)) { $stores[$PolicyStore][$Name] }
}
function New-NetFirewallRule {
    param($Name,$Action,$RemoteAddress,$PolicyStore,$DisplayName,$Direction,$Enabled,$Profile,$Protocol,$LocalPort,$EdgeTraversalPolicy)
    $new = New-RuleFixture @{Name=$Name; Action=$Action; RemoteAddress=$RemoteAddress}
    $stores.PersistentStore[$Name] = $new
    $stores.ActiveStore[$Name] = $new
    $events.Add($Name)
}

$listeners = @()
function Get-NetTCPConnection { param($State) $listeners }
$localUser = $null
function Get-LocalUser { [CmdletBinding()]param() if ($localUser) { $localUser } }
$absent = [pscustomobject]@{ State='NotPresent' }
$names = @('OpenSSH-Server-In-TCP') + @($rules.Name)
Assert-ExamLabSshFreshHost $absent $null $names
$localUser = [pscustomobject]@{Name='sshd'}
Assert-Throws { Assert-ExamLabSshFreshHost $absent $null $names } 'существующий чужой пользователь sshd'
$localUser = $null
Assert-Throws { Assert-ExamLabSshFreshHost $absent ([pscustomobject]@{Status='Stopped'}) $names } 'чужая остановленная служба'
Assert-Throws { Assert-ExamLabSshFreshHost ([pscustomobject]@{State='Installed'}) $null $names } 'чужая установленная возможность'
$listeners = @([pscustomobject]@{LocalPort=22})
Assert-Throws { Assert-ExamLabSshFreshHost $absent $null $names } 'чужой слушатель'
$listeners = @()
$stores.ActiveStore['OpenSSH-Server-In-TCP'] = New-RuleFixture $allow
Assert-Throws { Assert-ExamLabSshFreshHost $absent $null $names } 'чужое штатное правило'
$stores.ActiveStore.Clear()
if ($events.Count) { throw 'Проверка чужого OpenSSH совершила запись.' }

foreach ($rule in $rules) { Enable-ExamLabSshFirewallRule $rule }
foreach ($rule in $rules) { Enable-ExamLabSshFirewallRule $rule }
if (($events -join ',') -ne 'ExamLab-RecoverySSH-InstallGuard,ExamLab-RecoverySSH-Block,ExamLab-RecoverySSH-Allow') {
    throw 'Созданы лишние или неупорядоченные правила при повторе.'
}

$null = $stores.ActiveStore.Remove($allow.Name)
Assert-Throws { Enable-ExamLabSshFirewallRule $allow } 'локальное разрешение не применяется'
$null = $stores.PersistentStore.Remove($allow.Name)
$stores.ActiveStore[$allow.Name] = New-RuleFixture $allow
Assert-Throws { Enable-ExamLabSshFirewallRule $allow } 'правило с этим именем уже принадлежит другой политике'

'PASS: Ed25519 input, fail-closed sshd config and effective firewall readback (mock Windows cmdlets).'

foreach ($badAccount in @('', 'admin user', 'admin@host', "admin`nPasswordAuthentication yes", '*')) {
    Assert-Throws { Get-ExamLabSshConfiguration $badAccount } 'небезопасное имя администратора'
}

# Real ssh-keygen checks key derivation; these portable filesystem substitutes do not test Windows ACLs.
$keygen = (Get-Command ssh-keygen -ErrorAction Stop).Source
$keyDirectory = Join-Path ([IO.Path]::GetTempPath()) ('examlab-key-test-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $keyDirectory
function Assert-ExamLabSshPrivatePath([string]$Path) { }
function Protect-ExamLabSshPublicKey([string]$Path) { }
function Write-ExamLabSshPrivateFile([string]$Path, [string]$Content) {
    [IO.File]::WriteAllText($Path, $Content, [Text.UTF8Encoding]::new($false))
}
try {
    $private = Join-Path $keyDirectory 'ssh_host_ed25519_key'
    & $keygen -q -t ed25519 -N '' -f $private
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось создать временный ключ для проверки.' }
    if (Test-ExamLabSshPrivateStructureDamaged ([IO.File]::ReadAllBytes($private))) { throw 'Исправный OpenSSH ключ назван повреждённым.' }
    $encrypted = Join-Path $keyDirectory 'encrypted'
    & $keygen -q -t ed25519 -N 'fixture-passphrase' -f $encrypted
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось создать encrypted fixture.' }
    if (Test-ExamLabSshPrivateStructureDamaged ([IO.File]::ReadAllBytes($encrypted))) { throw 'Зашифрованный ключ назван повреждённым.' }
    $hashBefore = (Get-FileHash $private).Hash
    $fingerprintBefore = Get-ExamLabSshHostFingerprint $keygen $keyDirectory
    Remove-Item -LiteralPath ($private + '.pub')
    Repair-ExamLabSshHostPublicKey $keygen $keyDirectory
    if (-not (Test-Path -LiteralPath ($private + '.pub')) -or
        (Get-ExamLabSshHostFingerprint $keygen $keyDirectory) -cne $fingerprintBefore -or
        (Get-FileHash $private).Hash -cne $hashBefore) { throw 'Восстановление публичной части изменило закрытый ключ.' }
    $publicBefore = [IO.File]::ReadAllText($private + '.pub')
    Repair-ExamLabSshHostPublicKey $keygen $keyDirectory
    if ([IO.File]::ReadAllText($private + '.pub') -cne $publicBefore) { throw 'Повторное восстановление изменило публичный ключ.' }
    [IO.File]::WriteAllText($private + '.pub', 'damaged public part')
    Repair-ExamLabSshHostPublicKey $keygen $keyDirectory
    if ([IO.File]::ReadAllText($private + '.pub') -cne $publicBefore) { throw 'Повреждённая публичная часть не восстановлена.' }
    [IO.File]::WriteAllText($private, 'invalid private key')
    Assert-Throws { Repair-ExamLabSshHostPublicKey $keygen $keyDirectory } 'непригодный закрытый ключ'
    if ([IO.File]::ReadAllText($private) -cne 'invalid private key') { throw 'Непригодный закрытый ключ был молча заменён.' }
    if (Test-ExamLabSshOwnedPrivateDamaged $keyDirectory) { throw 'Нет journal — нет доказательства владения повреждёнными байтами.' }
    $owned = @{Schema=1;FileHashes=@{ssh_host_ed25519_key=(Get-FileHash $private).Hash}}
    $owned | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $keyDirectory 'examlab-recovery.resources.json')
    if (-not (Test-ExamLabSshOwnedPrivateDamaged $keyDirectory)) { throw 'Структурно непригодные собственные байты не распознаны.' }
    [IO.File]::WriteAllText($private, 'external change')
    if (Test-ExamLabSshOwnedPrivateDamaged $keyDirectory) { throw 'Чужое изменение не должно разрешать ротацию.' }
} finally { Remove-Item -LiteralPath $keyDirectory -Recurse -Force }
'PASS: реальная пара Ed25519 переиспользуется; публичная часть восстанавливается без смены закрытого ключа.'

# Portable uninstall scenarios run only in a temporary directory, with Windows cmdlets substituted.
$removeDefinition = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Remove-ExamLabManagedSsh'}, $true).Extent.Text
$removeDefinition = $removeDefinition.Replace("[Environment]::GetFolderPath('CommonApplicationData')", '$script:sshTestBase').Replace("[Environment]::GetFolderPath('Windows')", '$script:sshTestBase')
. ([scriptblock]::Create($removeDefinition))
$script:sshTestBase = Join-Path ([IO.Path]::GetTempPath()) ('examlab-remove-test-' + [Guid]::NewGuid().ToString('N'))
$testRoot = Join-Path $script:sshTestBase 'ssh'
$null = New-Item -ItemType Directory -Path $testRoot
$stores.PersistentStore.Clear()
$stores.ActiveStore.Clear()
function Get-Service { [CmdletBinding()]param($Name) }
$script:capabilityRemoved = 0
$script:capabilityState='Installed'
$script:capabilityRestart=$false
$script:capabilityHoldState=$false
function Get-WindowsCapability { param([switch]$Online,$Name) [pscustomobject]@{State=$script:capabilityState} }
function Remove-WindowsCapability {
    param([switch]$Online,$Name)
    $script:capabilityRemoved++
    if (-not $script:capabilityRestart -and -not $script:capabilityHoldState) { $script:capabilityState='NotPresent' }
    [pscustomobject]@{RestartNeeded=$script:capabilityRestart}
}
try {
    $marker = Join-Path $testRoot 'examlab-recovery.owner'
    $journal = Join-Path $testRoot 'examlab-recovery.resources.json'
    $file = Join-Path $testRoot 'sshd_config'
    [IO.File]::WriteAllText($marker, ('ExamLab-RecoverySSH:1:pending:' + ('a' * 43) + '='))
    $missing = Remove-ExamLabManagedSsh
    if ($missing.Status -cne 'NeedsReview' -or $script:capabilityRemoved) { throw 'Legacy SSH without hashes was removed.' }
    [IO.File]::WriteAllText($file, 'applied')
    $record = @{Schema=1;RootCreated=$true;FileHashes=@{sshd_config=(Get-FileHash $file).Hash}}
    $record | ConvertTo-Json | Set-Content -LiteralPath $journal
    [IO.File]::WriteAllText($file, 'external change')
    $conflict = Remove-ExamLabManagedSsh
    if ($conflict.Status -cne 'NeedsReview' -or $script:capabilityRemoved -or
        [IO.File]::ReadAllText($file) -cne 'external change') { throw 'SSH uninstall did not preserve external file change.' }
    [IO.File]::WriteAllText($file, 'applied')
    $script:capabilityHoldState=$true
    $unconfirmed = Remove-ExamLabManagedSsh
    if ($unconfirmed.Status -cne 'NeedsReview' -or -not (Test-Path -LiteralPath $marker) -or
        -not (Test-Path -LiteralPath $journal) -or -not (Test-Path -LiteralPath $file)) {
        throw 'Unconfirmed capability readback lost SSH ownership proof or files.'
    }
    $script:capabilityHoldState=$false
    $script:capabilityRestart=$true
    $pendingRestart = Remove-ExamLabManagedSsh
    if ($pendingRestart.Status -cne 'NeedsRestart' -or -not $pendingRestart.Residuals.Count -or
        -not (Test-Path -LiteralPath $marker) -or -not (Test-Path -LiteralPath $journal) -or
        [IO.File]::ReadAllText($file) -cne 'applied') { throw 'Pending reboot lost SSH ownership proof or files.' }
    # Windows finishes servicing during the simulated reboot; the repeat only cleans retained files.
    $script:capabilityRestart=$false
    $script:capabilityState='NotPresent'
    $removed = Remove-ExamLabManagedSsh
    if ($removed.Status -cne 'Removed' -or $removed.Residuals.Count -or $script:capabilityRemoved -ne 2 -or
        (Test-Path -LiteralPath $testRoot)) { throw 'Owned pending SSH installation not cleaned.' }
    if ((Remove-ExamLabManagedSsh).Status -cne 'NotOwned') { throw 'Repeated SSH uninstall is not idempotent.' }
    # A stock preexisting root is kept even after all our files are removed.
    $null = New-Item -ItemType Directory -Path $testRoot
    [IO.File]::WriteAllText($marker, ('ExamLab-RecoverySSH:1:pending:' + ('a' * 43) + '='))
    [IO.File]::WriteAllText($file, 'applied')
    @{Schema=1;RootCreated=$false;FileHashes=@{sshd_config=(Get-FileHash $file).Hash}} | ConvertTo-Json | Set-Content -LiteralPath $journal
    $preserved = Remove-ExamLabManagedSsh
    if ($preserved.Status -cne 'Removed' -or -not $preserved.PreservedRoot -or $preserved.Residuals.Count -or
        -not (Test-Path -LiteralPath $testRoot) -or @(Get-ChildItem -LiteralPath $testRoot -Force).Count) {
        throw 'Preexisting stock SSH directory was not preserved empty.'
    }

} finally { if (Test-Path -LiteralPath $script:sshTestBase) { Remove-Item -LiteralPath $script:sshTestBase -Recurse -Force } }
'PASS: удаление SSH сохраняет чужие изменения, выявляет legacy без хешей, очищает pending и допускает повтор (подменены Windows cmdlets).'

# Execute the actual existing-empty-root adoption block, using the portable filesystem.
$preparation = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-ExamLabOpenSshPreparation'}, $true)
$adoption = $preparation.Find({param($n) $n -is [Management.Automation.Language.IfStatementAst] -and
    $n.Extent.Text.StartsWith('if (-not (Test-Path -LiteralPath $marker))')}, $true)
if (-not $adoption) { throw 'Existing-root adoption branch not found.' }
$adopt = [scriptblock]::Create('param($root,$marker,$pending,$capability,$service,$defaultRuleName,$rules); ' + $adoption.Extent.Text)
$adoptionRoot = Join-Path ([IO.Path]::GetTempPath()) ('examlab-adopt-test-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $adoptionRoot
$stores.PersistentStore.Clear()
$stores.ActiveStore.Clear()
$listeners=@()
try {
    $marker = Join-Path $adoptionRoot 'examlab-recovery.owner'
    $pending = 'ExamLab-RecoverySSH:1:pending:' + ('a' * 43) + '='
    $foreign = Join-Path $adoptionRoot 'foreign-file'
    [IO.File]::WriteAllText($foreign, 'keep')
    Assert-Throws { & $adopt $adoptionRoot $marker $pending $absent $null 'OpenSSH-Server-In-TCP' $rules } 'непустой чужой root'
    if (Test-Path -LiteralPath $marker) { throw 'Непустой root принят во владение.' }
    if ([IO.File]::ReadAllText($foreign) -cne 'keep') { throw 'Чужой файл изменён.' }
    Remove-Item -LiteralPath $foreign
    & $adopt $adoptionRoot $marker $pending $absent $null 'OpenSSH-Server-In-TCP' $rules
    $ownership = [IO.File]::ReadAllText((Join-Path $adoptionRoot 'examlab-recovery.resources.json')) | ConvertFrom-Json
    if ($ownership.RootCreated -cne $false -or [IO.File]::ReadAllText($marker) -cne $pending) {
        throw 'Пустой предсуществующий root не записан как сохраняемый.'
    }
} finally { Remove-Item -LiteralPath $adoptionRoot -Recurse -Force }
'PASS: штатный read-only root допускается только пустым при отсутствии SSH; его ACL не переписывается, чужой непустой root отклоняется (Windows API подменены).'
