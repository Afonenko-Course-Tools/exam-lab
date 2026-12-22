
Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$helper = Join-Path $PSScriptRoot '../../../setup/Prepare-ExamLabOpenSSH.ps1'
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
    if ($Name) {
        if ($stores[$PolicyStore].ContainsKey($Name)) { $stores[$PolicyStore][$Name] }
    } else { $stores[$PolicyStore].Values }
}
function New-NetFirewallRule {
    param($Name,$Action,$RemoteAddress,$PolicyStore,$DisplayName,$Direction,$Enabled,$Profile,$Protocol,$LocalPort,$EdgeTraversalPolicy)
    $new = New-RuleFixture @{Name=$Name; Action=$Action; RemoteAddress=$RemoteAddress}
    $stores.PersistentStore[$Name] = $new
    $stores.ActiveStore[$Name] = $new
    $events.Add($Name)
}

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

# The lifecycle uses real files and ssh-keygen. DISM, SCM, NetSecurity and ACL writes are substituted.
$script:sshTestBase = Join-Path ([IO.Path]::GetTempPath()) ('examlab-lifecycle-' + [Guid]::NewGuid().ToString('N'))
$script:testRoot = Join-Path $script:sshTestBase 'ssh'
$null = New-Item -ItemType Directory -Path $script:testRoot -Force
$stores.PersistentStore.Clear()
$stores.ActiveStore.Clear()
$events.Clear()
$script:capabilityState = 'NotPresent'
$script:capabilityRestart = $false
$script:capabilityHoldState = $false
$script:boot = [datetime]::UtcNow
$script:service = $null
$script:unreadable = ''
$script:foreignListener = $false
$script:inspectionFailure = $false
$script:reloadFailure = $false
$script:replaceConfigDuringApply = $false
$script:capabilityExit = 0
$script:capabilityHoldInstall = $false
$script:detachOnDismRun = $false
$script:failBeforeDismRun = $false
$script:capabilityTask = $null
$script:dismRuns = 0
$script:dismRegisters = 0
$script:sshdPath = Join-Path $script:sshTestBase 'sshd.exe'
$script:fixtureKeygen = $keygen
$script:administratorFixture = [pscustomobject]@{
    Name='Teacher';Enabled=$true;SID=[pscustomobject]@{Value='S-1-5-21-1-2-3-1000'}
}
function Get-ExamLabSshRoot { $script:testRoot }
function Get-ExamLabSshBinary([string]$Name) {
    if ($Name -eq 'ssh-keygen') { $script:fixtureKeygen } else { $script:sshdPath }
}
$script:serverFoDPlatform=$false
function Test-ExamLabSshServerPlatform { $script:serverFoDPlatform }
function Get-ExamLabSshSystemDirectory { Join-Path $script:sshTestBase 'System32' }
function Assert-ExamLabSshCapabilityDacl($Actual,$Expected) {
    if ($Actual -cne $Expected) { Stop-ExamLabSshPlan 'Изменены разрешения задания DISM ExamLab.' }
}
function Resolve-ExamLabSshAccountSid([string]$Name) {
    if ($Name -in @('LocalSystem','NT AUTHORITY\СИСТЕМА','S-1-5-18')) { 'S-1-5-18' }
    elseif ($Name) { 'S-1-5-21-1-2-3-1000' }
}
function Connect-ExamLabSshScheduler {
    $folder = [pscustomobject]@{}
    Add-Member -InputObject $folder -MemberType ScriptMethod -Name GetTask -Value {
        param($Name)
        if ($script:capabilityTask) { return $script:capabilityTask }
        throw [Runtime.InteropServices.COMException]::new('Task missing.', -2147024894)
    }
    Add-Member -InputObject $folder -MemberType ScriptMethod -Name RegisterTaskDefinition -Value {
        param($Name,$Definition,$Flags,$User,$Password,$LogonType,$Dacl)
        if ($script:capabilityTask -or $Name -cne 'ExamLab-RecoverySSH-InstallCapability' -or
            $Flags -ne 0x12 -or $User -cne 'SYSTEM' -or $LogonType -ne 5 -or $null -ne $Password -or
            $Dacl -cne 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)') {
            throw 'Изменены параметры защищённой регистрации задания.'
        }
        # Task Scheduler returns the localized account name after storing the SID.
        $Definition.Principal.UserId = 'NT AUTHORITY\СИСТЕМА'
        $script:dismRegisters++
        $events.Add('Register-DISM')
        $script:capabilityTask = [pscustomobject]@{
            Path=('\' + $Name); Definition=$Definition; Dacl=$Dacl; State=3; LastTaskResult=0x41303; LastRunTime=[datetime]::MinValue
        }
        Add-Member -InputObject $script:capabilityTask -MemberType ScriptMethod -Name GetSecurityDescriptor -Value { $this.Dacl }
        Add-Member -InputObject $script:capabilityTask -MemberType ScriptMethod -Name Run -Value {
            if ($script:failBeforeDismRun) { throw 'Прерван запрос запуска задания SYSTEM.' }
            $script:dismRuns++
            $events.Add('Run-DISM')
            $this.State=4
            $this.LastTaskResult=0x41301
            $this.LastRunTime=$script:boot.AddSeconds(1).ToLocalTime()
            if ($script:detachOnDismRun) { throw 'Прервано ожидание задания SYSTEM.' }
            Complete-DismFixture $this
        }
        return $script:capabilityTask
    }
    Add-Member -InputObject $folder -MemberType ScriptMethod -Name DeleteTask -Value {
        param($Name,$Flags)
        if ($script:capabilityTask.State -ne 3) {
            throw 'Попытка удалить выполняющееся или незапущенное задание.'
        }
        $events.Add('Delete-DISM')
        $script:capabilityTask=$null
    }
    $service = [pscustomobject]@{Folder=$folder}
    Add-Member -InputObject $service -MemberType ScriptMethod -Name GetFolder -Value { $this.Folder }
    Add-Member -InputObject $service -MemberType ScriptMethod -Name NewTask -Value {
        $actions=[pscustomobject]@{Count=0; Action=$null}
        Add-Member -InputObject $actions -MemberType ScriptMethod -Name Create -Value {
            param($Type)
            $this.Count++
            $this.Action=[pscustomobject]@{Type=$Type;Path='';WorkingDirectory='';Arguments=''}
            $this.Action
        }
        Add-Member -InputObject $actions -MemberType ScriptMethod -Name Item -Value { $this.Action }
        [pscustomobject]@{
            RegistrationInfo=[pscustomobject]@{Source=''}
            Principal=[pscustomobject]@{UserId='';GroupId='';LogonType=0;RunLevel=0}
            Triggers=[pscustomobject]@{Count=0}; Actions=$actions
            Settings=[pscustomobject]@{
                Enabled=$true;AllowDemandStart=$true;MultipleInstances=2;RestartCount=0;ExecutionTimeLimit='PT72H'
                DisallowStartIfOnBatteries=$true;StopIfGoingOnBatteries=$true;RunOnlyIfIdle=$false
                RunOnlyIfNetworkAvailable=$false;StartWhenAvailable=$false
            }
        }
    }
    $service
}
function Assert-ExamLabSshAdministrator([string]$Name) {
    if ($Name -ne $script:administratorFixture.Name) { Stop-ExamLabSshPlan 'Администратор не подтверждён.' }
}
$script:sshdFixture = $null
function Get-LocalUser {
    [CmdletBinding()]param()
    $script:administratorFixture
    if ($script:sshdFixture) { $script:sshdFixture }
}
function Get-NetFirewallProfile { [CmdletBinding()]param($PolicyStore) 1..3 | ForEach-Object { [pscustomobject]@{Enabled='True'} } }
function Get-CimInstance {
    [CmdletBinding()]param([string]$ClassName,[string]$Filter)
    switch ($ClassName) {
        Win32_Service { if ($script:service) { $script:service } }
        Win32_OperatingSystem { [pscustomobject]@{LastBootUpTime=$script:boot} }
        default { throw "Непредусмотренный CIM: $ClassName." }
    }
}
function Get-NetTCPConnection {
    [CmdletBinding()]param($State)
    if ($script:inspectionFailure) { throw [UnauthorizedAccessException]::new('Запрещено чтение TCP.') }
    if ($script:foreignListener) { [pscustomobject]@{State='Listen';LocalPort=22;LocalAddress='0.0.0.0';OwningProcess=9000} }
    elseif ($script:service -and $script:service.State -eq 'Running') {
        [pscustomobject]@{State='Listen';LocalPort=22;LocalAddress='0.0.0.0';OwningProcess=$script:service.ProcessId}
    }
}
function Get-WindowsCapability {
    [CmdletBinding()]param([switch]$Online,$Name)
    [pscustomobject]@{State=$script:capabilityState}
}
function Add-WindowsCapability {
    [CmdletBinding()]param([switch]$Online,$Name)
    throw 'DISM вызван из текущего сеанса вместо задания SYSTEM.'
}
function Complete-DismFixture($Task) {
    $Task.State=3
    $Task.LastTaskResult=if ($script:capabilityRestart) { 3010 } else { $script:capabilityExit }
    if ($Task.LastTaskResult -in @(0,3010) -and -not $script:capabilityHoldInstall) {
        $script:capabilityState='Installed'
        $script:service=[pscustomobject]@{ State='Stopped';StartName='LocalSystem';StartMode='Manual';ProcessId=121;
            PathName=$script:sshdPath }
        $default = New-RuleFixture @{Name='OpenSSH-Server-In-TCP';Action='Allow';RemoteAddress=@('Any')}
        $stores.PersistentStore[$default.Name] = $default
        $stores.ActiveStore[$default.Name] = $default
    }
}
function Remove-WindowsCapability {
    [CmdletBinding()]param([switch]$Online,$Name)
    $events.Add('Remove-Capability')
    if (-not $script:capabilityRestart -and -not $script:capabilityHoldState) {
        $script:capabilityState='NotPresent'
        $script:service=$null
    }
    [pscustomobject]@{RestartNeeded=$script:capabilityRestart}
}
function Set-Service($Name,$StartupType) {
    $events.Add("Set-Service-$StartupType")
    $script:service.StartMode = if ($StartupType -eq 'Automatic') { 'Auto' } else { $StartupType }
    if ($script:replaceConfigDuringApply -and $StartupType -eq 'Disabled') {
        $script:replaceConfigDuringApply = $false
        [IO.File]::WriteAllText((Join-Path $script:testRoot 'sshd_config'),'concurrent replacement')
    }
}
function Stop-Service($Name) { $events.Add('Stop-Service'); $script:service.State='Stopped' }
function Start-Service($Name) {
    $events.Add('Start-Service')
    $accountRecord = Read-ExamLabSshResources (Join-Path $script:testRoot 'examlab-recovery.resources.json')
    if (-not $accountRecord.PSObject.Properties['ServiceAccountSid']?.Value -and
        -not $accountRecord.PSObject.Properties['ServiceAccountPending']?.Value) {
        throw 'Нет подтверждения создания системной учётной записи при первом запуске sshd или ремонте.'
    }
    if ($script:reloadFailure) { throw 'Прерван запуск sshd.' }
    $script:service.State='Running'
}
function Disable-NetFirewallRule($PolicyStore,$Name) {
    $events.Add("Disable-$Name")
    $stores[$PolicyStore][$Name].Enabled='False'
}
function Remove-NetFirewallRule($PolicyStore,$Name) {
    $events.Add("Remove-$Name")
    $null=$stores[$PolicyStore].Remove($Name)
    $null=$stores.ActiveStore.Remove($Name)
}
function Assert-ExamLabSshPrivatePath([string]$Path,[switch]$RootDirectory,[switch]$Directory,[switch]$StockPid,[switch]$GeneratedFile) {
    if ($Path -ceq $script:unreadable) { throw [UnauthorizedAccessException]::new('Запрещено чтение ACL.') }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint -or $item.PSIsContainer -ne ($RootDirectory -or $Directory)) {
        Stop-ExamLabSshPlan "Недопустимый путь OpenSSH в $Path."
    }
}
function New-ExamLabSshPrivateDirectory([string]$Path) { $null = [IO.Directory]::CreateDirectory($Path) }
function Get-ExamLabSshSecurity([bool]$Directory) { 'fixture-acl' }
function Set-Acl([string]$LiteralPath,$AclObject) { $events.Add("ACL-$(Split-Path -Leaf $LiteralPath)") }
$script:denyFoD = $false
function Get-ExamLabSshTrustedBinary([string]$Path) {
    if ($script:denyFoD -and $Path -like '*.cab') { Stop-ExamLabSshPlan 'Недопустимый владелец пакета.' }
}
function Assert-ExamLabSshEffectiveConfig([string]$Sshd,[string]$Config,[string]$AccountName,[switch]$Quiet) {
    if ([IO.File]::ReadAllText($Config) -cne ((Get-ExamLabSshConfiguration $AccountName) + [Environment]::NewLine)) {
        throw 'Во время запуска конфигурация не соответствует текущей.'
    }
    if (-not $Quiet) { $events.Add('Verify-Config') }
}
function Write-ExamLabSshPrivateFile([string]$Path,[string]$Content,[string]$ExpectedHash) {
    if (-not $PSBoundParameters.ContainsKey('ExpectedHash')) { $ExpectedHash=Get-ExamLabSshFileHash $Path }
    Assert-ExamLabSshFileUnchanged $Path $ExpectedHash
    if ((Split-Path -Leaf $Path) -in @('sshd_config','administrators_authorized_keys','ssh_host_ed25519_key.pub')) {
        Save-ExamLabSshFileOwnership $Path ([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Content)))
    }
    [IO.File]::WriteAllText($Path,$Content,[Text.UTF8Encoding]::new($false))
    $events.Add("Write-$(Split-Path -Leaf $Path)")
}
function Assert-Plan([string]$Expected,[string]$Scenario) {
    $count = $events.Count
    $snapshot = {
        (Get-ChildItem -LiteralPath $script:testRoot -Force -Recurse -File | Sort-Object FullName | Get-FileHash |
            ForEach-Object { "$($_.Path):$($_.Hash)" }) -join [Environment]::NewLine
    }
    $before = & $snapshot
    $script:testedPlan = Get-ExamLabOpenSshPreflight $key 'Teacher'
    if ($script:testedPlan.Status -cne $Expected -or $events.Count -ne $count -or (& $snapshot) -cne $before) {
        throw "Сценарий '$Scenario': ожидалось $Expected без записей, получено $($script:testedPlan.Status). $($script:testedPlan.Reason)"
    }
}

try {
    Assert-Plan 'Repair' 'нет OpenSSH, повторный Apply обязан установить компонент'
    if ($script:testedPlan.Reason -notlike '*Features on Demand*') { throw 'Пропущена внешняя зависимость DISM.' }
    $script:sshdFixture = [pscustomobject]@{Name='sshd'}
    Assert-Plan 'Blocked' 'остаток sshd при отсутствующем компоненте Windows'
    $script:sshdFixture = $null
    $foreign = Join-Path $script:testRoot 'outside-identity'
    [IO.File]::WriteAllText($foreign,'foreign file')
    Assert-Plan 'Blocked' 'неизвестный файл'
    Assert-Throws { Invoke-ExamLabOpenSshPreparation $key 'Teacher' } 'чужой каталог нельзя менять через Apply'
    if ([IO.File]::ReadAllText($foreign) -cne 'foreign file' -or $events.Count) { throw 'Чужой файл изменён.' }
    [IO.File]::Delete($foreign)
    $script:inspectionFailure=$true
    Assert-Plan 'Incomplete' 'доступ к TCP запрещён'
    $script:inspectionFailure=$false
    $script:foreignListener=$true
    Assert-Plan 'Blocked' 'чужой слушатель'
    $script:foreignListener=$false

    # Обезличенный плоский инвентарь ПК505-13. Эти штатные файлы наша служба не использует.
    $null=[IO.Directory]::CreateDirectory((Join-Path $script:testRoot 'logs'))
    $stock = [ordered]@{}
    foreach ($name in @('sshd.pid','ssh_host_dsa_key','ssh_host_dsa_key.pub','ssh_host_ecdsa_key',
        'ssh_host_ecdsa_key.pub','ssh_host_rsa_key','ssh_host_rsa_key.pub')) {
        $path = Join-Path $script:testRoot $name
        [IO.File]::WriteAllText($path,"stock $name")
        $stock[$path]=(Get-FileHash -LiteralPath $path).Hash
    }
    Assert-Plan 'Repair' 'фактический набор штатных остатков ПК505-13'
    $script:unreadable=Join-Path $script:testRoot 'ssh_host_dsa_key'
    Assert-Plan 'Incomplete' 'ACL штатного файла недоступен'
    $script:unreadable=''
    $public = Join-Path $script:testRoot 'ssh_host_ed25519_key.pub'
    [IO.File]::WriteAllText($public,'unowned Ed25519')
    Assert-Plan 'Blocked' 'лишний ключ хоста без владения'
    [IO.File]::Delete($public)
    $script:capabilityState='InstallPending'
    Assert-Plan 'NeedsRestart' 'промежуточное состояние Windows'
    $script:capabilityState='NotPresent'

    $writeTemp=Join-Path $script:testRoot '.examlab-recovery-0123456789abcdef0123456789abcdef'
    [IO.File]::WriteAllText($writeTemp,'незавершённая запись')
    $keyTemp=Join-Path $script:testRoot '.examlab-key-0123456789abcdef0123456789abcdef'
    $null=[IO.Directory]::CreateDirectory($keyTemp)
    $unexpected=Join-Path $keyTemp 'foreign'
    [IO.File]::WriteAllText($unexpected,'сохранить')
    Assert-Plan 'Blocked' 'чужой файл внутри каталога генерации'
    [IO.File]::Move($unexpected,(Join-Path $keyTemp 'key'))
    Assert-Plan 'Repair' 'незавершённая атомарная запись и генерация до фиксации ключа'
    $fingerprint = Invoke-ExamLabOpenSshPreparation $key 'Teacher'
    if ($fingerprint -cnotmatch '\ASHA256:[A-Za-z0-9+/]{43}\z' -or
        $events.IndexOf('Verify-Config') -ge $events.IndexOf('Start-Service') -or
        $events.IndexOf('ExamLab-RecoverySSH-InstallGuard') -ge $events.IndexOf('Register-DISM') -or
        $script:dismRuns -ne 1 -or $script:dismRegisters -ne 1 -or $script:capabilityTask -or
        (Test-Path -LiteralPath $writeTemp) -or (Test-Path -LiteralPath $keyTemp)) {
        throw 'Правильная конфигурация не подтверждена до запуска OpenSSH.'
    }
    $private = Join-Path $script:testRoot 'ssh_host_ed25519_key'
    $keyHash=(Get-FileHash -LiteralPath $private).Hash
    $marker=Join-Path $script:testRoot 'examlab-recovery.owner'
    $journal=Join-Path $script:testRoot 'examlab-recovery.resources.json'
    $config=Join-Path $script:testRoot 'sshd_config'
    Assert-Plan 'Ready' 'полностью настроенная служба'
    $originalServicePath=$script:service.PathName
    $script:service.PathName='C:\Alien\sshd.exe'
    Assert-Plan 'Blocked' 'внешний target службы'
    $script:service.PathName=$originalServicePath
    $script:service.State='Stopped'
    [IO.File]::Delete($public)
    Assert-Plan 'Repair' 'остановлена служба, отсутствует .pub'
    if ((Invoke-ExamLabOpenSshPreparation $key 'Teacher') -cne $fingerprint) { throw 'Ремонт сменил ключ хоста.' }

    [IO.File]::Delete($marker)
    Assert-Plan 'Repair' 'утрачен marker, адресные файлы и журнал совпадают'
    if ((Invoke-ExamLabOpenSshPreparation $key 'Teacher') -cne $fingerprint) { throw 'Восстановление marker сменило ключ.' }
    [IO.File]::Delete($journal)
    Assert-Plan 'Repair' 'утрачен журнал, marker и текущая конфигурация совпадают'
    $countBefore=$events.Count
    if ((Remove-ExamLabManagedSsh).Status -cne 'NeedsReview' -or $events.Count -ne $countBefore) {
        throw 'Удаление без адресного журнала совершило запись.'
    }
    if ((Invoke-ExamLabOpenSshPreparation $key 'Teacher') -cne $fingerprint) { throw 'Восстановление журнала сменило ключ.' }

    $configBefore=[IO.File]::ReadAllText($config)
    [IO.File]::WriteAllText($config,'foreign configuration')
    Assert-Plan 'Blocked' 'чужая конфигурация'
    $countBefore=$events.Count
    if ((Remove-ExamLabManagedSsh).Status -cne 'NeedsReview' -or $events.Count -ne $countBefore -or
        [IO.File]::ReadAllText($config) -cne 'foreign configuration') { throw 'Удаление изменило чужую конфигурацию.' }
    [IO.File]::WriteAllText($config,$configBefore)

    $script:capabilityHoldState=$true
    $unconfirmed = Remove-ExamLabManagedSsh
    if ($unconfirmed.Status -cne 'NeedsReview' -or -not (Test-Path -LiteralPath $marker) -or
        -not (Test-Path -LiteralPath $journal) -or -not (Test-Path -LiteralPath $config)) {
        throw 'Неподтверждённое удаление capability потеряло конфигурацию или владение.'
    }
    $script:capabilityHoldState=$false
    $script:capabilityRestart=$true
    if ((Remove-ExamLabManagedSsh).Status -cne 'NeedsRestart') { throw 'Требование перезагрузки при удалении потеряно.' }
    Assert-Plan 'NeedsRestart' 'повтор в той же загрузке'
    $script:capabilityRestart=$false
    $script:capabilityState='NotPresent'
    $script:service=$null
    $script:boot=$script:boot.AddMinutes(1)
    $removed=Remove-ExamLabManagedSsh
    if ($removed.Status -cne 'Removed' -or (Test-Path -LiteralPath $marker) -or (Test-Path -LiteralPath $config) -or
        (Get-FileHash -LiteralPath $private).Hash -cne $keyHash -or (Remove-ExamLabManagedSsh).Status -cne 'NotOwned') {
        throw 'RemoveOwned не оставил чистую, повторяемую сохранённую идентичность.'
    }
    Assert-Plan 'Repair' 'Prepare → RemoveOwned → Prepare'
    $script:capabilityRestart=$true
    $reboot=$false
    try { Invoke-ExamLabOpenSshPreparation $key 'Teacher' | Out-Null }
    catch { $reboot=$_.Exception.Data['ExamLabSshStatus'] -ceq 'NeedsRestart' }
    if (-not $reboot) { throw 'Требование перезагрузки при установке потеряно.' }
    Assert-Plan 'NeedsRestart' 'повтор Apply без перезагрузки'
    $script:boot=$script:boot.AddMinutes(1)
    $script:capabilityRestart=$false
    $script:reloadFailure=$true
    Assert-Throws { Invoke-ExamLabOpenSshPreparation $key 'Teacher' } 'поздний отказ запуска'
    if ((Get-FileHash -LiteralPath $private).Hash -cne $keyHash) { throw 'Поздний отказ потерял ключ хоста.' }
    Assert-Plan 'Repair' 'повтор после отказа запуска'
    $script:reloadFailure=$false
    if ((Invoke-ExamLabOpenSshPreparation $key 'Teacher') -cne $fingerprint -or
        (Get-FileHash -LiteralPath $private).Hash -cne $keyHash) { throw 'Повтор после удаления сменил ключ хоста.' }
    foreach ($path in $stock.Keys) {
        if ((Get-FileHash -LiteralPath $path).Hash -cne $stock[$path]) { throw "Изменён штатный остаток: $path." }
    }
    if (-not (Test-Path -LiteralPath (Join-Path $script:testRoot 'logs') -PathType Container)) { throw 'Удалены штатные logs.' }
    Assert-Plan 'Ready' 'конечная согласованная установка'

    $script:service.State='Stopped'
    $script:replaceConfigDuringApply=$true
    Assert-Throws { Invoke-ExamLabOpenSshPreparation $key 'Teacher' } 'чужая запись между Check и Apply'
    if ([IO.File]::ReadAllText($config) -cne 'concurrent replacement' -or (Get-FileHash -LiteralPath $private).Hash -cne $keyHash) {
        throw 'Apply затёр конкурентную запись или заменил подтверждённый ключ.'
    }
    [IO.File]::WriteAllText($config,$configBefore)
    if ((Invoke-ExamLabOpenSshPreparation $key 'Teacher') -cne $fingerprint) { throw 'Повтор после конфликта не восстановил доступ.' }

    [IO.File]::Delete($private)
    Assert-Plan 'Repair' 'подтверждённое отсутствие прежнего закрытого ключа'
    $replacementFingerprint=Invoke-ExamLabOpenSshPreparation $key 'Teacher'
    if ($replacementFingerprint -ceq $fingerprint) { throw 'Замена отсутствующего ключа сохранила устаревший отпечаток.' }
    [IO.File]::WriteAllText($private,'recorded malformed key')
    $record=Read-ExamLabSshResources $journal
    $record.FileHashes.ssh_host_ed25519_key=(Get-FileHash -LiteralPath $private).Hash
    Write-ExamLabSshPrivateFile $journal ($record | ConvertTo-Json -Depth 4)
    Assert-Plan 'Repair' 'точно записанные и структурно непригодные байты ключа'
    if ((Invoke-ExamLabOpenSshPreparation $key 'Teacher') -ceq $replacementFingerprint) {
        throw 'Замена испорченного ключа сохранила устаревший отпечаток.'
    }
    Assert-Plan 'Ready' 'допустимая ротация ключа подтверждена'

    $currentFingerprint=Get-ExamLabSshHostFingerprint $keygen $script:testRoot
    if ((Remove-ExamLabManagedSsh).Status -cne 'Removed') { throw 'Подготовка сценариев DISM не завершилась.' }
    $script:serverFoDPlatform=$true
    Assert-Plan 'Repair' '19044 x64, до загрузки CAB'
    if ($script:testedPlan.Reason -notlike '*с сервера ExamLab*без Windows Update*') { throw 'План не показывает доставку CAB.' }
    $tool = Join-Path $script:sshTestBase 'OpenSSH-Server-19041-amd64.cab'
    $bytes = [byte[]]::new(1290075)
    [IO.File]::WriteAllBytes($tool,$bytes)
    $countBefore=$script:dismRuns
    Assert-Throws { Invoke-ExamLabOpenSshPreparation $key 'Teacher' } 'без CAB и кэша'
    Assert-Throws { Invoke-ExamLabOpenSshPreparation $key 'Teacher' -ServerCab $tool } 'неверный SHA-256 исходного CAB'
    if ($script:dismRuns -ne $countBefore) { throw 'DISM вызван при неподтверждённом CAB.' }
    $script:fixtureHash = (Get-FileHash -LiteralPath $tool -Algorithm SHA256).Hash
    function Get-ExamLabSshServerCabHash { $script:fixtureHash }
    $script:failBeforeDismRun=$true
    Assert-Throws { Invoke-ExamLabOpenSshPreparation $key 'Teacher' -ServerCab $tool } 'прерывание после создания задания с CAB'
    $sourceDirectory=Get-ExamLabSshServerFoDDirectory
    $cache=Join-Path $sourceDirectory 'OpenSSH-Server-Package~31bf3856ad364e35~amd64~~.cab'
    $argsExpected='/Online /Add-Capability /CapabilityName:OpenSSH.Server~~~~0.0.1.0 /NoRestart /Source:"' + $sourceDirectory + '" /LimitAccess'
    if ($script:capabilityTask.Definition.Actions.Item(1).Arguments -cne $argsExpected -or
        (Get-FileHash -LiteralPath $cache).Hash -cne $script:fixtureHash -or
        (Get-FileHash -LiteralPath $tool).Hash -cne $script:fixtureHash) { throw 'Ошибка размещения доставленного CAB.' }
    $script:failBeforeDismRun=$false
    $registrations=$script:dismRegisters
    $bytes[0]=1
    [IO.File]::WriteAllBytes($cache,$bytes)
    Assert-Throws { Invoke-ExamLabOpenSshPreparation $key 'Teacher' -ServerCab $tool } 'подмена кэша CAB'
    if ($script:dismRuns -ne $countBefore) { throw 'DISM вызван после подмены CAB.' }
    [IO.File]::Delete($cache)
    [IO.File]::WriteAllText((Join-Path (Split-Path -Parent $sourceDirectory) 'interrupted.part'),'partial')
    Save-ExamLabSshServerFoD $tool
    if ((Invoke-ExamLabOpenSshPreparation $key 'Teacher') -cne $currentFingerprint -or
        $script:dismRegisters -ne $registrations -or $script:dismRuns -ne ($countBefore+1)) {
        throw 'Повторный запуск потерял ключ или не использовал подтверждённое задание.'
    }
    [IO.File]::Delete($tool)
    if ((Invoke-ExamLabOpenSshPreparation $key 'Teacher' -ServerCab $tool) -cne $currentFingerprint -or
        $script:dismRuns -ne ($countBefore+1)) { throw 'Для готовой службы повторно потребовался CAB.' }
    if ((Remove-ExamLabManagedSsh).Status -cne 'Removed') { throw 'Удаление после установки из CAB не завершилось.' }
    $script:serverFoDPlatform=$false
    foreach ($exitCode in @(0x80240438,0x80240438L)) {
        $script:capabilityExit=$exitCode
        $failure=$null
        try { Invoke-ExamLabOpenSshPreparation $key 'Teacher' | Out-Null } catch { $failure=$_.Exception.Message }
        if ($failure -notlike '*0x80240438*обновлений Windows недоступна*ExamLab-FoD*' -or
            $script:capabilityTask -or $script:capabilityState -cne 'NotPresent') {
            throw "Нет инструкции для недоступного источника Windows: $failure"
        }
    }
    $script:capabilityExit=-2147024891
    $failure=$null
    try { Invoke-ExamLabOpenSshPreparation $key 'Teacher' | Out-Null } catch { $failure=$_.Exception.Message }
    if ($failure -notmatch '0x80070005' -or $script:capabilityTask -or $script:capabilityState -cne 'NotPresent') {
        throw 'Точный код ошибки DISM не сохранён либо оставлено завершённое задание.'
    }

    $script:capabilityExit=0
    $script:failBeforeDismRun=$true
    Assert-Throws { Invoke-ExamLabOpenSshPreparation $key 'Teacher' } 'сбой непосредственно перед запуском DISM'
    Assert-Plan 'Repair' 'подтверждено незапущенное собственное задание DISM'
    if (-not $script:testedPlan.ResumeCapabilityInstall) { throw 'Нет маршрута Apply для незапущенного задания.' }
    $foD = Join-Path $script:sshTestBase 'ExamLab-FoD'
    $null = [IO.Directory]::CreateDirectory($foD)
    Assert-Plan 'Blocked' 'пустой источник'
    $arch = @{X64='amd64';Arm64='arm64';X86='x86'}[[Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()]
    $cab = Join-Path $foD "OpenSSH-Server-Package~31bf3856ad364e35~$arch~~.cab"
    [IO.File]::WriteAllText($cab,'fixture')
    $script:denyFoD=$true
    Assert-Plan 'Blocked' 'нет доверия к ACL пакета'
    $script:denyFoD=$false
    $extra = Join-Path $foD 'other.cab'
    [IO.File]::WriteAllText($extra,'unknown')
    Assert-Plan 'Blocked' 'посторонний файл рядом с пакетом'
    [IO.File]::Delete($extra)
    Assert-Plan 'Repair' 'после создания задания появился локальный источник'
    if ($script:testedPlan.Reason -notlike '*локального каталога*без Windows Update*') { throw 'План не показывает локальную установку.' }
    $expectedArgs='/Online /Add-Capability /CapabilityName:OpenSSH.Server~~~~0.0.1.0 /NoRestart /Source:"' + $foD + '" /LimitAccess'
    $registrations=$script:dismRegisters
    Assert-Throws { Invoke-ExamLabOpenSshPreparation $key 'Teacher' } 'сбой перед запуском нового локального задания'
    if ($script:capabilityTask.Definition.Actions.Item(1).Arguments -cne $expectedArgs -or
        $script:dismRegisters -ne ($registrations+1)) { throw 'Задание не заменено на локальное.' }
    Assert-Throws { Invoke-ExamLabOpenSshPreparation $key 'Teacher' } 'повтор без смены источника'
    if ($script:dismRegisters -ne ($registrations+1)) { throw 'Не переиспользовано проверенное локальное задание.' }
    $countBefore=$script:dismRuns
    if ((Remove-ExamLabManagedSsh).Status -cne 'Removed' -or $script:capabilityTask -or $script:dismRuns -ne $countBefore) {
        throw 'Незапущенное задание не удалось снять при явном удалении SSH.'
    }
    $script:failBeforeDismRun=$false

    $script:detachOnDismRun=$true
    $failure=$null
    try { Invoke-ExamLabOpenSshPreparation $key 'Teacher' | Out-Null } catch { $failure=$_.Exception }
    if (-not $failure -or -not $failure.Data['ExamLabSshServicingInProgress']) {
        throw 'После потери связи задача могла выполняться без сигнала владельцу отката.'
    }
    $script:detachOnDismRun=$false
    if ($script:capabilityTask.Definition.Actions.Item(1).Arguments -cne $expectedArgs) { throw 'Локальный источник не использован.' }
    [IO.File]::Delete($cab)
    [IO.Directory]::Delete($foD)
    Assert-Plan 'Incomplete' 'сохранилось активное задание DISM'
    $registrations=$script:dismRegisters
    $countBefore=$script:dismRuns
    $failure=$null
    try { Invoke-ExamLabOpenSshPreparation $key 'Teacher' | Out-Null } catch { $failure=$_.Exception }
    if (-not $failure -or -not $failure.Data['ExamLabSshServicingInProgress'] -or
        (Remove-ExamLabManagedSsh).Status -cne 'NeedsReview' -or $script:dismRuns -ne $countBefore -or
        $script:dismRegisters -ne $registrations -or -not $stores.ActiveStore['ExamLab-RecoverySSH-InstallGuard']) {
        throw 'Повтор или удаление затронули выполняющееся задание DISM и его временную блокировку.'
    }
    $action=$script:capabilityTask.Definition.Actions.Item(1)
    $verifiedArgs=$action.Arguments
    $action.Arguments='/Online /Remove-Capability'
    Assert-Plan 'Blocked' 'задача подменена'
    $action.Arguments=$verifiedArgs
    $script:capabilityRestart=$true
    Complete-DismFixture $script:capabilityTask
    Assert-Plan 'NeedsRestart' 'нативный 3010 получен после потери связи, журнал ещё не обновлён'
    $script:boot=$script:boot.AddMinutes(1)
    $script:capabilityRestart=$false
    Assert-Plan 'Repair' 'после перезагрузки используется завершённое задание'
    if (-not $script:testedPlan.ResumeCapabilityInstall -or
        (Invoke-ExamLabOpenSshPreparation $key 'Teacher') -cne $currentFingerprint -or
        $script:dismRuns -ne $countBefore -or $script:dismRegisters -ne $registrations -or $script:capabilityTask) {
        throw 'Возобновление после DISM 3010 повторило установку или потеряло ключ.'
    }

    if ((Remove-ExamLabManagedSsh).Status -cne 'Removed') { throw 'Не удалось подготовить сценарий ложного успеха DISM.' }
    $script:capabilityHoldInstall=$true
    Assert-Throws { Invoke-ExamLabOpenSshPreparation $key 'Teacher' } 'DISM вернул 0, capability всё ещё отсутствует'
    Assert-Plan 'Incomplete' 'результат 0 без подтверждения Windows'
    $script:capabilityHoldInstall=$false
    Complete-DismFixture $script:capabilityTask
    Assert-Plan 'Repair' 'подтверждена установка после повторного чтения'
    if ((Invoke-ExamLabOpenSshPreparation $key 'Teacher') -cne $currentFingerprint) { throw 'Сверка capability потеряла ключ.' }
} finally {
    Remove-Item -LiteralPath $script:sshTestBase -Recurse -Force
}
'PASS: общий read-only SSH-план и полный Prepare → RemoveOwned → Prepare сохраняют отпечаток и штатные остатки (Windows API подменены).'
