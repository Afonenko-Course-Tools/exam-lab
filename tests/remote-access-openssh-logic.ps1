$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$helper = Join-Path $PSScriptRoot '../setup/Prepare-ExamLabOpenSSH.ps1'
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($helper, [ref]$null, [ref]$parseErrors)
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

$config = (Get-ExamLabSshConfiguration) -split '\r?\n'
foreach ($expected in @('AddressFamily inet','Port 22','HostKey __PROGRAMDATA__/ssh/ssh_host_ed25519_key',
    'AuthenticationMethods publickey','PasswordAuthentication no','KbdInteractiveAuthentication no',
    'AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys',
    'AllowUsers examlab-recovery@10.135.250.231','DisableForwarding yes')) {
    if (@($config | Where-Object { $_ -ceq $expected }).Count -ne 1) {
        throw "Отсутствует точное ограничение OpenSSH: $expected."
    }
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
    ($rules[1].RemoteAddress -join ',') -cne '0.0.0.0-10.135.250.230,10.135.250.232-255.255.255.255,::/0' -or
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
$absent = [pscustomobject]@{ State='NotPresent' }
$names = @('OpenSSH-Server-In-TCP') + @($rules.Name)
Assert-ExamLabSshFreshHost $absent $null $names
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
