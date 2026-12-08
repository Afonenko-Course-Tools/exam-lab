#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param([Parameter(Mandatory)][string]$PublicKey)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-ExamLabSshOperatorKey([string]$Key) {
    if ($Key.Length -gt 1024 -or $Key -cnotmatch '\Assh-ed25519 ([A-Za-z0-9+/]{68})(?: [ -~]*)?\z') {
        throw 'Требуется ровно одна строка открытого ключа ssh-ed25519.'
    }
    $base64 = $Matches[1]
    $blob = [Convert]::FromBase64String($base64)
    $prefix = [byte[]]@(0,0,0,11,115,115,104,45,101,100,50,53,53,49,57,0,0,0,32)
    if ($blob.Length -ne 51 -or
        [Convert]::ToBase64String([byte[]]$blob[0..18]) -cne [Convert]::ToBase64String($prefix)) {
        throw 'Открытый ключ не содержит стандартную запись Ed25519.'
    }
    "ssh-ed25519 $base64"
}

function Get-ExamLabSshConfiguration {
    @'
# Управляется ExamLab Recovery SSH.
Port 22
AddressFamily inet
ListenAddress 0.0.0.0
HostKey __PROGRAMDATA__/ssh/ssh_host_ed25519_key
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys
AllowUsers examlab-recovery@10.135.250.231
DisableForwarding yes
Subsystem sftp sftp-server.exe
'@
}

function Get-ExamLabSshSecurity([bool]$Directory) {
    $acl = if ($Directory) {
        [Security.AccessControl.DirectorySecurity]::new()
    } else {
        [Security.AccessControl.FileSecurity]::new()
    }
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    $inheritance = if ($Directory) { 'ContainerInherit, ObjectInherit' } else { 'None' }
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $identity = [Security.Principal.SecurityIdentifier]::new($sid)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $identity, 'FullControl', $inheritance, 'None', 'Allow'))
    }
    $acl
}

function Assert-ExamLabSshPrivatePath([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Недопустимая точка повторного анализа OpenSSH в $Path."
    }
    $acl = Get-Acl -LiteralPath $Path
    $sidType = [Security.Principal.SecurityIdentifier]
    $trusted = @('S-1-5-18', 'S-1-5-32-544')
    $rules = @($acl.GetAccessRules($true, $true, $sidType))
    $full = [Security.AccessControl.FileSystemRights]::FullControl
    if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner($sidType).Value -notin $trusted -or
        $rules.Count -ne 2 -or @($rules | Where-Object {
            $_.IdentityReference.Value -notin $trusted -or $_.AccessControlType -ne 'Allow' -or
            ($_.FileSystemRights -band $full) -ne $full
        }).Count -or @($rules.IdentityReference.Value | Sort-Object -Unique).Count -ne 2) {
        throw "Незащищённый ACL OpenSSH в $Path."
    }
}

function New-ExamLabSshPrivateDirectory([string]$Path) {
    $acl = Get-ExamLabSshSecurity $true
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        [IO.Directory]::CreateDirectory($Path, $acl) | Out-Null
    } else {
        [IO.FileSystemAclExtensions]::CreateDirectory($acl, $Path) | Out-Null
    }
    Assert-ExamLabSshPrivatePath $Path
}

function Write-ExamLabSshPrivateFile([string]$Path, [string]$Content) {
    if (Test-Path -LiteralPath $Path) { Assert-ExamLabSshPrivatePath $Path }
    $temp = Join-Path (Split-Path -Parent $Path) ('.examlab-recovery-' + [Guid]::NewGuid().ToString('N'))
    try {
        # The protected directory grants access only to Administrators and SYSTEM.
        [IO.File]::WriteAllText($temp, $Content, [Text.UTF8Encoding]::new($false))
        Set-Acl -LiteralPath $temp -AclObject (Get-ExamLabSshSecurity $false)
        if ([IO.File]::Exists($Path)) {
            [IO.File]::Replace($temp, $Path, [NullString]::Value)
        } else {
            [IO.File]::Move($temp, $Path)
        }
        Assert-ExamLabSshPrivatePath $Path
    } finally {
        if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
    }
}

function Get-ExamLabSshRules {
    @(
        @{ Name='ExamLab-RecoverySSH-InstallGuard'; Action='Block'; RemoteAddress=@('Any') }
        @{ Name='ExamLab-RecoverySSH-Block'; Action='Block'; RemoteAddress=@(
            '0.0.0.0-10.135.250.230', '10.135.250.232-255.255.255.255', '::/0') }
        @{ Name='ExamLab-RecoverySSH-Allow'; Action='Allow'; RemoteAddress=@('10.135.250.231') }
    )
}

function Get-ExamLabSshFirewallRule([string]$Name, [string]$Store) {
    @(Get-NetFirewallRule -PolicyStore $Store -Name $Name -ErrorAction SilentlyContinue)
}

function Assert-ExamLabSshFirewallRule($Actual, [hashtable]$Expected) {
    $ports = $Actual | Get-NetFirewallPortFilter
    $addresses = $Actual | Get-NetFirewallAddressFilter
    $service = $Actual | Get-NetFirewallServiceFilter
    $application = $Actual | Get-NetFirewallApplicationFilter
    $interfaces = $Actual | Get-NetFirewallInterfaceFilter
    $interfaceTypes = $Actual | Get-NetFirewallInterfaceTypeFilter
    $remote = $addresses.RemoteAddress | ForEach-Object { $_ -replace '^10\.135\.250\.231/32$', '10.135.250.231' }
    $actualRemote = ($remote | Sort-Object) -join ','
    $expectedRemote = ($Expected.RemoteAddress | Sort-Object) -join ','
    if ($Actual.Direction -ne 'Inbound' -or $Actual.Action -ne $Expected.Action -or $Actual.Profile -ne 'Any' -or
        $Actual.Enabled -ne 'True' -or $Actual.EdgeTraversalPolicy -ne 'Block' -or
        $ports.Protocol -notin @('TCP', '6') -or @($ports.LocalPort).Count -ne 1 -or $ports.LocalPort -ne '22' -or
        $ports.RemotePort -ne 'Any' -or $addresses.LocalAddress -ne 'Any' -or
        $service.Service -ne 'Any' -or $application.Program -ne 'Any' -or
        $interfaces.InterfaceAlias -ne 'Any' -or $interfaceTypes.InterfaceType -ne 'Any' -or
        $actualRemote -cne $expectedRemote) {
        throw "Правило OpenSSH не соответствует назначенной области: $($Expected.Name)."
    }
}

function Assert-ExamLabSshEffectiveRule([hashtable]$Rule) {
    $effective = @(Get-ExamLabSshFirewallRule $Rule.Name 'ActiveStore')
    if ($effective.Count -ne 1) { throw "Правило OpenSSH не действует: $($Rule.Name)." }
    Assert-ExamLabSshFirewallRule $effective[0] $Rule
}

function Enable-ExamLabSshFirewallRule([hashtable]$Rule) {
    $stored = @(Get-ExamLabSshFirewallRule $Rule.Name 'PersistentStore')
    if (-not $stored.Count) {
        if (@(Get-ExamLabSshFirewallRule $Rule.Name 'ActiveStore').Count) {
            throw "Обнаружено чужое активное правило OpenSSH: $($Rule.Name)."
        }
        $scope = @{
            PolicyStore='PersistentStore'; DisplayName=$Rule.Name; Direction='Inbound'
            Enabled='True'; Profile='Any'; Protocol='TCP'; LocalPort=22; EdgeTraversalPolicy='Block'
        }
        New-NetFirewallRule @Rule @scope | Out-Null
    } elseif ($stored.Count -ne 1) {
        throw "Обнаружены дубли правил OpenSSH: $($Rule.Name)."
    } else {
        Assert-ExamLabSshFirewallRule $stored[0] $Rule
    }
    Assert-ExamLabSshEffectiveRule $Rule
}

function Assert-ExamLabSshFirewallReady {
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if ($profiles.Count -ne 3 -or @($profiles | Where-Object { $_.Enabled -ne 'True' }).Count) {
        throw 'Windows Firewall должен действовать для всех трёх профилей.'
    }
}

function Get-ExamLabSshService([string]$Sshd) {
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='sshd'"
    if (-not $service -or $service.StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM') -or
        [string]$service.PathName -notin @($Sshd, ('"' + $Sshd + '"'))) {
        throw 'Служба sshd использует чужую конфигурацию или учётную запись.'
    }
    $service
}

function Assert-ExamLabSshListener([string]$Sshd) {
    $service = Get-ExamLabSshService $Sshd
    $listeners = @(Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq 22)
    if ($service.State -ne 'Running' -or $service.StartMode -ne 'Auto' -or $listeners.Count -ne 1 -or
        $listeners[0].OwningProcess -ne $service.ProcessId -or $listeners[0].LocalAddress -ne '0.0.0.0') {
        throw 'Не подтверждён единственный IPv4-слушатель штатной службы sshd на TCP 22.'
    }
}

function Assert-ExamLabSshEffectiveConfig([string]$Sshd, [string]$Config) {
    $null = & $Sshd -t -f $Config 2>&1
    if ($LASTEXITCODE -ne 0) { throw 'Синтаксис или ключ хоста OpenSSH отклонён.' }
    $effective = @(& $Sshd -T -f $Config -C 'user=examlab-recovery,host=exam-lab-controller,addr=10.135.250.231' 2>&1)
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось прочитать действующую конфигурацию OpenSSH.' }
    foreach ($line in @(
        'port 22','addressfamily inet','authenticationmethods publickey','pubkeyauthentication yes',
        'passwordauthentication no','kbdinteractiveauthentication no','permitemptypasswords no',
        'allowusers examlab-recovery@10.135.250.231','disableforwarding yes'
    )) {
        if (@($effective | Where-Object { "$_" -ieq $line }).Count -ne 1) {
            throw "Не подтверждён параметр OpenSSH: $line."
        }
    }
    $paths = @($effective | Where-Object { "$_" -match '^authorizedkeysfile\s+' })
    if ($paths.Count -ne 1) { throw 'Не подтверждён единственный файл ключей OpenSSH.' }
    $configured = ($paths[0] -split '\s+', 2)[1].Trim('"').Replace('\', '/')
    $expected = (Join-Path (Split-Path -Parent $Config) 'administrators_authorized_keys').Replace('\', '/')
    if ($configured -notin @('__PROGRAMDATA__/ssh/administrators_authorized_keys', $expected)) {
        throw 'Служба OpenSSH использует чужой файл авторизации.'
    }
}

function Get-ExamLabSshHostFingerprint([string]$Keygen, [string]$Directory) {
    $hostKey = Join-Path $Directory 'ssh_host_ed25519_key'
    $public = @(& $Keygen -y -f $hostKey 2>&1)
    if ($LASTEXITCODE -ne 0 -or $public.Count -ne 1) {
        throw 'Не подтверждён отпечаток ключа хоста Ed25519.'
    }
    $fields = $public[0] -split ' ', 3
    if ($fields.Count -lt 2) { throw 'Не подтверждён открытый ключ хоста Ed25519.' }
    $normalized = Get-ExamLabSshOperatorKey ($fields[0..1] -join ' ')
    $blob = [Convert]::FromBase64String($normalized.Substring(12))
    $hash = [Security.Cryptography.SHA256]::Create()
    try { 'SHA256:' + [Convert]::ToBase64String($hash.ComputeHash($blob)).TrimEnd('=') }
    finally { $hash.Dispose() }
}

function Assert-ExamLabSshRecoveryAccount {
    $account = Get-LocalUser -Name 'ExamLab-Recovery'
    $administrators = Get-LocalGroupMember -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    if (-not $account.Enabled -or $account.SID.Value -notin @($administrators | ForEach-Object { $_.SID.Value })) {
        throw 'Локальная учётная запись ExamLab-Recovery должна быть включённым администратором.'
    }
}

function Assert-ExamLabSshFreshHost($Capability, $Service, [string[]]$RuleNames) {
    if ($Service -or $Capability.State -ne 'NotPresent' -or
        @(Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq 22).Count) {
        throw 'Найдена существующая служба OpenSSH или другой процесс на порту 22.'
    }
    foreach ($name in $RuleNames) {
        if (@(Get-ExamLabSshFirewallRule $name 'PersistentStore').Count -or
            @(Get-ExamLabSshFirewallRule $name 'ActiveStore').Count) {
            throw "Обнаружено чужое правило OpenSSH: $name."
        }
    }
}

function Invoke-ExamLabOpenSshPreparation([string]$Key) {
    $operatorKey = Get-ExamLabSshOperatorKey $Key
    $root = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ssh'
    $windows = [Environment]::GetFolderPath('Windows')
    $marker = Join-Path $root 'examlab-recovery.owner'
    $config = Join-Path $root 'sshd_config'
    $authorized = Join-Path $root 'administrators_authorized_keys'
    $hostKey = Join-Path $root 'ssh_host_ed25519_key'
    $sshd = Join-Path $windows 'System32\OpenSSH\sshd.exe'
    $keygen = Join-Path $windows 'System32\OpenSSH\ssh-keygen.exe'
    $capabilityName = 'OpenSSH.Server~~~~0.0.1.0'
    $defaultRuleName = 'OpenSSH-Server-In-TCP'
    $rules = @(Get-ExamLabSshRules)
    $guard = $rules[0]
    $authLine = 'from="10.135.250.231" ' + $operatorKey + [Environment]::NewLine
    $configuration = (Get-ExamLabSshConfiguration) + [Environment]::NewLine
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $keyId = [Convert]::ToBase64String($hash.ComputeHash([Text.Encoding]::ASCII.GetBytes($operatorKey))) }
    finally { $hash.Dispose() }
    $pending = "ExamLab-RecoverySSH:1:pending:$keyId"
    $readyPrefix = "ExamLab-RecoverySSH:1:ready:${keyId}:"
    $recordedFingerprint = $null

    Assert-ExamLabSshRecoveryAccount
    Assert-ExamLabSshFirewallReady
    $capability = Get-WindowsCapability -Online -Name $capabilityName
    $service = Get-Service -Name sshd -ErrorAction SilentlyContinue
    $intent = $null
    if (Test-Path -LiteralPath $root) {
        Assert-ExamLabSshPrivatePath $root
        if (-not (Test-Path -LiteralPath $marker)) { throw 'Существующий каталог OpenSSH не принадлежит ExamLab.' }
        Assert-ExamLabSshPrivatePath $marker
        $intent = [IO.File]::ReadAllText($marker)
        if ($intent -cne $pending) {
            if (-not $intent.StartsWith($readyPrefix, [StringComparison]::Ordinal)) {
                throw 'Найден другой владелец или открытый ключ OpenSSH.'
            }
            $recordedFingerprint = $intent.Substring($readyPrefix.Length)
            if ($recordedFingerprint -cnotmatch '\ASHA256:[A-Za-z0-9+/]{43}\z') {
                throw 'Повреждён записанный отпечаток OpenSSH.'
            }
        }
    } else {
        Assert-ExamLabSshFreshHost $capability $service (@($defaultRuleName) + @($rules.Name))
        New-ExamLabSshPrivateDirectory $root
        Write-ExamLabSshPrivateFile $marker $pending
    }

    if ($recordedFingerprint) {
        foreach ($file in @($config,$authorized,$hostKey)) { Assert-ExamLabSshPrivatePath $file }
        if ([IO.File]::ReadAllText($config) -cne $configuration -or [IO.File]::ReadAllText($authorized) -cne $authLine -or
            $capability.State -ne 'Installed') { throw 'Защищённая конфигурация OpenSSH изменилась.' }
        foreach ($rule in $rules[1..2]) { Assert-ExamLabSshEffectiveRule $rule }
        if (@(Get-ExamLabSshFirewallRule $guard.Name 'ActiveStore').Count -or
            @(Get-ExamLabSshFirewallRule $defaultRuleName 'ActiveStore' | Where-Object Enabled -eq 'True').Count) {
            throw 'Действует непредусмотренное правило для OpenSSH.'
        }
        Assert-ExamLabSshEffectiveConfig $sshd $config
        Assert-ExamLabSshListener $sshd
        $fingerprint = Get-ExamLabSshHostFingerprint $keygen $root
        if ($fingerprint -cne $recordedFingerprint) { throw 'Ключ хоста OpenSSH изменился.' }
        return $fingerprint
    }

    if ($service) { $null = Get-ExamLabSshService $sshd }
    # Keep inbound TCP 22 blocked throughout preparation, including after a partial capability install.
    Enable-ExamLabSshFirewallRule $guard
    $ownedService = $false
    try {
        if ($capability.State -eq 'NotPresent') {
            $installed = Add-WindowsCapability -Online -Name $capabilityName
            if ($installed.RestartNeeded) { throw 'Компонент OpenSSH требует перезагрузки. Повторите настройку после неё.' }
        } elseif ($capability.State -ne 'Installed') {
            throw 'Компонент OpenSSH находится в промежуточном состоянии.'
        }
        $null = Get-ExamLabSshService $sshd
        $ownedService = $true
        Set-Service -Name sshd -StartupType Disabled
        if ((Get-Service -Name sshd).Status -ne 'Stopped') { Stop-Service -Name sshd }

        $defaultRule = @(Get-ExamLabSshFirewallRule $defaultRuleName 'PersistentStore')
        if ($defaultRule.Count -gt 1) { throw 'Обнаружены дубли штатного правила OpenSSH.' }
        if ($defaultRule.Count) {
            $defaultPort = $defaultRule[0] | Get-NetFirewallPortFilter
            if ($defaultRule[0].Direction -ne 'Inbound' -or $defaultRule[0].Action -ne 'Allow' -or
                $defaultPort.Protocol -notin @('TCP','6') -or $defaultPort.LocalPort -ne '22') {
                throw 'Существующее штатное правило OpenSSH изменено.'
            }
            Disable-NetFirewallRule -PolicyStore PersistentStore -Name $defaultRuleName | Out-Null
        }
        if (@(Get-ExamLabSshFirewallRule $defaultRuleName 'ActiveStore' | Where-Object Enabled -eq 'True').Count) {
            throw 'Широкое штатное разрешение OpenSSH всё ещё действует.'
        }

        Assert-ExamLabSshPrivatePath $root
        if (-not (Test-Path -LiteralPath $hostKey)) {
            $null = & $keygen -A 2>&1
            if ($LASTEXITCODE -ne 0) { throw 'Не удалось создать ключ хоста OpenSSH.' }
        }
        if ((Get-Item -LiteralPath $hostKey -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Недопустимый путь закрытого ключа хоста.'
        }
        Set-Acl -LiteralPath $hostKey -AclObject (Get-ExamLabSshSecurity $false)
        Assert-ExamLabSshPrivatePath $hostKey
        Write-ExamLabSshPrivateFile $config $configuration
        Write-ExamLabSshPrivateFile $authorized $authLine
        Assert-ExamLabSshEffectiveConfig $sshd $config
        $fingerprint = Get-ExamLabSshHostFingerprint $keygen $root
        foreach ($rule in $rules[1..2]) { Enable-ExamLabSshFirewallRule $rule }
        Assert-ExamLabSshFirewallReady
        Set-Service -Name sshd -StartupType Automatic
        Start-Service -Name sshd
        $deadline = (Get-Date).AddSeconds(10)
        do {
            try { Assert-ExamLabSshListener $sshd; break }
            catch {
                if ((Get-Date) -ge $deadline) { throw }
                Start-Sleep -Milliseconds 250
            }
        } while ($true)
        Remove-NetFirewallRule -PolicyStore PersistentStore -Name $guard.Name
        if (@(Get-ExamLabSshFirewallRule $guard.Name 'ActiveStore').Count) {
            throw 'Не удалось снять временную блокировку установки OpenSSH.'
        }
        Write-ExamLabSshPrivateFile $marker ($readyPrefix + $fingerprint)
        return $fingerprint
    } catch {
        if ($ownedService) {
            try {
                Set-Service -Name sshd -StartupType Disabled
                Stop-Service -Name sshd
            } catch {
                Write-Warning 'Не удалось остановить управляемый sshd. Проверьте блокировку порта 22.'
            }
        }
        try { Enable-ExamLabSshFirewallRule $guard } catch { Write-Warning 'Не подтверждена временная блокировка OpenSSH.' }
        throw
    }
}

$mutex = [Threading.Mutex]::new($false, 'Global\ExamLab-RecoverySSH-Install')
$locked = $false
try {
    try { $locked = $mutex.WaitOne([TimeSpan]::FromSeconds(10)) }
    catch [Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { throw 'Уже выполняется другая настройка OpenSSH ExamLab.' }
    $fingerprint = Invoke-ExamLabOpenSshPreparation $PublicKey
    [pscustomobject]@{ Port = 22; HostKeyFingerprint = $fingerprint }
} finally {
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
