#requires -Version 7.6
#requires -RunAsAdministrator
[CmdletBinding()]
param([string]$PublicKey, [string]$AdministratorName,
    [ValidateSet('Prepare','Uninstall')][string]$Action='Prepare')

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

function Get-ExamLabSshAccountName([string]$Name) {
    if ($Name -cnotmatch '\A[\p{L}\p{Nd}_.-]{1,64}\z') {
        throw 'Имя администратора не поддерживается безопасной конфигурацией OpenSSH.'
    }
    $Name.ToLowerInvariant()
}

function Get-ExamLabSshConfiguration([string]$AccountName) {
    $account = Get-ExamLabSshAccountName $AccountName
    (@'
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
AllowUsers __ACCOUNT__@10.135.250.231
DisableForwarding yes
Subsystem sftp sftp-server.exe
'@).Replace('__ACCOUNT__', $account)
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

function Assert-ExamLabSshAclRules([string]$Owner, [bool]$Protected, [object[]]$Rules, [switch]$RootDirectory) {
    $trusted = @('S-1-5-18', 'S-1-5-32-544')
    $full = [Security.AccessControl.FileSystemRights]::FullControl
    $read = [Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [Security.AccessControl.FileSystemRights]::Synchronize
    $privateRules = @($Rules | Where-Object { $_.IdentityReference.Value -in $trusted })
    $publicRules = @($Rules | Where-Object { $_.IdentityReference.Value -notin $trusted })
    if (-not $Protected -or $Owner -notin $trusted -or $privateRules.Count -ne 2 -or
        @($privateRules | Where-Object { $_.AccessControlType -ne 'Allow' -or ($_.FileSystemRights -band $full) -ne $full }).Count -or
        @($privateRules.IdentityReference.Value | Sort-Object -Unique).Count -ne 2) { throw 'Незащищённый ACL OpenSSH.' }
    if ($publicRules.Count) {
        if (-not $RootDirectory -or $publicRules.Count -ne 1 -or
            $publicRules[0].IdentityReference.Value -cne 'S-1-5-11' -or $publicRules[0].AccessControlType -ne 'Allow' -or
            $publicRules[0].FileSystemRights -ne $read -or $publicRules[0].IsInherited -or
            [int]$publicRules[0].InheritanceFlags -ne 3 -or [int]$publicRules[0].PropagationFlags -ne 0) {
            throw 'Непредусмотренный ACL OpenSSH: разрешён только штатный read-only ACE каталога.'
        }
    }
}

function Assert-ExamLabSshPrivatePath([string]$Path, [switch]$RootDirectory) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint -or ($RootDirectory -and -not $item.PSIsContainer)) {
        throw "Недопустимый путь OpenSSH в $Path."
    }
    $acl = Get-Acl -LiteralPath $Path
    $sidType = [Security.Principal.SecurityIdentifier]
    Assert-ExamLabSshAclRules $acl.GetOwner($sidType).Value $acl.AreAccessRulesProtected `
        @($acl.GetAccessRules($true, $true, $sidType)) -RootDirectory:$RootDirectory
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
    if ((Split-Path -Leaf $Path) -in @('sshd_config','administrators_authorized_keys','ssh_host_ed25519_key.pub')) {
        Save-ExamLabSshFileOwnership $Path ([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Content)))
    }
    $temp = Join-Path (Split-Path -Parent $Path) ('.examlab-recovery-' + [Guid]::NewGuid().ToString('N'))
    try {
        # Set the protected DACL at creation, before writing any bytes. A stock
        # root can have a read-only Authenticated Users ACE which must not leak
        # into even a short-lived file.
        $stream = [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($temp),
            [IO.FileMode]::CreateNew, [Security.AccessControl.FileSystemRights]::Write,
            [IO.FileShare]::None, 4096, [IO.FileOptions]::None, (Get-ExamLabSshSecurity $false))
        try {
            $bytes = [Text.UTF8Encoding]::new($false).GetBytes($Content)
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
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

function Save-ExamLabSshFileOwnership([string]$Path, [byte[]]$Hash) {
    $journal = Join-Path (Split-Path -Parent $Path) 'examlab-recovery.resources.json'
    $record = [pscustomobject]@{Schema=1; RootCreated=$false; FileHashes=[pscustomobject]@{}}
    if (Test-Path -LiteralPath $journal) {
        Assert-ExamLabSshPrivatePath $journal
        $record = [IO.File]::ReadAllText($journal) | ConvertFrom-Json
        if ($record.Schema -ne 1 -or $record.FileHashes -isnot [pscustomobject]) { throw 'Повреждён список файлов SSH.' }
    }
    $name = Split-Path -Leaf $Path
    Add-Member -InputObject $record.FileHashes -NotePropertyName $name -NotePropertyValue ([Convert]::ToHexString($Hash)) -Force
    Write-ExamLabSshPrivateFile $journal ($record | ConvertTo-Json -Depth 4)
}

function Save-ExamLabSshDirectoryOwnership([string]$Directory, [bool]$Created) {
    $path = Join-Path $Directory 'examlab-recovery.resources.json'
    if (Test-Path -LiteralPath $path) { return }
    Write-ExamLabSshPrivateFile $path ([pscustomobject]@{
        Schema=1; RootCreated=$Created; FileHashes=[pscustomobject]@{}
    } | ConvertTo-Json -Depth 4)
}

function Remove-ExamLabManagedSsh {
    $root = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ssh'
    $marker = Join-Path $root 'examlab-recovery.owner'
    if (-not (Test-Path -LiteralPath $marker)) { return [pscustomobject]@{Status='NotOwned'; Residuals=@()} }
    Assert-ExamLabSshPrivatePath $root -RootDirectory
    Assert-ExamLabSshPrivatePath $marker
    $intent = [IO.File]::ReadAllText($marker)
    if ($intent -cnotmatch '\AExamLab-RecoverySSH:1:(?:pending:[A-Za-z0-9+/]{43}=(?::SHA256:[A-Za-z0-9+/]{43})?|ready:[A-Za-z0-9+/]{43}=:SHA256:[A-Za-z0-9+/]{43})\z') {
        throw 'Владение SSH не подтверждено.'
    }
    $journal = Join-Path $root 'examlab-recovery.resources.json'
    if (-not (Test-Path -LiteralPath $journal)) {
        return [pscustomobject]@{Status='NeedsReview'; Residuals=@('SSH: отсутствует адресный список хешей созданных файлов.')}
    }
    Assert-ExamLabSshPrivatePath $journal
    $record = [IO.File]::ReadAllText($journal) | ConvertFrom-Json
    if ($record.Schema -ne 1 -or $record.FileHashes -isnot [pscustomobject]) { throw 'Повреждён список файлов SSH.' }
    $conflicts = @()
    $paths = @()
    foreach ($entry in $record.FileHashes.PSObject.Properties) {
        if ($entry.Name -cnotin @('sshd_config','administrators_authorized_keys','ssh_host_ed25519_key','ssh_host_ed25519_key.pub') -or
            $entry.Value -cnotmatch '\A[A-F0-9]{64}\z') { throw 'Недопустимый файл в списке SSH.' }
        $path = Join-Path $root $entry.Name
        if (Test-Path -LiteralPath $path) {
            Assert-ExamLabSshPrivatePath $path
            if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $entry.Value) { $conflicts += $path }
            else { $paths += $path }
        }
    }
    $rules = @(Get-ExamLabSshRules)
    foreach ($rule in $rules) {
        $stored = @(Get-ExamLabSshFirewallRule $rule.Name 'PersistentStore')
        if ($stored.Count -gt 1) { $conflicts += $rule.Name }
        elseif ($stored.Count) { try { Assert-ExamLabSshFirewallRule $stored[0] $rule } catch { $conflicts += $rule.Name } }
    }
    if ($conflicts.Count) { return [pscustomobject]@{Status='NeedsReview'; Residuals=$conflicts} }
    $sshd = Join-Path ([Environment]::GetFolderPath('Windows')) 'System32\OpenSSH\sshd.exe'
    if (Get-Service -Name sshd -ErrorAction SilentlyContinue) {
        $null = Get-ExamLabSshService $sshd
        Stop-Service -Name sshd
        Set-Service -Name sshd -StartupType Disabled
    }
    foreach ($rule in $rules) {
        if (@(Get-ExamLabSshFirewallRule $rule.Name 'PersistentStore').Count) {
            Remove-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name
        }
    }
    $capabilityName = 'OpenSSH.Server~~~~0.0.1.0'
    $capability = Get-WindowsCapability -Online -Name $capabilityName
    $restartNeeded = $false
    if ($capability.State -eq 'Installed') {
        $removed = Remove-WindowsCapability -Online -Name $capabilityName
        $restartNeeded = [bool]$removed.RestartNeeded
    }
    $confirmed = Get-WindowsCapability -Online -Name $capabilityName
    if ($restartNeeded -or $confirmed.State -ne 'NotPresent') {
        $pendingStatus = if ($restartNeeded) { 'NeedsRestart' } else { 'NeedsReview' }
        return [pscustomobject]@{
            Status=$pendingStatus
            Residuals=@('OpenSSH Server: удаление не подтверждено; при требовании Windows перезагрузите ПК и повторите удаление. Журнал, marker и ключи сохранены.')
        }
    }
    foreach ($path in $paths) { [IO.File]::Delete($path) }
    [IO.File]::Delete($journal)
    [IO.File]::Delete($marker)
    $remaining = @(Get-ChildItem -LiteralPath $root -Force)
    $rootCreated = $record.PSObject.Properties['RootCreated'] -and $record.RootCreated -is [bool] -and $record.RootCreated
    if (-not $remaining.Count -and $rootCreated) { [IO.Directory]::Delete($root) }
    [pscustomobject]@{Status='Removed'; PreservedRoot=(-not $rootCreated); Residuals=@($remaining | ForEach-Object FullName)}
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

function Assert-ExamLabSshEffectiveConfig([string]$Sshd, [string]$Config, [string]$AccountName) {
    $account = Get-ExamLabSshAccountName $AccountName
    $null = & $Sshd -t -f $Config 2>&1
    if ($LASTEXITCODE -ne 0) { throw 'Синтаксис или ключ хоста OpenSSH отклонён.' }
    $effective = @(& $Sshd -T -f $Config -C "user=$account,host=exam-lab-controller,addr=10.135.250.231" 2>&1)
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось прочитать действующую конфигурацию OpenSSH.' }
    foreach ($line in @(
        'port 22','addressfamily inet','authenticationmethods publickey','pubkeyauthentication yes',
        'passwordauthentication no','kbdinteractiveauthentication no','permitemptypasswords no',
        "allowusers $account@10.135.250.231",'disableforwarding yes'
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

function Get-ExamLabSshHostPublicKey([string]$Keygen, [string]$Directory) {
    $hostKey = Join-Path $Directory 'ssh_host_ed25519_key'
    $public = @(& $Keygen -y -P '' -f $hostKey 2>&1)
    if ($LASTEXITCODE -ne 0 -or $public.Count -ne 1) {
        throw 'Не подтверждён отпечаток ключа хоста Ed25519.'
    }
    $fields = $public[0] -split ' ', 3
    if ($fields.Count -lt 2) { throw 'Не подтверждён открытый ключ хоста Ed25519.' }
    Get-ExamLabSshOperatorKey ($fields[0..1] -join ' ')
}

function Read-ExamLabSshBinaryString([IO.BinaryReader]$Reader) {
    $bytes = $Reader.ReadBytes(4)
    if ($bytes.Length -ne 4) { throw [IO.InvalidDataException]::new('Truncated length.') }
    $length = [uint64]$bytes[0]*16777216 + [uint64]$bytes[1]*65536 + [uint64]$bytes[2]*256 + $bytes[3]
    if ($length -gt ($Reader.BaseStream.Length - $Reader.BaseStream.Position)) {
        throw [IO.InvalidDataException]::new('Truncated field.')
    }
    ,$Reader.ReadBytes([int]$length)
}

function Test-ExamLabSshPrivateStructureDamaged([byte[]]$Bytes) {
    # This proves malformed *unencrypted OpenSSH* bytes, not a network, ACL,
    # executable, encrypted-key or password failure. Unknown formats are kept.
    $text = [Text.Encoding]::ASCII.GetString($Bytes)
    if ($text -match '-----BEGIN (?!OPENSSH PRIVATE KEY)[A-Z ]+-----') { return $false }
    if ($text -notmatch '\A-----BEGIN OPENSSH PRIVATE KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END OPENSSH PRIVATE KEY-----\r?\n?\z') { return $true }
    try { $decoded = [Convert]::FromBase64String($Matches[1]) }
    catch [FormatException] { return $true }
    $stream = [IO.MemoryStream]::new($decoded, $false)
    $reader = [IO.BinaryReader]::new($stream)
    $privateReader = $null
    try {
        if ([Text.Encoding]::ASCII.GetString($reader.ReadBytes(15)) -cne "openssh-key-v1`0") { return $true }
        $cipher = [Text.Encoding]::ASCII.GetString((Read-ExamLabSshBinaryString $reader))
        $kdf = [Text.Encoding]::ASCII.GetString((Read-ExamLabSshBinaryString $reader))
        $options = Read-ExamLabSshBinaryString $reader
        if ($cipher -cne 'none' -or $kdf -cne 'none') { return $false }
        if ($options.Length -ne 0) { return $true }
        $count = $reader.ReadBytes(4)
        if ($count.Length -ne 4 -or [Convert]::ToHexString($count) -cne '00000001') { return $true }
        $null = Read-ExamLabSshBinaryString $reader
        $private = Read-ExamLabSshBinaryString $reader
        if ($stream.Position -ne $stream.Length -or $private.Length % 8 -ne 0) { return $true }
        $privateReader = [IO.BinaryReader]::new([IO.MemoryStream]::new($private, $false))
        $checks = $privateReader.ReadBytes(8)
        if ($checks.Length -ne 8 -or [Convert]::ToHexString($checks[0..3]) -cne [Convert]::ToHexString($checks[4..7])) { return $true }
        $type = [Text.Encoding]::ASCII.GetString((Read-ExamLabSshBinaryString $privateReader))
        if ($type -cne 'ssh-ed25519') { return $false }
        $public = Read-ExamLabSshBinaryString $privateReader
        $secret = Read-ExamLabSshBinaryString $privateReader
        $null = Read-ExamLabSshBinaryString $privateReader
        if ($public.Length -ne 32 -or $secret.Length -ne 64) { return $true }
        $padding = $privateReader.ReadBytes(8)
        if ($padding.Length -lt 1 -or $padding.Length -gt 8) { return $true }
        for ($index=0; $index -lt $padding.Length; $index++) {
            if ($padding[$index] -ne $index + 1) { return $true }
        }
        return $false
    } catch [IO.InvalidDataException] { return $true }
    finally { if ($privateReader) { $privateReader.Dispose() }; $reader.Dispose() }
}

function Test-ExamLabSshOwnedPrivateDamaged([string]$Directory) {
    $path = Join-Path $Directory 'ssh_host_ed25519_key'
    Assert-ExamLabSshPrivatePath $path
    $journal = Join-Path $Directory 'examlab-recovery.resources.json'
    if (-not (Test-Path -LiteralPath $journal)) { return $false }
    Assert-ExamLabSshPrivatePath $journal
    $record = [IO.File]::ReadAllText($journal) | ConvertFrom-Json
    if ($record.Schema -ne 1 -or $record.FileHashes -isnot [pscustomobject]) { return $false }
    $ownedHash = $record.FileHashes.PSObject.Properties['ssh_host_ed25519_key']
    if (-not $ownedHash -or $ownedHash.Value -cnotmatch '\A[A-F0-9]{64}\z' -or
        (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $ownedHash.Value) { return $false }
    Test-ExamLabSshPrivateStructureDamaged ([IO.File]::ReadAllBytes($path))
}

function Repair-ExamLabSshHostPublicKey([string]$Keygen, [string]$Directory) {
    # Derive only from the owned private key. Network/configuration failures never rotate it.
    $normalized = Get-ExamLabSshHostPublicKey $Keygen $Directory
    $path = Join-Path $Directory 'ssh_host_ed25519_key.pub'
    $expected = $normalized + [Environment]::NewLine
    if (Test-Path -LiteralPath $path) {
        Protect-ExamLabSshPublicKey $path
        Assert-ExamLabSshPrivatePath $path
        if ([IO.File]::ReadAllText($path) -ceq $expected) { return }
    }
    Write-ExamLabSshPrivateFile $path $expected
}

function Protect-ExamLabSshPublicKey([string]$Path) {
    if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Недопустимый путь открытого ключа хоста.'
    }
    # ssh-keygen creates .pub with inherited ACL even in our protected directory.
    Set-Acl -LiteralPath $Path -AclObject (Get-ExamLabSshSecurity $false)
}

function Get-ExamLabSshHostFingerprint([string]$Keygen, [string]$Directory) {
    $normalized = Get-ExamLabSshHostPublicKey $Keygen $Directory
    $blob = [Convert]::FromBase64String($normalized.Substring(12))
    $hash = [Security.Cryptography.SHA256]::Create()
    try { 'SHA256:' + [Convert]::ToBase64String($hash.ComputeHash($blob)).TrimEnd('=') }
    finally { $hash.Dispose() }
}

function Assert-ExamLabSshAdministrator([string]$Name) {
    $null = Get-ExamLabSshAccountName $Name
    $account = Get-LocalUser -Name $Name
    $administrators = Get-LocalGroupMember -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    if (-not $account.Enabled -or $account.SID.Value -notin @($administrators | ForEach-Object { $_.SID.Value })) {
        throw 'Существующая локальная учётная запись должна быть включённым администратором.'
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

function Invoke-ExamLabOpenSshPreparation([string]$Key, [string]$AccountName) {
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
    $configuration = (Get-ExamLabSshConfiguration $AccountName) + [Environment]::NewLine
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $keyId = [Convert]::ToBase64String($hash.ComputeHash([Text.Encoding]::ASCII.GetBytes($operatorKey))) }
    finally { $hash.Dispose() }
    $pending = "ExamLab-RecoverySSH:1:pending:$keyId"
    $readyPrefix = "ExamLab-RecoverySSH:1:ready:${keyId}:"
    $recordedFingerprint = $null
    $resumingMigration = $false

    Assert-ExamLabSshAdministrator $AccountName
    Assert-ExamLabSshFirewallReady
    $capability = Get-WindowsCapability -Online -Name $capabilityName
    $service = Get-Service -Name sshd -ErrorAction SilentlyContinue
    $intent = $null
    if (Test-Path -LiteralPath $root) {
        Assert-ExamLabSshPrivatePath $root -RootDirectory
        if (-not (Test-Path -LiteralPath $marker)) {
            Assert-ExamLabSshFreshHost $capability $service (@($defaultRuleName) + @($rules.Name))
            if (@(Get-ChildItem -LiteralPath $root -Force).Count) { throw 'Непустой каталог OpenSSH не принадлежит ExamLab.' }
            # Keep the existing directory and every original ACE unchanged.
            Write-ExamLabSshPrivateFile $marker $pending
            Save-ExamLabSshDirectoryOwnership $root $false
        }
        Assert-ExamLabSshPrivatePath $marker
        $intent = [IO.File]::ReadAllText($marker)
        if ($intent.StartsWith(($pending + ':'), [StringComparison]::Ordinal)) {
            $recordedFingerprint = $intent.Substring($pending.Length + 1)
            if ($recordedFingerprint -cnotmatch '\ASHA256:[A-Za-z0-9+/]{43}\z') { throw 'Повреждён записанный отпечаток OpenSSH.' }
            $resumingMigration = $true
        } elseif ($intent -cne $pending) {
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
        Save-ExamLabSshDirectoryOwnership $root $true
    }

    $damagedOwnedKey = $false
    if ($recordedFingerprint -and (Test-Path -LiteralPath $hostKey)) {
        $damagedOwnedKey = Test-ExamLabSshOwnedPrivateDamaged $root
    }
    if ($recordedFingerprint -and ($damagedOwnedKey -or -not (Test-Path -LiteralPath $hostKey))) {
        foreach ($file in @($config,$authorized)) { Assert-ExamLabSshPrivatePath $file }
        $allowedConfiguration = @($configuration,
            ((Get-ExamLabSshConfiguration 'examlab-recovery') + [Environment]::NewLine))
        if ([IO.File]::ReadAllText($config) -cnotin $allowedConfiguration -or
            [IO.File]::ReadAllText($authorized) -cne $authLine -or $capability.State -ne 'Installed') {
            throw 'Защищённая конфигурация OpenSSH изменилась; замена отсутствующего ключа запрещена.'
        }
        # A missing key is a distinct, locally provable condition. The owned
        # pending state makes an interrupted replacement resumable. The new
        # fingerprint still requires authenticated confirmation on the VM.
        Write-ExamLabSshPrivateFile $marker ($pending + ':' + $recordedFingerprint)
        if ($damagedOwnedKey) {
            # Only exact saved bytes proven structurally unusable may be removed.
            Enable-ExamLabSshFirewallRule $guard
            $null = Get-ExamLabSshService $sshd
            Set-Service -Name sshd -StartupType Disabled
            if ((Get-Service -Name sshd).Status -ne 'Stopped') { Stop-Service -Name sshd }
            [IO.File]::Delete($hostKey)
            # The public part is derived again after generating the replacement.
        }
        Write-ExamLabSshPrivateFile $marker $pending
        $recordedFingerprint = $null
    }
    if ($recordedFingerprint) {
        foreach ($file in @($config,$authorized,$hostKey)) { Assert-ExamLabSshPrivatePath $file }
        $existingConfiguration = [IO.File]::ReadAllText($config)
        $legacyConfiguration = (Get-ExamLabSshConfiguration 'examlab-recovery') + [Environment]::NewLine
        if ($existingConfiguration -cnotin @($configuration, $legacyConfiguration) -or [IO.File]::ReadAllText($authorized) -cne $authLine -or
            $capability.State -ne 'Installed') { throw 'Защищённая конфигурация OpenSSH изменилась.' }
        foreach ($rule in $rules[1..2]) { Assert-ExamLabSshEffectiveRule $rule }
        $activeGuard = @(Get-ExamLabSshFirewallRule $guard.Name 'ActiveStore')
        if (($activeGuard.Count -and -not $resumingMigration) -or
            @(Get-ExamLabSshFirewallRule $defaultRuleName 'ActiveStore' | Where-Object Enabled -eq 'True').Count) {
            throw 'Действует непредусмотренное правило для OpenSSH.'
        }
        if ($activeGuard.Count) { Assert-ExamLabSshEffectiveRule $guard }
        if ($resumingMigration) { $null = Get-ExamLabSshService $sshd }
        else { Assert-ExamLabSshListener $sshd }
        $fingerprint = Get-ExamLabSshHostFingerprint $keygen $root
        if ($fingerprint -cne $recordedFingerprint) { throw 'Ключ хоста OpenSSH изменился.' }
        Repair-ExamLabSshHostPublicKey $keygen $root
        if ($existingConfiguration -cne $configuration -or $resumingMigration) {
            # Migrate only the exact configuration previously written by ExamLab.
            Write-ExamLabSshPrivateFile $marker ($pending + ':' + $fingerprint)
            Enable-ExamLabSshFirewallRule $guard
            Write-ExamLabSshPrivateFile $config $configuration
            Assert-ExamLabSshEffectiveConfig $sshd $config $AccountName
            Restart-Service -Name sshd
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
        }
        Assert-ExamLabSshEffectiveConfig $sshd $config $AccountName
        foreach ($file in @($config,$authorized,$hostKey,($hostKey + '.pub'))) {
            Save-ExamLabSshFileOwnership $file ([Convert]::FromHexString((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash))
        }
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

        Assert-ExamLabSshPrivatePath $root -RootDirectory
        if (-not (Test-Path -LiteralPath $hostKey)) {
            # A stock root may allow read-only access. Generate the secret inside
            # an exclusively SYSTEM/Admin directory, then move its protected file.
            $keyDirectory = Join-Path $root ('.examlab-key-' + [Guid]::NewGuid().ToString('N'))
            New-ExamLabSshPrivateDirectory $keyDirectory
            $generated = Join-Path $keyDirectory 'key'
            try {
                $null = & $keygen -q -t ed25519 -N '' -f $generated 2>&1
                if ($LASTEXITCODE -ne 0) { throw 'Не удалось создать ключ хоста OpenSSH.' }
                Set-Acl -LiteralPath $generated -AclObject (Get-ExamLabSshSecurity $false)
                Assert-ExamLabSshPrivatePath $generated
                [IO.File]::Move($generated, $hostKey)
            } finally {
                foreach ($temporary in @($generated, ($generated + '.pub'))) {
                    if (Test-Path -LiteralPath $temporary) { [IO.File]::Delete($temporary) }
                }
                [IO.Directory]::Delete($keyDirectory)
            }
        }
        if ((Get-Item -LiteralPath $hostKey -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Недопустимый путь закрытого ключа хоста.'
        }
        Set-Acl -LiteralPath $hostKey -AclObject (Get-ExamLabSshSecurity $false)
        Assert-ExamLabSshPrivatePath $hostKey
        Save-ExamLabSshFileOwnership $hostKey ([Convert]::FromHexString((Get-FileHash -LiteralPath $hostKey -Algorithm SHA256).Hash))
        Write-ExamLabSshPrivateFile $config $configuration
        Write-ExamLabSshPrivateFile $authorized $authLine
        Repair-ExamLabSshHostPublicKey $keygen $root
        Assert-ExamLabSshEffectiveConfig $sshd $config $AccountName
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
    if ($Action -ceq 'Uninstall') { Remove-ExamLabManagedSsh; return }
    if (-not $PublicKey -or -not $AdministratorName) { throw 'Для подготовки нужны открытый ключ оператора и имя администратора.' }
    $fingerprint = Invoke-ExamLabOpenSshPreparation $PublicKey $AdministratorName
    [pscustomobject]@{ Port = 22; HostKeyFingerprint = $fingerprint; AdministratorName=$AdministratorName }
} finally {
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
