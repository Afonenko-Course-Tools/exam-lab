# Библиотека функций подсистемы ssh; подключается в области видимости владельца.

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
        Schema=1; RootCreated=$Created; FileHashes=[pscustomobject]@{}; ServiceAccountSid=$null
    } | ConvertTo-Json -Depth 4)
}

function Save-ExamLabSshServiceAccount([string]$Directory) {
    $path = Join-Path $Directory 'examlab-recovery.resources.json'
    Assert-ExamLabSshPrivatePath $path
    $record = [IO.File]::ReadAllText($path) | ConvertFrom-Json
    if ($record.Schema -ne 1 -or $record.FileHashes -isnot [pscustomobject]) { throw 'Повреждён список файлов SSH.' }
    # This field is created only after the fresh-host check proved that sshd was absent.
    if (-not $record.PSObject.Properties['ServiceAccountSid']) { return }
    $account = Get-LocalUser -ErrorAction Stop | Where-Object Name -ceq 'sshd'
    $sid = if ($account) { $account.SID.Value }
    if ($record.ServiceAccountSid -and $record.ServiceAccountSid -cne $sid) { throw 'Изменилась служебная учётная запись OpenSSH.' }
    if ($account -and -not $record.ServiceAccountSid) {
        if ($account.PrincipalSource -ne 'Local' -or $sid -cnotmatch '\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z' -or
            $sid -in @(Get-LocalGroupMember -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')) | ForEach-Object { $_.SID.Value })) {
            throw 'Не подтверждена непривилегированная локальная учётная запись OpenSSH.'
        }
        $record.ServiceAccountSid = $sid
        Write-ExamLabSshPrivateFile $path ($record | ConvertTo-Json -Depth 4)
    }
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
    if ($record.PSObject.Properties['ServiceAccountSid'] -and $record.ServiceAccountSid) {
        $sid = $record.ServiceAccountSid
        if ($sid -cnotmatch '\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z') { throw 'Повреждён SID служебной учётной записи OpenSSH.' }
        $account = Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -ceq $sid }
        if ($account) {
            $profiles = @(Get-CimInstance -ClassName Win32_UserProfile -Filter "SID='$sid'")
            $administrators = @(Get-LocalGroupMember -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')))
            if ($account.Name -cne 'sshd' -or $account.PrincipalSource -ne 'Local' -or
                @($profiles | Where-Object Loaded).Count -or $sid -in @($administrators | ForEach-Object { $_.SID.Value })) {
                return [pscustomobject]@{Status='NeedsReview'; Residuals=@('Изменённая или активная служебная учётная запись OpenSSH сохранена.')}
            }
            Remove-LocalUser -SID $account.SID -ErrorAction Stop
            if (Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -ceq $sid }) {
                throw 'Удаление служебной учётной записи OpenSSH не подтверждено.'
            }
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
