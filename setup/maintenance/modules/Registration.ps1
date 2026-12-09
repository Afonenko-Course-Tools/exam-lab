# Регистрация приложения Windows и проверка собственных значений ARP.
# Загружается в области видимости основной точки входа.

function Get-ExamLabArpCommand {
    '"{0}" -NoProfile -ExecutionPolicy Bypass -File "{1}" -Action Uninstall' -f $examLabPowerShell, (Join-Path $examLabCodePath 'ExamLabMaintenance.ps1')
}

function Assert-ExamLabArp($Ownership) {
    if (-not (Test-Path -LiteralPath $examLabArpKey)) { return }
    $values = Get-ItemProperty -LiteralPath $examLabArpKey
    $pending = $Ownership -and (Test-ExamLabOwnedResource $Ownership $examLabArpKey)
    foreach ($expected in @{ DisplayName = 'ExamLab'; UninstallString = (Get-ExamLabArpCommand) }.GetEnumerator()) {
        $actual = $values.PSObject.Properties[$expected.Key]
        if (($actual -and $actual.Value -cne $expected.Value) -or (-not $actual -and -not $pending)) {
            throw 'A different ExamLab uninstall entry exists.'
        }
    }
    $key = Get-Item -LiteralPath $examLabArpKey
    try { $acl = [Microsoft.Win32.RegistryAclExtensions]::GetAccessControl($key) }
    finally { $key.Dispose() }
    $admins = Get-ExamLabTrustedSids
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $admins) {
        throw 'Unexpected owner of the ExamLab uninstall entry.'
    }
    $writeRights = [Security.AccessControl.RegistryRights]::SetValue -bor [Security.AccessControl.RegistryRights]::CreateSubKey -bor
        [Security.AccessControl.RegistryRights]::Delete -bor [Security.AccessControl.RegistryRights]::ChangePermissions -bor
        [Security.AccessControl.RegistryRights]::TakeOwnership
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $admins -and ($rule.RegistryRights -band $writeRights)) {
            throw 'Unsafe access to the ExamLab uninstall entry.'
        }
    }
}

function Get-ExamLabArpTrackedValues([string[]]$Names) {
    if (-not (Test-Path -LiteralPath $examLabArpKey)) { return }
    $key = Get-Item -LiteralPath $examLabArpKey
    try {
        $present = $key.GetValueNames()
        $values = [ordered]@{}
        foreach ($name in $Names) {
            $values[$name] = if ($name -in $present) {
                [ordered]@{
                    Kind = [string]$key.GetValueKind($name)
                    Data = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                }
            }
        }
        [pscustomobject]$values
    } finally { $key.Dispose() }
}

function Undo-ExamLabArpChange($Change) {
    $names = @($Change.Applied.PSObject.Properties.Name)
    $current = Get-ExamLabArpTrackedValues $names
    if (-not $current) {
        if ($Change.Prior) { throw 'The previously present ExamLab app entry disappeared.' }
        return
    }
    Assert-ExamLabArp (Read-ExamLabOwnership)
    if (-not $Change.Prior -and
        (-not $current.InstallAttemptId -or $current.InstallAttemptId.Data -cne $Change.Applied.InstallAttemptId)) {
        throw 'Ownership of the incomplete ExamLab app entry could not be verified.'
    }
    $same = @{}
    foreach ($name in $names) {
        $actual = $current.PSObject.Properties[$name].Value
        $prior = if ($Change.Prior) { $Change.Prior.PSObject.Properties[$name].Value }
        $applied = $Change.Applied.PSObject.Properties[$name].Value
        $same[$name] = ($prior | ConvertTo-Json -Compress) -ceq ($actual | ConvertTo-Json -Compress)
        $appliedKind = if ($applied -is [string]) { 'String' } else { 'DWord' }
        if (-not $same[$name] -and (-not $actual -or $actual.Kind -cne $appliedKind -or $actual.Data -cne $applied)) {
            throw "The ExamLab app entry changed during installation: $name."
        }
    }
    $key = Get-Item -LiteralPath $examLabArpKey
    try {
        if (-not $Change.Prior) {
            if ($key.SubKeyCount -or @($key.GetValueNames() | Where-Object { $_ -notin $names }).Count) {
                throw 'The incomplete ExamLab app entry contains unrecorded properties.'
            }
        } else {
            foreach ($name in $names) {
                if ($same[$name]) { continue }
                $prior = $Change.Prior.PSObject.Properties[$name].Value
                if ($prior) {
                    $type = [Microsoft.Win32.RegistryValueKind]$prior.Kind
                    $data = switch ($type) {
                        'Binary' { ,([byte[]]$prior.Data) }
                        'MultiString' { ,([string[]]$prior.Data) }
                        'DWord' { [int]$prior.Data }
                        'QWord' { [long]$prior.Data }
                        default { $prior.Data }
                    }
                    $key.SetValue($name, $data, $type)
                } else { $key.DeleteValue($name, $false) }
            }
        }
    } finally { $key.Dispose() }
    if (-not $Change.Prior) { Remove-Item -LiteralPath $examLabArpKey }
}

function Publish-ExamLabInstallation($Ownership, [string]$Version) {
    Assert-ExamLabArp $Ownership
    $journal = Read-ExamLabInstallChanges
    $values = [ordered]@{
        UninstallString = Get-ExamLabArpCommand; DisplayName = 'ExamLab'; DisplayVersion = $Version
        InstallLocation = $examLabCodePath; NoModify = 1; NoRepair = 1
    }
    $exists = Test-Path -LiteralPath $examLabArpKey
    if ($exists -and -not (Test-ExamLabOwnedResource $Ownership $examLabArpKey)) {
        throw 'The existing uninstall entry is reused or unowned; publication stopped before registry writes.'
    }
    if (-not $exists -and -not $journal) {
        throw 'The uninstall entry disappeared; enabling cannot recreate unknown registry state.'
    }
    if ($exists -and (Test-ExamLabOwnedResource $Ownership $examLabArpKey)) {
        $check=Get-ExamLabOwnedArpCheck $Ownership
        if ($check.Status -cne 'Removable') { throw 'ExamLab uninstall entry changed; publication stopped.' }
    }
    if ($journal) {
        if ($exists -and -not (Test-ExamLabOwnedResource $Ownership $examLabArpKey)) {
            throw 'The existing ExamLab app entry has unconfirmed ownership.'
        }
        $values.InstallAttemptId = $journal.Id
        $prior = Get-ExamLabArpTrackedValues @($values.Keys)
        Register-ExamLabResource $Ownership $examLabArpKey $exists
        Add-ExamLabInstallChange ([ordered]@{ Kind = 'Arp'; Target = $examLabArpKey; Prior = $prior; Applied = $values })
    } elseif ($Ownership.PSObject.Properties['ArpApplied'] -and $Ownership.ArpApplied.PSObject.Properties['InstallAttemptId']) {
        $values.InstallAttemptId=$Ownership.ArpApplied.InstallAttemptId
    }
    if (-not (Test-ExamLabOwnedResource $Ownership $examLabArpKey)) {throw 'Original ARP value absence is not owned.'}
    # Собственный ARP key не существовал до ExamLab; фиксируем отсутствие
    # каждого изменяемого значения явно, не сохраняя весь registry key.
    if (-not $Ownership.PSObject.Properties['ArpBefore']) {
        Add-Member -InputObject $Ownership -NotePropertyName ArpBefore -NotePropertyValue ([pscustomobject]@{})
    }
    foreach ($name in $values.Keys) {
        if (-not $Ownership.ArpBefore.PSObject.Properties[$name]) {
            Add-Member -InputObject $Ownership.ArpBefore -NotePropertyName $name -NotePropertyValue ([pscustomobject]@{
                Present=$false;Kind=$null;Value=$null
            })
        }
    }
    Add-Member -InputObject $Ownership -NotePropertyName ArpApplied -NotePropertyValue ([pscustomobject]$values) -Force
    Save-ExamLabOwnership $Ownership
    $parent = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', $true)
    try {
        $acl = [Security.AccessControl.RegistrySecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($value in 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-32-545') {
            $sid = [Security.Principal.SecurityIdentifier]::new($value)
            $rights = if ($value -eq 'S-1-5-32-545') { 'ReadKey' } else { 'FullControl' }
            $acl.AddAccessRule([Security.AccessControl.RegistryAccessRule]::new($sid, $rights, 'Allow'))
        }
        $key = $parent.CreateSubKey('ExamLab', [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $acl)
        try {
            if ($journal) { $key.SetValue('InstallAttemptId', $journal.Id) }
            foreach ($name in $values.Keys) {
                if ($name -ne 'InstallAttemptId') { $key.SetValue($name, $values[$name]) }
            }
        } finally { $key.Dispose() }
    } finally { $parent.Dispose() }
    Assert-ExamLabArp $Ownership
    $Ownership.Version = $Version
    Save-ExamLabOwnership $Ownership
    $completedUtc = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fff'Z'", [Globalization.CultureInfo]::InvariantCulture)
    Write-ExamLabMaintenanceJson $examLabFinalReport ([ordered]@{ version = $Version; completedUtc = $completedUtc }) -InstallChange
}
