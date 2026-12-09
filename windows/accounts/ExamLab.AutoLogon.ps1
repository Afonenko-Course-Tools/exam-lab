$script:AutoLogonRecord = Join-Path $script:DataRoot 'autologon-owned.json'
$script:AutoLogonRegistryPath = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'

function Get-ExamLabAutoLogonValue($Key, [string]$Name) {
    $value = $Key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($null -eq $value) { return }
    if ($Key.GetValueKind($Name) -ne [Microsoft.Win32.RegistryValueKind]::String) {
        throw 'Автовход содержит неподдерживаемый тип параметра Windows.'
    }
    [string]$value
}

function Get-ExamLabAutoLogonState {
    try {
        $key = Open-ExamLabAutoLogonKey
        try {
            $flag = Get-ExamLabAutoLogonValue $key 'AutoAdminLogon'
            if ($null -eq $flag) { return 'not-configured' }
            switch -CaseSensitive ($flag) {
                '1' { 'enabled' }
                '0' { 'disabled' }
                default { 'unknown' }
            }
        } finally { $key.Dispose() }
    } catch { 'unknown' }
}

function Read-ExamLabAutoLogonSettings($Key) {
    $flag = Get-ExamLabAutoLogonValue $Key 'AutoAdminLogon'
    if ($null -eq $flag -or $flag -ceq '0') {
        return [pscustomobject]@{ Flag=$flag }
    }
    if ($flag -cne '1') { throw 'Состояние автовхода Windows неоднозначно.' }
    Read-ExamLabAutoLogonMetadata $Key $flag
}

function Read-ExamLabAutoLogonMetadata($Key, [string]$Flag) {
    $user = Get-ExamLabAutoLogonValue $Key 'DefaultUserName'
    $domain = Get-ExamLabAutoLogonValue $Key 'DefaultDomainName'
    $force = Get-ExamLabAutoLogonValue $Key 'ForceAutoLogon'
    if ($user -notmatch '\A[^\\/:*?"<>|\x00-\x1f]{1,64}\z' -or
        ($domain -and $domain -ine $env:COMPUTERNAME -and $domain -cne '.') -or
        $force -notin @($null, '0') -or $null -ne $Key.GetValue('AutoLogonCount', $null)) {
        throw 'Автовход Windows требует проверки администратором перед подготовкой ExamLab.'
    }
    Assert-ExamLabAutoLogonPolicy
    [pscustomobject]@{ Flag=$Flag; UserName=$user; DomainName=$domain; Force=$force }
}

function Assert-ExamLabAutoLogonPolicy {
    $policy = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System')
    if (-not $policy) { throw 'Политика входа Windows недоступна.' }
    try {
        if ($policy.GetValue('LegalNoticeCaption') -or $policy.GetValue('LegalNoticeText')) {
            throw 'Настроено предупреждение при входе Windows. Исходная политика сохранена.' }
    } finally { $policy.Dispose() }
}

function Add-ExamLabAutoLogonValues($Record) {
    # Schema 1 stored only these known original strings and the pause intent.
    # GuestName is Windows-observed provenance, never an ExamLab applied value.
    $flag = if ($Record.Pause) { '0' } else { '1' }
    $values = [pscustomobject]@{
        AutoAdminLogon=[pscustomobject]@{
            Original=[pscustomobject]@{Present=$true; Kind='String'; Value='1'}
            Applied=[pscustomobject]@{Present=$true; Kind='String'; Value=$flag}
        }
        DefaultUserName=[pscustomobject]@{
            Original=[pscustomobject]@{Present=$true; Kind='String'; Value=$Record.UserName}
            Applied=[pscustomobject]@{Present=$true; Kind='String'; Value=$Record.UserName}
        }
    }
    Add-Member -InputObject $Record -NotePropertyName Values -NotePropertyValue $values
    $Record.Schema=2
}

function Assert-ExamLabAutoLogonValues($Record) {
    if ($Record.Values -isnot [pscustomobject] -or @($Record.Values.PSObject.Properties).Count -ne 2 -or
        @($Record.Values.PSObject.Properties.Name | Where-Object { $_ -cnotin 'AutoAdminLogon','DefaultUserName' }).Count) {
        throw 'Недостоверный список отдельных параметров автовхода.'
    }
    foreach ($name in @('AutoAdminLogon','DefaultUserName')) {
        $entry=$Record.Values.$name
        if ($entry -isnot [pscustomobject] -or @($entry.PSObject.Properties).Count -ne 2 -or
            @($entry.PSObject.Properties.Name | Where-Object { $_ -cnotin 'Original','Applied' }).Count) { throw 'Недостоверная запись параметра автовхода.' }
        foreach ($kind in @('Original','Applied')) {
            $value=$entry.$kind
            if ($value -isnot [pscustomobject] -or @($value.PSObject.Properties).Count -ne 3 -or
                @($value.PSObject.Properties.Name | Where-Object { $_ -cnotin 'Present','Kind','Value' }).Count -or
                $value.Present -isnot [bool] -or -not $value.Present -or $value.Kind -cne 'String' -or $value.Value -isnot [string]) {
                throw 'Недостоверные наличие, тип или значение параметра автовхода.'
            }
        }
    }
    if ($Record.Values.AutoAdminLogon.Original.Value -cne '1' -or
        $Record.Values.AutoAdminLogon.Applied.Value -cnotin '0','1' -or
        (-not $Record.Pause -and $Record.Values.AutoAdminLogon.Applied.Value -cne '1') -or
        $Record.Values.DefaultUserName.Original.Value -cne $Record.UserName -or
        $Record.Values.DefaultUserName.Applied.Value -cne $Record.UserName) {
        throw 'Значения автовхода не соответствуют подтверждённому исходному входу.'
    }
}

function Read-ExamLabAutoLogonRecord {
    if (-not (Test-ExistingFile $script:AutoLogonRecord)) { return }
    Assert-SafePath $script:AutoLogonRecord
    $record = [IO.File]::ReadAllText($script:AutoLogonRecord) | ConvertFrom-Json -DateKind String
    $legacy = $record.Schema -eq 1
    $fields = @('Schema','Sid','UserName','DomainName','Force','Pause','GuestName')
    if (-not $legacy) { $fields += 'Values' }
    if (($record.Schema -isnot [int] -and $record.Schema -isnot [long]) -or $record.Schema -notin 1,2 -or
        @($record.PSObject.Properties).Count -ne $fields.Count -or
        @($record.PSObject.Properties.Name | Where-Object { $_ -cnotin $fields }).Count -or
        $record.Sid -cnotmatch '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\z' -or
        $record.UserName -isnot [string] -or $record.UserName -notmatch '\A[^\\/:*?"<>|\x00-\x1f]{1,64}\z' -or
        ($null -ne $record.DomainName -and $record.DomainName -isnot [string]) -or
        ($record.DomainName -and $record.DomainName -ine $env:COMPUTERNAME -and $record.DomainName -cne '.') -or
        $record.Force -notin @($null, '0') -or $record.Pause -cnotin @($null, 'Prepare', 'Exam') -or
        ($null -ne $record.GuestName -and ($record.Pause -cne 'Exam' -or $record.GuestName -cnotmatch $script:SharedPcGuestName))) {
        throw 'Защищённая запись исходного автовхода Windows недостоверна.'
    }
    if ($legacy) { Add-ExamLabAutoLogonValues $record }
    Assert-ExamLabAutoLogonValues $record
    $record
}

function Test-ExamLabAutoLogonMetadata($Record, $Settings, [switch]$AllowObservedGuest) {
    return ($Record.DomainName -ceq $Settings.DomainName -and $Record.Force -ceq $Settings.Force -and
        ($Record.UserName -ceq $Settings.UserName -or
            ($AllowObservedGuest -and $Record.GuestName -and $Record.GuestName -ceq $Settings.UserName)))
}

function Assert-ExamLabAutoLogonAccount($Record) {
    $account = Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($Record.Sid))
    if (-not $account -or -not $account.Enabled -or $account.Name -ine $Record.UserName -or
        [string]$account.PrincipalSource -cne 'Local' -or $account.Name -imatch '\Ashpctac' -or $account.Name -ieq 'defaultuser0') {
        throw 'Исходная локальная учётная запись автовхода Windows недоступна.'
    }
}

function Open-ExamLabAutoLogonKey([switch]$Writable) {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($script:AutoLogonRegistryPath, [bool]$Writable)
    if (-not $key) { throw 'Системный раздел автовхода Windows недоступен.' }
    if (-not $Writable) { return $key }
    try {
        $trusted = @('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
        $acl = [Microsoft.Win32.RegistryAclExtensions]::GetAccessControl($key)
        $write = [Security.AccessControl.RegistryRights]::SetValue -bor [Security.AccessControl.RegistryRights]::Delete -bor
            [Security.AccessControl.RegistryRights]::ChangePermissions -bor [Security.AccessControl.RegistryRights]::TakeOwnership
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted -or
            @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
                $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trusted -and
                -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
                ($_.RegistryRights -band $write)
            }).Count) { throw 'Системный автовход Windows допускает неподтверждённое изменение.' }
    } catch { $key.Dispose(); throw }
    $key
}

function Initialize-ExamLabAutoLogonBaseline($OrdinaryAccounts) {
    $record = Read-ExamLabAutoLogonRecord
    $key = Open-ExamLabAutoLogonKey
    try { $settings = Read-ExamLabAutoLogonSettings $key } finally { $key.Dispose() }
    if ($settings.Flag -cne '1') { return }
    if ($record) {
        if (-not (Test-ExamLabAutoLogonMetadata $record $settings)) { throw 'Исходные параметры автовхода Windows изменены.' }
        Assert-ExamLabAutoLogonAccount $record
        return
    }
    $owner = @($OrdinaryAccounts | Where-Object { $_.Name -ieq $settings.UserName })
    if ($owner.Count -ne 1) { throw 'Исходный автовход не относится к подтверждённой локальной учётной записи.' }
    $record = [pscustomobject]@{
        Schema=1; Sid=$owner[0].Sid; UserName=$settings.UserName; DomainName=$settings.DomainName
        Force=$settings.Force; Pause=$null; GuestName=$null
    }
    Assert-ExamLabAutoLogonAccount $record
    Add-ExamLabAutoLogonValues $record
    Write-ControllerJson $script:AutoLogonRecord $record
}

function Suspend-ExamLabAutoLogon([ValidateSet('Prepare','Exam')][string]$Reason) {
    $record = Read-ExamLabAutoLogonRecord
    $key = Open-ExamLabAutoLogonKey
    try { $flag = Get-ExamLabAutoLogonValue $key 'AutoAdminLogon' } finally { $key.Dispose() }
    if ($null -eq $flag -or $flag -ceq '0') {
        if ($record -and $record.Pause -and ($record.Pause -cne $Reason -or $flag -cne '0')) {
            throw 'Сначала завершите штатное восстановление автовхода Windows.'
        }
        return
    }
    if ($flag -cne '1' -or -not $record -or ($record.Pause -and $record.Pause -cne $Reason)) {
        throw 'Включённый автовход Windows не подтверждён установкой ExamLab.'
    }
    Assert-ExamLabAutoLogonAccount $record
    $key = Open-ExamLabAutoLogonKey -Writable
    try {
        $settings = Read-ExamLabAutoLogonSettings $key
        if ($settings.Flag -cne '1' -or -not (Test-ExamLabAutoLogonMetadata $record $settings)) {
            throw 'Исходные параметры автовхода Windows изменились перед приостановкой.'
        }
        $record.Pause = $Reason
        $record.Values.AutoAdminLogon.Applied.Value = '0'
        Write-ControllerJson $script:AutoLogonRecord $record
        $key.SetValue('AutoAdminLogon', '0', 'String')
        if ((Get-ExamLabAutoLogonValue $key 'AutoAdminLogon') -cne '0') { throw 'Приостановка автовхода Windows не подтверждена.' }
    } finally { $key.Dispose() }
}

function Save-ExamLabAutoLogonObservedGuest([string]$Name) {
    if ($Name -cnotmatch $script:SharedPcGuestName) { return }
    $record = Read-ExamLabAutoLogonRecord
    if (-not $record -or $record.Pause -cne 'Exam' -or $record.GuestName -ceq $Name) { return }
    $key = Open-ExamLabAutoLogonKey
    try {
        if ((Get-ExamLabAutoLogonValue $key 'AutoAdminLogon') -cne '0') { return }
        $settings = Read-ExamLabAutoLogonMetadata $key '0'
        if ($settings.UserName -cne $Name -or $settings.DomainName -cne $record.DomainName -or
            $settings.Force -cne $record.Force) { return }
    } finally { $key.Dispose() }
    $record.GuestName = $Name
    Write-ControllerJson $script:AutoLogonRecord $record
}

function Restore-ExamLabAutoLogon([switch]$ForPreparation) {
    $record = Read-ExamLabAutoLogonRecord
    if (-not $record -or -not $record.Pause -or ($ForPreparation -and $record.Pause -cne 'Prepare')) { return 'NotPending' }
    if (-not (Test-ControllerNoGuestSession)) { throw 'Завершение сеанса Guest перед восстановлением автовхода Windows не подтверждено.' }
    Assert-ExamLabAutoLogonAccount $record
    $key = Open-ExamLabAutoLogonKey -Writable
    try {
        $flag = Get-ExamLabAutoLogonValue $key 'AutoAdminLogon'
        if ($flag -cnotin '0','1') { throw 'Исходный флаг автовхода Windows изменён извне.' }
        $settings = Read-ExamLabAutoLogonMetadata $key $flag
        if (-not (Test-ExamLabAutoLogonMetadata $record $settings -AllowObservedGuest:($flag -ceq '0'))) {
            throw 'Параметры автовхода Windows изменены независимо от ExamLab.'
        }
        if ($flag -ceq '0') {
            if (-not (Test-ControllerNoGuestSession)) { throw 'Во время восстановления обнаружился сеанс Guest.' }
            if ($settings.UserName -cne $record.UserName) {
                $record.Values.DefaultUserName.Applied.Value = $record.UserName
                Write-ControllerJson $script:AutoLogonRecord $record
                $key.SetValue('DefaultUserName', $record.UserName, 'String')
            }
            $record.Values.AutoAdminLogon.Applied.Value = '1'
            Write-ControllerJson $script:AutoLogonRecord $record
            $key.SetValue('AutoAdminLogon', '1', 'String')
            $readback = Read-ExamLabAutoLogonSettings $key
            if ($readback.Flag -cne '1' -or -not (Test-ExamLabAutoLogonMetadata $record $readback)) {
                throw 'Восстановление исходного автовхода Windows не подтверждено.'
            }
        }
    } finally { $key.Dispose() }
    $record.Values.AutoAdminLogon.Applied.Value = '1'
    $record.Pause = $null
    $record.GuestName = $null
    Write-ControllerJson $script:AutoLogonRecord $record
    'Restored'
}
