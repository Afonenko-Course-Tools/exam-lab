# Согласованный roster обычных учётных записей и доказательства Guest.
# Загружается в области видимости основной точки входа.

function Test-DeclaredConfig {
    param($Config)
    if ($Config -isnot [pscustomobject] -or @($Config.PSObject.Properties.Name | Where-Object {$_ -notin @('OrdinaryAccounts','Network')}).Count -or
        $Config.PSObject.Properties.Name -notcontains 'OrdinaryAccounts' -or $Config.OrdinaryAccounts -isnot [Array] -or @($Config.OrdinaryAccounts).Count -eq 0) {
        throw 'pc.json: непустой OrdinaryAccounts и необязательный Network.'
    }
    $sids=@{}; $names=@{}
    foreach ($account in @($Config.OrdinaryAccounts)) {
        if (@($account.PSObject.Properties.Name).Count -ne 2 -or
            $account.PSObject.Properties.Name -notcontains 'Sid' -or $account.PSObject.Properties.Name -notcontains 'Name' -or
            $account.Sid -isnot [string] -or $account.Name -isnot [string] -or
            $account.Sid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$' -or
            [string]::IsNullOrWhiteSpace($account.Name) -or $account.Name.Trim() -cne $account.Name -or $account.Name -match '[\\/\x00-\x1f]' -or
            $sids.ContainsKey($account.Sid) -or $names.ContainsKey($account.Name)) { throw 'Неверный или повторный Sid/Name в OrdinaryAccounts.' }
        $sids[$account.Sid]=$true; $names[$account.Name]=$true
    }
    if ($Config.PSObject.Properties.Name -contains 'Network') {
        if ($null -eq $Config.Network) { throw 'Явный Network:null недопустим; удалите необязательный раздел.' }
        Test-ExamNetworkConfig $Config.Network
    }
    return $Config
}

function Test-LiveRoster {
    param($Config, [object[]]$LocalAccounts, [switch]$AllowDrift, [string]$ObservedGuestSid, [string[]]$InactiveGuestSids,
        [string]$RecoverySid, [string]$SshServiceSid)
    $missing=@(); $renamed=@()
    foreach ($account in @($Config.OrdinaryAccounts)) {
        $actual=@($LocalAccounts | Where-Object {$_.SID.Value -ceq $account.Sid})
        if ($actual.Count -eq 0) {
            $missing += [pscustomobject]@{Sid=$account.Sid; DeclaredName=$account.Name}
        } elseif ($actual[0].Name -cne $account.Name) {
            $renamed += [pscustomobject]@{Sid=$account.Sid; DeclaredName=$account.Name; ActualName=$actual[0].Name}
        }
    }
    # Исключения действуют только для наблюдённого Guest и доказанных неактивных остатков.
    $declared=@($Config.OrdinaryAccounts | ForEach-Object {$_.Sid})
    $unlisted=@($LocalAccounts | Where-Object { [int]($_.SID.Value.Split('-')[-1]) -ge 1000 -and
        $_.SID.Value -notin $declared -and $_.SID.Value -cne $ObservedGuestSid -and $_.SID.Value -cnotin $InactiveGuestSids -and
        $_.SID.Value -cne $RecoverySid -and $_.SID.Value -cne $SshServiceSid } |
        ForEach-Object {[pscustomobject]@{Sid=$_.SID.Value; Name=$_.Name}})
    $unconfirmed=($missing.Count -gt 0 -or $renamed.Count -gt 0 -or $unlisted.Count -gt 0)
    if ($unconfirmed -and -not $AllowDrift) { throw 'Локальный roster изменён: отсутствует SID, изменено имя или есть неописанный SID. Нужна отдельная административная проверка; список не расширяется автоматически.' }
    [pscustomobject]@{IdentityUnconfirmed=$unconfirmed; MissingAccounts=$missing; RenamedAccounts=$renamed; UnlistedAccounts=$unlisted}
}

function Test-ExamLabSetupAccount($Account) {
    $sid = [regex]::Match($Account.SID.Value, '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-(?<Rid>[0-9]+)\z')
    [uint32]$rid = 0
    return ($Account.Name -ceq 'defaultuser0' -and $Account.Enabled -is [bool] -and -not $Account.Enabled -and
        $sid.Success -and [uint32]::TryParse($sid.Groups['Rid'].Value, [ref]$rid) -and $rid -ge 1000)
}

function Get-ExamLabSetupCompletionIssue($RegistryImageState, [string]$StateIni, $Setup, [object[]]$Profiles) {
    $sections = @($StateIni -split '(?m)(?=^[ \t]*\[)' | Where-Object { $_ -match '\A[ \t]*\[State\][ \t]*\r?(?=\n|\z)' })
    $fields = @(if ($sections.Count -eq 1) {
        [regex]::Matches($sections[0], '(?im)^[ \t]*ImageState[ \t]*=[ \t]*(?<Value>[^\r\n]*)')
    })
    if ($RegistryImageState -isnot [string] -or $RegistryImageState -cne 'IMAGE_STATE_COMPLETE' -or $fields.Count -ne 1 -or
        $fields[0].Groups['Value'].Value.Trim() -cnotin @('IMAGE_STATE_COMPLETE','"IMAGE_STATE_COMPLETE"')) {
        return 'Завершение установки Windows при наличии defaultuser0 не подтверждено реестром и State.ini.'
    }
    foreach ($name in 'OOBEInProgress','SystemSetupInProgress','SetupType') {
        $property = $Setup.PSObject.Properties[$name]
        if (-not $property -or $property.Value -isnot [int] -or $property.Value -ne 0) {
            return "При наличии defaultuser0 флаг установки Windows $name должен иметь значение DWORD 0."
        }
    }
    $loaded = if ($Profiles.Count -eq 1) { $Profiles[0].PSObject.Properties['Loaded'] }
    if ($Profiles.Count -gt 1 -or ($Profiles.Count -eq 1 -and
        (-not $loaded -or $loaded.Value -isnot [bool] -or $loaded.Value))) {
        return 'При наличии defaultuser0 его профиль загружен или состояние загрузки неизвестно.'
    }
}

function Get-ExamLabSetupAccountIssue([object[]]$LocalAccounts) {
    try {
        $accounts = @($LocalAccounts | Where-Object Name -eq 'defaultuser0')
        if ($accounts.Count -eq 0) { return }
        if ($accounts.Count -ne 1 -or -not (Test-ExamLabSetupAccount $accounts[0])) {
            return 'Учётная запись Windows defaultuser0 включена или её имя, SID либо состояние не подтверждены.'
        }

        $imageState = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State' -Name ImageState -ErrorAction Stop
        $stateIni = [IO.File]::ReadAllText((Join-Path ([Environment]::GetFolderPath('Windows')) 'Setup\State\State.ini'))
        $setup = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\Setup' -ErrorAction Stop
        $sid = $accounts[0].SID.Value
        $profiles = @(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" -ErrorAction Stop)
        Get-ExamLabSetupCompletionIssue $imageState $stateIni $setup $profiles
    } catch { return 'Состояние установки Windows или профиля defaultuser0 недоступно для чтения.' }
}

function Get-ExamLabGuestCreationEvent([string]$Sid, [string]$Name, [int]$MaxEvents = 1) {
    if ($Sid -cnotmatch '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\z' -or
        $Name -cnotmatch $script:SharedPcGuestName) { return }
    $filter = "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4720] and " +
        "EventData[Data[@Name='TargetSid']='$Sid' and Data[@Name='TargetUserName']='$Name' and Data[@Name='SubjectUserSid']='S-1-5-18']]"
    $readError = if ($MaxEvents -gt 1) { 'Stop' } else { 'SilentlyContinue' }
    Get-WinEvent -LogName Security -FilterXPath $filter -MaxEvents $MaxEvents -ErrorAction $readError
}

function Test-ExamLabInactiveGuestAccount($Account) {
    $sid = [regex]::Match($Account.SID.Value, '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-(?<Rid>[0-9]+)\z')
    [uint32]$rid = 0
    return ($Account.Name -cmatch $script:SharedPcGuestName -and $Account.Enabled -is [bool] -and -not $Account.Enabled -and
        $sid.Success -and [uint32]::TryParse($sid.Groups['Rid'].Value, [ref]$rid) -and $rid -ge 1000)
}

function Test-ExamLabInactiveGuestEvidence($Account, [object[]]$Profiles, [int]$CreationCount, [switch]$RemovalConfirmed) {
    if ($CreationCount -ne 1 -or !(Test-ExamLabInactiveGuestAccount $Account)) { return $false }
    if ($Profiles.Count -eq 0) { return $RemovalConfirmed.IsPresent }
    if ($Profiles.Count -ne 1) { return $false }
    $profile = $Profiles[0]
    $loaded = $profile.PSObject.Properties['Loaded']
    $special = $profile.PSObject.Properties['Special']
    return ($profile.SID -ceq $Account.SID.Value -and $loaded -and $loaded.Value -is [bool] -and -not $loaded.Value -and
        $special -and $special.Value -is [bool] -and -not $special.Value)
}

# Ноль профилей допустим только после отдельной проверки следов очистки.
function Test-ExamLabProfileRegistryEmpty([string]$sid) {
    $list = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList')
    if (!$list) { return $false }
    try {
        $names = $list.GetSubKeyNames()
        if ($sid -in $names -or $names -like "$sid.*") { return $false }
    } finally { $list.Dispose() }
    $hives = [Microsoft.Win32.Registry]::Users.GetSubKeyNames()
    if ($sid -in $hives -or $hives -like "${sid}_*") { return $false }
    return $true
}

function Test-ExamLabProfileRemoved($Account, $Creation) {
    $sid = $Account.SID.Value
    if (!(Test-ExamLabInactiveGuestAccount $Account) -or !$Creation.RecordId) { return $false }
    $filter = "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4725] and " +
        "EventData[Data[@Name='TargetSid']='$sid' and Data[@Name='TargetUserName']='$($Account.Name)' and Data[@Name='SubjectUserSid']='S-1-5-18']]"
    $disabled = @(Get-WinEvent -LogName Security -FilterXPath $filter -MaxEvents 2 -ErrorAction Stop)
    if ($disabled.Count -ne 1 -or $disabled[0].RecordId -le $Creation.RecordId) { return $false }
    if (!(Test-ExamLabProfileRegistryEmpty $sid)) { return $false }
    $groups = @(Get-LocalGroup -ErrorAction Stop)
    if (!$groups.Count) { return $false }
    foreach ($group in $groups) {
        if ($group.SID.Value -in 'S-1-5-32-545','S-1-5-32-546') { continue }
        foreach ($member in Get-LocalGroupMember -Group $group -ErrorAction Stop) {
            if ($member.SID.Value -ceq $sid) { return $false }
        }
    }
    $live = Get-LocalUser -SID $Account.SID -ErrorAction Stop
    return ($live.Name -ceq $Account.Name -and $live.SID.Value -ceq $sid -and (Test-ExamLabInactiveGuestAccount $live))
}

function Test-ExamLabElevatedNonSystemAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        return (-not $identity.IsSystem -and [Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator))
    } finally { $identity.Dispose() }
}

function Get-ExamLabGuestRosterEvidence([object[]]$LocalAccounts, [object[]]$OrdinaryAccounts, [switch]$IdentifyOnly, [switch]$PreviouslyPrepared, $ObservedGuest) {
    $declared = @(foreach ($account in $OrdinaryAccounts) { $account.Sid })
    $observedSid = if ($ObservedGuest) { $ObservedGuest.Sid }
    $candidates = @($LocalAccounts | Where-Object {
        $_.Name -match $script:SharedPcGuestName -and $_.SID.Value -cnotin $declared -and $_.SID.Value -cne $observedSid
    })
    if (-not $candidates.Count) { return }

    $verified = @()
    if (-not $IdentifyOnly) {
        # При недоступном WTS, MDM или SAM все кандидаты остаются расхождениями.
        try {
            $eligible = @($candidates | Where-Object { Test-ExamLabInactiveGuestAccount $_ })
            $observedName = if ($ObservedGuest) {
                $observed = @($LocalAccounts | Where-Object { $_.SID.Value -ceq $observedSid })
                if ($observed.Count -eq 1 -and $observed[0].Name -cmatch $script:SharedPcGuestName) { $observed[0].Name }
            }
            $allowRecordedPreparation = $PreviouslyPrepared -and -not $ObservedGuest -and (Test-ExamLabElevatedNonSystemAdministrator)
            if ($eligible.Count -and (-not $ObservedGuest -or $observedName) -and
                (Test-SharedPCGuestRosterReady (Get-SharedPCState) -AllowRecordedPreparation:$allowRecordedPreparation) -and
                (Test-ControllerNoGuestSession $ObservedGuest $observedName)) {
                $admins = @(Get-ExamLabAdministratorSids)
                # Для WQL ниже используются только SID, проверенные Test-ExamLabInactiveGuestAccount.
                $profileFilter = ($eligible | ForEach-Object { "SID='$($_.SID.Value)'" }) -join ' OR '
                $profileSnapshot = @(Get-CimInstance Win32_UserProfile -Filter $profileFilter -ErrorAction Stop)
                $verified = @(foreach ($account in $eligible) {
                    $sid = $account.SID.Value
                    if ($sid -cin $admins) { continue }
                    $exemption = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\SharedPC\Exemptions\'+$sid)
                    if ($exemption) { $exemption.Dispose(); continue }
                    $profiles = @($profileSnapshot | Where-Object SID -ceq $sid)
                    $creations = @(Get-ExamLabGuestCreationEvent $sid $account.Name 2)
                    $removed = !$profiles.Count -and $creations.Count -eq 1 -and
                        (Test-ExamLabProfileRemoved $account $creations[0]) -and
                        (Test-ControllerNoGuestSession $ObservedGuest $observedName)
                    if (Test-ExamLabInactiveGuestEvidence $account $profiles $creations.Count -RemovalConfirmed:$removed) { $sid }
                })
            }
        } catch { $verified = @() }
    }
    foreach ($candidate in $candidates) {
        [pscustomobject]@{ Sid=$candidate.SID.Value; VerifiedInactive=($candidate.SID.Value -cin $verified) }
    }
}
