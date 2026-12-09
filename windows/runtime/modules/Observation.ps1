# Снимок готовности текущей загрузки и Guest для контроллера.
# Загружается в области видимости основной точки входа.

function Get-ExamLabActiveGuest([DateTime]$Boot) {
    $logon = Get-ControllerConsoleLogon
    if (-not $logon -or $logon.Sid -cnotmatch '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\z') {
        return [pscustomobject]@{Logon=$null; Status='ConsoleLogonUnconfirmed'}
    }
    $account = Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($logon.Sid))
    # Префикс наблюдался у временных учётных записей на эталонной Windows.
    # Запись аудита дополнительно связывает имя и SID с созданием от SYSTEM.
    if (-not $account.Enabled -or $account.Name -cnotmatch $script:SharedPcGuestName -or
        $logon.Sid -cin @(Get-ExamLabAdministratorSids)) {
        return [pscustomobject]@{Logon=$null; Status='GuestAccountUnconfirmed'}
    }
    $created = Get-ExamLabGuestCreationEvent $logon.Sid $account.Name
    if (-not $created -or $created.TimeCreated.ToUniversalTime() -lt $Boot) {
        return [pscustomobject]@{Logon=$null; Status='GuestCreationUnconfirmed'}
    }
    return [pscustomobject]@{Logon=$logon; Status='GuestCandidate'; Name=$account.Name}
}

function Get-ExamLabControllerPolicyReadback($Guest) {
    if (-not $script:AutoLogonLoaded -or (Get-ExamLabAutoLogonState) -cnotin 'disabled','not-configured') { return }
    $context = Read-Context -ObservedGuest $Guest
    $status = Get-Status $context
    $usb = $status.Components.Usb
    if ($status.Prepared -and $usb.State -ceq 'Applied' -and $usb.OwnSourceEntries -eq 1 -and
        $usb.MetadataRevisionMatches -and -not $status.Conflicts.Count -and $status.Components.Network.SourceNormal) {
        return $context
    }
}

function Restore-ExamLabControllerCollection($State) {
    # Вызывается под operation.lock с состоянием после проверки свежего ответа сервера.
    if (-not (Test-ControllerActiveExam $State) -or -not (Test-ExamLabControllerPolicyProbeEnabled) -or
        (Test-ExamLabWazuhRunning)) { return }
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
    $guest = (Get-ExamLabActiveGuest $boot).Logon
    $context = Get-ExamLabControllerPolicyReadback $guest
    if (-not $context -or -not $context.Config.Network.PSObject.Properties['WazuhEndpoint']) { return }
    $runner = Get-ExamLabWazuhRunner
    if (-not $runner) { throw 'Для экзамена не подтверждён выделенный агент Wazuh.' }
    & $runner -Action StartCollection | Out-Null
}

function Get-ExamLabControllerGuestBinding {
    Assert-Host
    if ($script:RuntimeRoot -cne $script:CodeRoot) { throw 'Нужен установленный модуль ExamLab.' }
    Assert-SafePath $script:DataRoot
    Assert-SafePath $script:ControllerConfigurationFile
    Assert-SafePath $script:ControllerStateFile
    $configuration = Read-ControllerConfiguration $script:ControllerConfigurationFile
    $state = Read-ControllerState $script:ControllerStateFile $configuration.deviceId
    if (-not (Test-ControllerActiveExam $state)) { return }
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
    $guest = (Get-ExamLabActiveGuest $boot).Logon
    if (-not $guest) { return }
    $bootUtc = $boot.ToString("yyyy-MM-ddTHH:mm:ss.fff'Z'", [Globalization.CultureInfo]::InvariantCulture)
    [pscustomobject]@{
        Revision=$state.Result.revision; BootUtc=$bootUtc
        GuestSessionId=(Get-ControllerGuestSessionId $configuration.token $bootUtc $guest)
        GuestSid=$guest.Sid; SessionId=$guest.SessionId; AuthenticationId=$guest.AuthenticationId
    }
}

function Get-ExamLabControllerObservation($Configuration, $Snapshot, [DateTime]$Boot, [string]$BootUtc) {
    $observation = [pscustomobject]@{Result=$Snapshot.Result; Readiness=$null; GuestObservation=$null}
    if (-not $Snapshot.Result) { return $observation }
    $readiness = [pscustomobject]@{
        revision=$Snapshot.Result.revision; bootUtc=$BootUtc; observedUtc=(Get-ControllerUtc)
        machineReady=$false; guestSessionId=$null
    }
    if ([StringComparer]::Ordinal.Compare($readiness.observedUtc, $BootUtc) -lt 0) { return $observation }
    $observation.Readiness = $readiness
    if (-not (Test-ControllerActiveExam $Snapshot)) { return $observation }

    $lock = $null
    try {
        $lockPath = Join-Path $script:DataRoot 'operation.lock'
        Assert-SafePath $lockPath
        $lock = [IO.File]::Open($lockPath, 'Open', 'Read', 'None')
        $state = Read-ControllerState $script:ControllerStateFile $Configuration.deviceId
        if ($state.LocalGeneration -cne $Snapshot.LocalGeneration -or -not (Test-ControllerActiveExam $state) -or
            $state.Result.revision -ne $Snapshot.Result.revision -or
            $state.Result.observedUtc -cne $Snapshot.Result.observedUtc) {
            return $observation
        }

        if (-not (Test-ExamLabControllerPolicyProbeEnabled)) { return $observation }
        $guest = $null
        try {
            $guestCandidate = Get-ExamLabActiveGuest $Boot
            $guest = $guestCandidate.Logon
            $observation.GuestObservation = $guestCandidate.Status
        } catch { $observation.GuestObservation = 'GuestObservationUnavailable' }
        $context = Get-ExamLabControllerPolicyReadback $guest
        if (-not $context) { return $observation }
        if (-not $context.Config.Network.PSObject.Properties['WazuhEndpoint']) {
            $observation.GuestObservation = 'WazuhNotConfigured'
            return $observation
        }
        try {
            if (-not (Test-ExamLabWazuhRunning)) {
                $observation.GuestObservation = 'WazuhNotRunning'
                return $observation
            }
        } catch {
            $observation.GuestObservation = 'WazuhObservationUnavailable'
            return $observation
        }

        $guestSessionId = $null
        if ($guest) {
            if ($guest.Sid -cin @($context.Config.OrdinaryAccounts.Sid)) {
                $observation.GuestObservation = 'GuestListedAsOrdinary'
            } else {
                try {
                    $current = Get-ControllerConsoleLogon
                    if ($current -and $current.Sid -ceq $guest.Sid -and $current.SessionId -eq $guest.SessionId -and
                        $current.AuthenticationId -eq $guest.AuthenticationId) {
                        $guestSessionId = Get-ControllerGuestSessionId $Configuration.token $BootUtc $current
                        $observation.GuestObservation = 'GuestObserved'
                        if ($script:AutoLogonLoaded) {
                            try { Save-ExamLabAutoLogonObservedGuest $guestCandidate.Name }
                            catch { Write-Warning 'Параметры автовхода Windows при входе Guest не подтверждены.' }
                        }
                    } else { $observation.GuestObservation = 'ConsoleLogonChanged' }
                } catch { $observation.GuestObservation = 'GuestObservationUnavailable' }
            }
        }
        $observed = Get-ControllerUtc
        if ([StringComparer]::Ordinal.Compare($observed, $BootUtc) -lt 0) { return $observation }
        $observation.Result = $Snapshot.Result.PSObject.Copy()
        $observation.Result.observedUtc = $observed
        $readiness.observedUtc = $observed
        $readiness.machineReady = $true
        $readiness.guestSessionId = $guestSessionId
    } catch {
        # Недоступность наблюдения не останавливает обмен и локальное восстановление.
    } finally { if ($lock) { $lock.Dispose() } }
    return $observation
}

function Get-ExamLabPrimaryAdministratorName {
    $administratorSids = @(Get-ExamLabAdministratorSids)
    $accounts = @(Get-LocalUser -ErrorAction Stop | Where-Object {
        $_.Enabled -and $_.SID.Value -in $administratorSids -and
        $_.Name -ine 'ExamLab-Recovery' -and $_.Name -ine 'defaultuser0' -and $_.Name -inotmatch '\Ashpctac'
    })
    $baseline = if ($script:AutoLogonLoaded) { Read-ExamLabAutoLogonRecord }
    if ($baseline) {
        $original = @($accounts | Where-Object { $_.SID.Value -ceq $baseline.Sid -and $_.Name -ieq $baseline.UserName })
        if ($original.Count -eq 1) { return $original[0].Name }
    }
    $ordinary = @($accounts | Where-Object { $_.SID.Value -notmatch '-500$' })
    if ($ordinary.Count -eq 1) { return $ordinary[0].Name }
    if ($accounts.Count -eq 1) { return $accounts[0].Name }
}

function Get-ExamLabControllerClientReport($Observation, [switch]$SupportSnapshot, [string]$PrimaryAdministrator) {
    $installation = $null
    try {
        $reportsRoot = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ExamLabSetupReports'
        $reportFile = Join-Path $reportsRoot 'install-final.json'
        if (Test-ExistingFile $reportFile) {
            Assert-SafePath $reportsRoot
            Assert-SafePath $reportFile
            $installation = Get-ControllerInstallReport
        }
    } catch { Write-Warning 'Защищённый итоговый отчёт установки недоступен.' }
    $report = [pscustomobject]@{
        installation=$installation
        guestState=$null; alert=$null
    }
    $readiness = $Observation.Readiness
    if ($readiness -and $readiness.machineReady) {
        $report.guestState = if ($readiness.guestSessionId) { 'present' }
            elseif (Test-ControllerNoGuestSession) { 'absent' } else { 'unknown' }
    }
    if ($SupportSnapshot -and $env:COMPUTERNAME -cmatch '\A[A-Za-z0-9][A-Za-z0-9-]{0,62}\z') {
        $autoLogonState = if ($script:AutoLogonLoaded) { Get-ExamLabAutoLogonState } else { 'unknown' }
        $consoleState = if ($report.guestState -ceq 'present') { 'guest-present' }
            elseif ($report.guestState -ceq 'absent') { 'guest-absent' }
            else { Get-ControllerGuestSessionPresence }
        $support = [ordered]@{
            computerName=$env:COMPUTERNAME; autoLogon=$autoLogonState; console=$consoleState
            usersSignedOut=[bool](Test-ControllerNoInteractiveSessions)
        }
        if ($PrimaryAdministrator) { $support.adminName = $PrimaryAdministrator }
        $sshPath = Join-Path $script:DataRoot 'recovery-ssh.json'
        try {
            if (Test-ExistingFile $sshPath) {
                Assert-SafePath $sshPath
                $endpoint = [IO.File]::ReadAllText($sshPath) | ConvertFrom-Json
                if ($endpoint.port -eq 22 -and $endpoint.fingerprint -cmatch '\ASHA256:[A-Za-z0-9+/]{43}\z') {
                    $support.sshFingerprint = $endpoint.fingerprint
                }
            }
        } catch { Write-Warning 'Отпечаток аварийного SSH не подтверждён.' }
        $report | Add-Member -NotePropertyName support -NotePropertyValue ([pscustomobject]$support)
    }
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\ExamLabAlertPilot')
        $hasState = $false
        if ($key) {
            try { $hasState = [bool]$key.GetValue('Status') } finally { $key.Dispose() }
        }
        if ($hasState) {
            $runner = Get-ExamLabAlertRunner
            $json = Invoke-ExamLabAlertProcess $runner @('-Action', 'GetControllerAlert', '-AsJson')
            $alert = if ($json) { ConvertFrom-Json -DateKind String -InputObject $json }
            if ($alert -and (($alert.phase -ceq 'acknowledged' -and $alert.acknowledgementId) -or
                ($report.guestState -ceq 'present' -and $alert.revision -eq $readiness.revision -and
                $alert.bootUtc -ceq $readiness.bootUtc -and $alert.guestSessionId -ceq $readiness.guestSessionId))) {
                $report.alert = $alert
            }
        }
    } catch { Write-Warning 'Состояние локальной тревоги не прочитано.' }
    return $report
}

function Invoke-ExamLabControllerAlertAcknowledgement($Command, $Assignment, $Snapshot) {
    if ($Assignment.mode -cne 'exam' -or $Assignment.revision -ne $Command.revision) { return }
    $lockPath = Join-Path $script:DataRoot 'operation.lock'
    Assert-SafePath $lockPath
    $lock = Open-ExamLabModeLock $lockPath
    try {
        $state = Read-ControllerState $script:ControllerStateFile $Assignment.deviceId
        if ($state.LocalGeneration -cne $Snapshot.LocalGeneration -or -not (Test-ControllerActiveExam $state) -or
            (Compare-ControllerAssignment $Assignment $state.Assignment) -cne 'repeat') { return }
        $runner = Get-ExamLabAlertRunner
        if ($runner) {
            Invoke-ExamLabAlertProcess $runner @('-Action', 'AcknowledgeRemote', '-RunId', $Command.alertId,
                '-AcknowledgementId', $Command.acknowledgementId, '-Owner', $Command.owner,
                '-Revision', $Command.revision, '-BootUtc', $Command.bootUtc,
                '-OpaqueGuestSessionId', $Command.guestSessionId, '-ExpiresUtc', $Command.expiresUtc) | Out-Null
        }
    } finally { $lock.Dispose() }
}

function Get-ControllerPollDelayMilliseconds([long]$ElapsedMilliseconds, [string]$Status) {
    if ($Status -cne 'Connected') { return 15000 }
    return [int][Math]::Max(1000L, 15000L - $ElapsedMilliseconds)
}
