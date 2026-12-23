# Восстановление normal при загрузке и цикл опроса контроллера.
# Загружается в области видимости основной точки входа.

function Invoke-ExamLabBootNormal([string]$BootUtc) {
    $path = Join-Path $script:DataRoot 'controller-boot-normal.json'
    if (Test-ExistingFile $path) {
        Assert-SafePath $path
        $previousBoot = [IO.File]::ReadAllText($path) | ConvertFrom-Json -DateKind String
        if ($previousBoot.BootUtc -ceq $BootUtc -and $previousBoot.Completed -eq $true) { return }
    }
    # До первого HTTP новой загрузки: отменить старое назначение и восстановить
    # собственные ограничения и настройку входа даже без контроллера.
    $normal = Set-ExamLabMode -Mode normal
    # До входа пользователя нельзя прочитать его эффективную USB-политику.
    $readbackPending = $normal.EffectiveMode -ceq 'Unconfirmed' -and $normal.Components.Usb.EffectiveReadbackPending -eq $true
    if ($normal.Prepared -ne $true -or $normal.IdentityUnconfirmed -ne $false -or $normal.Conflicts.Count -or
        $normal.OwnSourceNormal -ne $true -or -not $normal.Normal.SourceCleanupCompleted -or
        ($normal.EffectiveMode -cne 'normal' -and -not $readbackPending) -or
        $normal.Normal.Collection.Errors.Count -or $normal.Normal.AutoLogon -cnotin @('NotPending','Restored')) {
        $failure = [InvalidOperationException]::new('Восстановление normal при загрузке не подтверждено.')
        if ($normal.IdentityUnconfirmed -and $normal.PSObject.Properties['UnlistedAccounts'] -and
            @($normal.UnlistedAccounts | Where-Object Name -CMatch $script:SharedPcGuestName).Count) {
            $failure.Data['PreviousGuest'] = $true
        }
        throw $failure
    }
    Write-ControllerJson $path ([ordered]@{ BootUtc=$BootUtc; Completed=$true })
}

# Самостоятельная попытка связи после локального normal. Не читаем старое
# назначение, не исполняем ответ и не записываем маркер успешной загрузки.
function Send-ExamLabRecoveryStatus($BootUtc, $Failure) {
    $now = Get-ControllerUtc
    $reason = if ($Failure.Data['PreviousGuest']) { 'previous-guest' } else { 'boot-normal-pending' }
    $health = [ordered]@{
        BootUtc=$BootUtc; FirstAttemptUtc=$now; LastAttemptUtc=$now
        FirstValidContactUtc=$null; LastValidContactUtc=$null; Status='LocalError'; Reason=$reason
        ActionDetail=$Failure.Message; Readiness=$null; GuestObservation=$null; LtiStatus=$null
    }
    $client = $null
    try {
        Assert-SafePath $script:ControllerConfigurationFile
        $config = Read-ControllerConfiguration $script:ControllerConfigurationFile
        $client = New-ExamLabHttpClient
        $report = @{
            installation=$null; guestState=$null; alert=$null
            support=@{computerName=$env:COMPUTERNAME; autoLogon='unknown'; console='unknown'
                recovery=@{bootUtc=$BootUtc; observedUtc=$now; reason=$reason}}
        }
        $null = Invoke-ControllerRequest $client $config $null $null -ClientReport $report -ResponseEnvelope
        $health.FirstValidContactUtc = $health.LastValidContactUtc = Get-ControllerUtc
    } catch { $health.Status='Unavailable' }
    finally { if ($client) { $client.Dispose() } }
    if (Test-ExistingFile $script:ControllerHealthFile) { Assert-SafePath $script:ControllerHealthFile }
    Write-ControllerJson $script:ControllerHealthFile $health
}

function Invoke-ExamLabControllerLoop {
    Assert-Host
    if ($script:RuntimeRoot -ne $script:CodeRoot) { throw 'Запустите установленную задачу опроса.' }
    Assert-SafePath $script:CodeRoot -Readable
    Assert-SafePath (Join-Path $script:CodeRoot 'ExamLab.Controller.psm1') -Readable
    Assert-SafePath $script:DataRoot
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
    $bootUtc = $boot.ToString("yyyy-MM-ddTHH:mm:ss.fff'Z'",[Globalization.CultureInfo]::InvariantCulture)
    # Локальное восстановление не зависит от чтения регистрации и HTTP-init.
    # Маркер загрузки сохраняет текущий сеанс при рестарте в той же загрузке.
    while ($true) {
        try { Invoke-ExamLabBootNormal $bootUtc; break }
        catch {
            Write-Warning ('Локальный normal при загрузке будет повторён: ' + $_.Exception.Message)
            try { Send-ExamLabRecoveryStatus $bootUtc $_.Exception }
            catch { Write-Warning 'Отчёт восстановления недоступен.' }
            Start-Sleep -Milliseconds 15000
        }
    }
    if ($script:LtiClientLoaded) {
        try { Clear-ExamLabLtiIdleProofs $bootUtc }
        catch { Write-Warning 'Не завершена очистка локального сертификата Guest при запуске.' }
    }
    Assert-SafePath $script:ControllerConfigurationFile
    $configuration = Read-ControllerConfiguration $script:ControllerConfigurationFile
    if (Test-ExistingFile $script:ControllerStateFile) { Assert-SafePath $script:ControllerStateFile }
    $health = [pscustomobject]@{
        BootUtc=$bootUtc; FirstAttemptUtc=$null; LastAttemptUtc=$null
        FirstValidContactUtc=$null; LastValidContactUtc=$null; Status='Starting'; Reason=$null; ActionDetail=$null
        Readiness=$null; GuestObservation=$null; LtiStatus=$null
    }
    if (Test-ExistingFile $script:ControllerHealthFile) {
        Assert-SafePath $script:ControllerHealthFile
        $previous = [IO.File]::ReadAllText($script:ControllerHealthFile) | ConvertFrom-Json -DateKind String
        if ([DateTime]$previous.BootUtc -eq [DateTime]$bootUtc) {
            $health.FirstAttemptUtc = $previous.FirstAttemptUtc
            $health.FirstValidContactUtc = $previous.FirstValidContactUtc
            $health.LastValidContactUtc = $previous.LastValidContactUtc
        }
    }
    $client = New-ExamLabHttpClient
    $supportSnapshot = $false
    $adminLabel = $false
    $adminLabelRead = $false
    $primaryAdministrator = $null
    try {
        while ($true) {
            $cycle = [Diagnostics.Stopwatch]::StartNew()
            $health.LastAttemptUtc = Get-ControllerUtc
            $health.ActionDetail = $null
            $health.Readiness = $null
            $health.GuestObservation = $null
            try { Invoke-ExamLabBootNormal $bootUtc }
            catch {
                $health.Status='LocalError'; $health.Reason='boot-normal-pending'
                $health.ActionDetail=$_.Exception.Message
                try { Send-ExamLabRecoveryStatus $bootUtc $_.Exception }
                catch { Write-Warning 'Отчёт восстановления недоступен.' }
                Start-Sleep -Milliseconds 15000
                continue
            }
            if ($script:LtiClientLoaded) {
                try { Clear-ExamLabLtiIdleProofs $bootUtc }
                catch { $health.LtiStatus='lti-local-cleanup-pending' }
            }
            if (-not $health.FirstAttemptUtc) { $health.FirstAttemptUtc = $health.LastAttemptUtc }
            Write-ControllerJson $script:ControllerHealthFile $health
            try {
                $snapshot = Read-ControllerState $script:ControllerStateFile $configuration.deviceId
            } catch {
                $health.Status='LocalError'
                $health.Reason='controller-state-unreadable'
                Write-ControllerJson $script:ControllerHealthFile $health
                Start-Sleep -Milliseconds (Get-ControllerPollDelayMilliseconds $cycle.ElapsedMilliseconds $health.Status)
                continue
            }
            try {
                $observation = Get-ExamLabControllerObservation $configuration $snapshot $boot $bootUtc
                $clientReport = Get-ExamLabControllerClientReport $observation -SupportSnapshot:$supportSnapshot `
                    -PrimaryAdministrator $(if ($adminLabel) { $primaryAdministrator })
                $response = Invoke-ControllerRequest $client $configuration $observation.Result $observation.Readiness `
                    -ClientReport $clientReport -ResponseEnvelope
                $assignment = $response.Assignment
                $null = Compare-ControllerAssignment $assignment $snapshot.Assignment
                $supportSnapshot = $response.PSObject.Properties['SupportSnapshot'] -and $response.SupportSnapshot -eq $true
                $adminLabel = $response.AdminLabel
                if ($adminLabel -and -not $adminLabelRead) {
                    try {
                        $primaryAdministrator = Get-ExamLabPrimaryAdministratorName
                        if (-not [string]::IsNullOrWhiteSpace($primaryAdministrator)) { $adminLabelRead = $true }
                    }
                    catch { Write-Warning 'Основная учётная запись администратора не подтверждена.' }
                }
                $health.LastValidContactUtc = Get-ControllerUtc
                if (-not $health.FirstValidContactUtc) { $health.FirstValidContactUtc = $health.LastValidContactUtc }
                $health.Status='Connected'
                $health.Reason=$null
                if ($observation.Readiness -and $observation.Readiness.revision -eq $assignment.revision) {
                    $health.Readiness = $observation.Readiness
                    $health.GuestObservation = $observation.GuestObservation
                }
                Write-ControllerJson $script:ControllerHealthFile $health
                try {
                    if ($assignment.mode -ceq 'exam' -and $response.AssignmentBootUtc -cne $bootUtc) {
                        throw 'Назначение не подтверждено для текущей загрузки Windows.'
                    }
                    $null = Set-ExamLabMode -Mode $assignment.mode -ControllerAssignment $assignment -LocalGeneration $snapshot.LocalGeneration
                    if ($assignment.mode -ceq 'exam' -and $assignment.examId -clike 'file-trace-*') {
                        if (-not $script:FileTraceLoaded) { throw 'Установленный обработчик FileIO.light недоступен.' }
                        Invoke-ExamLabFileTraceAssignment -Assignment $assignment -Configuration $configuration `
                            -Snapshot $snapshot -Observation $observation
                    }
                    if ($response.AlertAcknowledgement) {
                        Invoke-ExamLabControllerAlertAcknowledgement $response.AlertAcknowledgement $assignment $snapshot
                    }
                } catch {
                    $health.Status='LocalError'
                    $health.Reason='controller-action-delayed-or-failed'
                    $health.ActionDetail=$_.Exception.Message
                    Write-ControllerJson $script:ControllerHealthFile $health
                }
                if ($script:LtiClientLoaded -and $health.Status -ceq 'Connected') {
                    $previousLtiStatus = $health.LtiStatus
                    try {
                        $ltiStatus = Invoke-ExamLabLtiClient $client $configuration $assignment $observation $snapshot.LocalGeneration $bootUtc
                        if ($ltiStatus) { $health.LtiStatus=$ltiStatus }
                        elseif ($assignment.mode -ceq 'normal') { $health.LtiStatus=$null }
                    } catch {
                        $health.LtiStatus = if ($_.Exception.Message -cmatch '\Alti-[a-z0-9-]+\z') { $_.Exception.Message }
                            else { 'lti-local-proof-error' }
                    }
                    if ($health.LtiStatus -cne $previousLtiStatus) {
                        Write-ControllerJson $script:ControllerHealthFile $health
                    }
                }
            } catch {
                $supportSnapshot = $false
                $adminLabel = $false
                $health.Status = if ($_.Exception.Message -ceq 'controller-unreachable') { 'Unavailable' } else { 'Rejected' }
                $health.Reason = $_.Exception.Message
                if ($health.Status -ceq 'Unavailable' -and (Test-ControllerNormalPending $snapshot) -and
                    (Test-ControllerNoGuestSession)) {
                    try {
                        # The accepted assignment survives a user-scoped Wi-Fi disconnect at Guest sign-out.
                        $null = Set-ExamLabMode -Mode normal -ControllerAssignment $snapshot.Assignment -LocalGeneration $snapshot.LocalGeneration
                    } catch {
                        $health.ActionDetail = $_.Exception.Message
                    }
                }
                Write-ControllerJson $script:ControllerHealthFile $health
            }
            Start-Sleep -Milliseconds (Get-ControllerPollDelayMilliseconds $cycle.ElapsedMilliseconds $health.Status)
        }
    } finally { $client.Dispose() }
}
