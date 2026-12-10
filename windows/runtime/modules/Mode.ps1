# Явное применение exam/normal и снятие только собственных ограничений.
# Загружается в области видимости основной точки входа.

function Assert-ExamLabExamReady {
    throw 'Экзамен заблокирован до native-проверки структурного файлового ограничения и сети. Windows не изменена.'
}

function Get-ExamLabWazuhRunner([switch]$ForStop) {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\ExamLabWazuhPilot')
    if (-not $key) { return }
    try {
        $installState = $key.GetValue('InstallState')
        $expectedHash = $key.GetValue('SourceSha256')
    } finally { $key.Dispose() }
    $validState = $installState -ceq 'Installed' -or ($ForStop -and $installState -ceq 'Uninstalling')
    if (-not $validState -or $expectedHash -isnot [string] -or $expectedHash -cnotmatch '\A[A-F0-9]{64}\z') {
        throw 'Подготовка собственного агента Wazuh не завершена.'
    }
    $root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ExamLabWazuh'
    $runner = Join-Path $root 'Install-ExamLabWazuh.ps1'
    Assert-SafePath $root -Readable
    Assert-SafePath $runner -Readable
    if ((Get-FileHash -LiteralPath $runner -Algorithm SHA256).Hash -cne $expectedHash) {
        throw 'Хеш установленного сценария Wazuh не совпадает с регистрацией.'
    }
    return $runner
}

function Get-ExamLabAlertRunner {
    $root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ExamLabAlert'
    $runner = Join-Path $root 'ExamLabAlert.ps1'
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\ExamLabAlertPilot')
    $initialized = $null -ne $key
    if ($key) { $key.Dispose() }
    $installed = Test-ExistingFile $runner
    if ($initialized -ne $installed) { throw 'Обнаружена неполная установка окна тревоги.' }
    if ($installed) {
        Assert-SafePath $root -Readable -AlertPayload
        Assert-SafePath $runner -Readable -AlertPayload
        return $runner
    }
}

function Invoke-ExamLabAlertProcess([string]$Path, [string[]]$Arguments) {
    # Отдельный процесс сохраняет область установленного модуля при вызове live Guest binding.
    $pwsh = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PowerShell\7\pwsh.exe'
    $PSNativeCommandUseErrorActionPreference = $false
    $output = & $pwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Path @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Сценарий тревоги завершился с кодом $LASTEXITCODE." }
    return $output
}

function Test-ExamLabWazuhRunning {
    if (-not (Get-ExamLabWazuhRunner)) { return $false }
    $service = Get-Service -Name 'WazuhSvc'
    return ($service.Status -eq 'Running' -and $service.StartType -eq 'Manual')
}

function Stop-ExamLabExtendedCollection {
    $result = [pscustomobject]@{Alert='NotInstalled'; Wazuh='NotInstalled'; Errors=@()}
    try {
        $alertScript = Get-ExamLabAlertRunner
        if ($alertScript) {
            & $alertScript -Action Disarm | Out-Null
            $result.Alert='Disarmed'
        }
    } catch {
        $result.Alert='Error'
        $result.Errors += "Экран тревоги: $($_.Exception.Message)"
    }

    try {
        $wazuhSetup = Get-ExamLabWazuhRunner -ForStop
        if ($wazuhSetup) {
            & $wazuhSetup -Action StopCollection | Out-Null
            $result.Wazuh='Stopped'
        }
    } catch {
        $result.Wazuh='Error'
        $result.Errors += "Wazuh: $($_.Exception.Message)"
    }
    return $result
}

function Invoke-ExamLabNormalUnderLock {
    param($Context,[IO.FileStream]$Lock)
    $components=Get-ComponentStatus $context
    $blockers=@($components.Usb.NormalBlockers)+@($components.Network.Blockers)
    if (-not $components.Usb.NormalAllowed -or -not $components.Network.NormalAllowed) {
        throw ('normal не применён: component preflight: '+($blockers -join '; '))
    }
    $network=$null
    if ($context.Config.PSObject.Properties.Name -contains 'Network') { $network=$context.Config.Network }
    # Все preflight завершены; фиксированные setters повторяют свои проверки.
    # При последующем отказе нет общего успеха/rollback; own intent сохраняется.
    $usb=$null; $net=$null; $phase='Usb'
    try {
        $usb=Invoke-ExamLabUsbModeUnderLock -Mode normal -ConfigRevision $context.Revision -OperationLock $lock
        $phase='Network'
        $net=Invoke-ExamNetworkUnderLock -Action Normal -Config $network -ConfigRevision $context.Revision -OperationLock $lock
    } catch {
        $partial=[pscustomobject]@{Completed=$false;FailedComponent=$phase;Usb=$usb;Network=$net;Error=$_.Exception.Message}
        throw ('normal не завершён; частичный результат без rollback: '+($partial | ConvertTo-Json -Depth 6 -Compress))
    }
    $status=Get-Status $context
    if (-not $status.OwnSourceNormal) {
        $incomplete=[pscustomobject]@{Completed=$false;Usb=$usb;Network=$net;FinalComponents=$status.Components;Conflicts=$status.Conflicts}
        throw ('normal source readback не подтверждён; без rollback: '+($incomplete | ConvertTo-Json -Depth 6 -Compress))
    }
    $status | Add-Member -NotePropertyName Normal -NotePropertyValue ([pscustomobject]@{
        SourceCleanupCompleted=$status.OwnSourceNormal
        Usb=$usb; Network=$net
        EffectiveReadbackPending=$true
        Reason='Сняты только собственные source entries; USB effective readback требует входа пользователя. SharedPC не выключается.'
    })
    return $status
}

function Test-ExamLabControllerPolicyProbeEnabled {
    if (-not (Test-ExistingFile $script:ControllerProbeOptIn)) { return $false }
    Assert-SafePath $script:ControllerProbeOptIn
    return [IO.File]::ReadAllText($script:ControllerProbeOptIn) -ceq 'true'
}

function Invoke-ExamLabControllerPolicyProbe {
    param($Assignment,[IO.FileStream]$Lock)
    $probe = [pscustomobject]@{
        Revision=$Assignment.revision; ExamId=$Assignment.examId; FullReady=$false
        PreflightStartedUtc=(Get-ControllerUtc); MachineApplyStartedUtc=$null
        UsbSourceReadbackUtc=$null; NetworkReadbackUtc=$null; MachinePoliciesReadyUtc=$null
        FailedPhase=$null; Error=$null
    }
    $phase = 'Preflight'
    try {
        if (-not (Test-ExamLabControllerPolicyProbeEnabled)) { throw 'Стендовая проба не включена административным установщиком.' }
        $context = Read-Context
        $status = Get-Status $context
        $network = $context.Config.PSObject.Properties['Network']
        $endpoint = if ($network) { $network.Value.PSObject.Properties['ControllerEndpoint'] } else { $null }
        $registration = Read-ControllerConfiguration $script:ControllerConfigurationFile
        $url = [Uri]$registration.url
        if (-not $status.Prepared -or -not $endpoint -or -not $endpoint.Value -or
            $endpoint.Value.IP -cne $url.Host -or $endpoint.Value.Port -ne $url.Port) {
            throw 'Проба требует подтверждённой Shared PC и одинакового сетевого и регистрационного адреса контроллера.'
        }
        $networkConfig = if ($network) { $network.Value } else { $null }
        $netBefore = Invoke-ExamNetworkUnderLock -Action Normal -Config $networkConfig -ConfigRevision $context.Revision -OperationLock $Lock
        if (-not $netBefore.SourceNormal) { throw 'Снятие прежних собственных сетевых ограничений не подтверждено.' }
        $usbBefore = $status.Components.Usb
        if ($usbBefore.State -in @('Applying','Removing')) { throw 'Сначала завершите normal после частичного изменения USB.' }
        if (-not $usbBefore.ExamAllowed -or $netBefore.NormalBlockers.Count -or -not $netBefore.SourceNormal) {
            throw ('Предварительные проверки USB/сети: ' + ((@($usbBefore.ExamBlockers) + @($netBefore.NormalBlockers)) -join ' | '))
        }
        $probe.MachineApplyStartedUtc = Get-ControllerUtc
        Write-ControllerJson $script:ControllerProbeStatusFile $probe
        $phase = 'AutoLogon'
        if (-not $script:AutoLogonLoaded) { throw 'Проверка исходного автовхода Windows недоступна.' }
        Suspend-ExamLabAutoLogon 'Exam'
        $phase = 'Usb'
        $usb = Invoke-ExamLabUsbModeUnderLock -Mode exam -ConfigRevision $context.Revision -OperationLock $Lock
        if ($usb.State -cne 'Applied' -or $usb.OwnSourceEntries -ne 1 -or $usb.Conflicts.Count) { throw 'USB source readback не подтверждён.' }
        $probe.UsbSourceReadbackUtc = Get-ControllerUtc
        $phase = 'Network'
        $net = Invoke-ExamNetworkUnderLock -Action Normal -Config $networkConfig -ConfigRevision $context.Revision -OperationLock $Lock
        if (-not $net.SourceNormal) { throw 'Снятие собственных сетевых ограничений не подтверждено.' }
        $probe.NetworkReadbackUtc = Get-ControllerUtc
        $probe.MachinePoliciesReadyUtc = $probe.NetworkReadbackUtc
    } catch {
        $probe.FailedPhase = $phase
        $probe.Error = $_.Exception.Message
    }
    Write-ControllerJson $script:ControllerProbeStatusFile $probe
    return $probe
}

function Open-ExamLabModeLock([string]$Path, [switch]$WaitForNormal) {
    $wait = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        try { return [IO.File]::Open($Path,'OpenOrCreate','ReadWrite','None') }
        catch {
            $failure = $_.Exception.GetBaseException()
            if (-not $WaitForNormal -or $failure -isnot [IO.IOException] -or
                ($failure.HResult -band 0xffff) -notin @(32,33) -or $wait.Elapsed.TotalSeconds -ge 180) { throw }
            Start-Sleep -Milliseconds 250
        }
    }
}

function Set-ExamLabMode {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('exam','normal')][string]$Mode,
        $ControllerAssignment,
        $LocalGeneration
    )
    $remote = $null -ne $ControllerAssignment
    # Локальный exam отказывает до config, lock и любых изменений Windows.
    if (-not $remote -and $Mode -eq 'exam') { Assert-ExamLabExamReady }
    if (-not $remote) { $null=Read-Context -AllowRosterDriftOnlyForNormal }
    else { Assert-Host }
    $lockPath = Join-Path $script:DataRoot 'operation.lock'
    if ((Test-ExistingFile $lockPath)) { Assert-SafePath $lockPath }
    $lock = Open-ExamLabModeLock $lockPath -WaitForNormal:(-not $remote)
    try {
        $controller = $null
        if ($remote) {
            $controller = Read-ControllerState $script:ControllerStateFile $ControllerAssignment.deviceId
            if ($controller.LocalGeneration -cne $LocalGeneration) { return }
            $change = Compare-ControllerAssignment $ControllerAssignment $controller.Assignment
            $autoLogonPending = $false
            if ($Mode -ceq 'normal' -and $script:AutoLogonLoaded) {
                try {
                    $autoLogonRecord = Read-ExamLabAutoLogonRecord
                    $autoLogonPending = $autoLogonRecord -and [bool]$autoLogonRecord.Pause
                } catch { $autoLogonPending = $true }
            }
            if ($change -ceq 'repeat' -and $controller.Result -and -not $autoLogonPending -and
                $controller.Result.reason -cnotin @('machine-preflight-failed','local-action-failed','local-normal-incomplete',
                    'collection-stop-failed','guest-still-present','ordinary-session-present','autologon-restore-pending')) {
                Restore-ExamLabControllerCollection $controller
                return
            }
            if ($change -ceq 'new') {
                # Только новая ревизия после завершённого локального normal может
                # снять запрет старого назначения; повтор прежней ревизии не снимает его.
                if (-not $controller.AwaitingBaseline -and $controller.LocalNormal -and
                    $controller.LocalNormal.SourceCleanupCompleted -and
                    $controller.LocalNormal.EffectiveMode -ceq 'normal') {
                    $controller.StoppedExamId = $null
                }
                $controller.Assignment = $ControllerAssignment
                $controller.Result = $null
                if ($controller.AwaitingBaseline) {
                    if ($Mode -ceq 'exam') { $controller.StoppedExamId = $ControllerAssignment.examId }
                    $controller.AwaitingBaseline = $false
                }
                # Записываем принятое назначение до возможного изменения Windows.
                Write-ControllerJson $script:ControllerStateFile $controller
            }
            if ($Mode -ceq 'exam') {
                if ($controller.StoppedExamId -ceq $ControllerAssignment.examId) {
                    if ($controller.LocalNormal -and $controller.LocalNormal.SourceCleanupCompleted) {
                        $reason = if ($controller.LocalNormal.BaselineUnknown) { 'local-normal-baseline-unknown' } else { 'local-normal' }
                        Set-ControllerResult $controller 'overridden' $reason $false
                    } else {
                        Set-ControllerResult $controller 'error' 'local-normal-incomplete' $false
                    }
                } elseif (($admissionBlock = Get-ControllerExamAdmissionBlockReason)) {
                    Set-ControllerResult $controller 'blocked' $admissionBlock $false
                } elseif (Test-ExistingFile $script:ControllerProbeOptIn) {
                    $probe = Invoke-ExamLabControllerPolicyProbe $ControllerAssignment $lock
                    if ($probe.MachinePoliciesReadyUtc) {
                        Set-ControllerResult $controller 'source-applied' 'machine-policies-only' $false
                    } elseif ($probe.FailedPhase -ceq 'Preflight') {
                        Set-ControllerResult $controller 'blocked' 'machine-preflight-failed' $false
                    } else {
                        Set-ControllerResult $controller 'error' 'machine-apply-failed' $false
                    }
                } else {
                    Set-ControllerResult $controller 'blocked' 'full-not-ready' $false
                }
                Write-ControllerJson $script:ControllerStateFile $controller
                Restore-ExamLabControllerCollection $controller
                return
            }
            if (-not (Test-ControllerNoGuestSession)) {
                Set-ControllerResult $controller 'blocked' 'guest-still-present' $false
                Write-ControllerJson $script:ControllerStateFile $controller
                return
            }
        } else {
            # Ошибка чтения состояния останавливает опрос, но оставляет доступным
            # локальное восстановление Windows.
            try {
                if ((Test-ExistingFile $script:ControllerStateFile) -or (Test-ExistingFile $script:ControllerConfigurationFile)) {
                    $controller = Read-ControllerState $script:ControllerStateFile
                }
            } catch { Write-Warning 'Состояние контроллера недоступно. Локальный normal продолжает восстановление.' }
            if ($controller) {
                $controller.LocalGeneration = [Guid]::NewGuid().ToString('N')
                if (-not $controller.Assignment) { $controller.AwaitingBaseline = $true }
                elseif ($controller.Assignment.mode -ceq 'exam') {
                    $controller.StoppedExamId = $controller.Assignment.examId
                    Set-ControllerResult $controller 'error' 'local-normal-incomplete' $false
                }
                $controller.LocalNormal = [pscustomobject]@{
                    SourceCleanupCompleted=$false; EffectiveMode='Unconfirmed'; ObservedUtc=(Get-ControllerUtc)
                    BaselineUnknown=$controller.AwaitingBaseline
                }
                Write-ControllerJson $script:ControllerStateFile $controller
            }
        }

        $normalFailure = $null
        try {
            $context=Read-Context -AllowRosterDriftOnlyForNormal
            $status = Invoke-ExamLabNormalUnderLock $context $lock
        } catch { $normalFailure = $_ }

        $collection = Stop-ExamLabExtendedCollection
        if ($collection.Errors.Count) { Write-Warning ($collection.Errors -join ' | ') }
        if ($normalFailure) {
            if ($remote) {
                Set-ControllerResult $controller 'error' 'local-action-failed' $false
                Write-ControllerJson $script:ControllerStateFile $controller
            }
            throw $normalFailure
        }
        $status.Normal | Add-Member -NotePropertyName Collection -NotePropertyValue $collection
        $autoLogon = 'NotPending'
        if ($script:AutoLogonLoaded) {
            try { $autoLogon = Restore-ExamLabAutoLogon }
            catch {
                $autoLogon = 'NeedsReview'
                Write-Warning 'Ограничения normal сняты. Исходный автовход Windows требует проверки.'
            }
        }
        $status.Normal | Add-Member -NotePropertyName AutoLogon -NotePropertyValue $autoLogon
        if ($remote) {
            if ($collection.Errors.Count) {
                Set-ControllerResult $controller 'error' 'collection-stop-failed' $false
            } elseif ($autoLogon -ceq 'NeedsReview') {
                Set-ControllerResult $controller 'source-applied' 'autologon-restore-pending' $false
            } elseif ($status.EffectiveMode -ceq 'normal') {
                Set-ControllerResult $controller 'applied' '' $status.FullReady
            } else {
                Set-ControllerResult $controller 'source-applied' 'effective-readback-pending' $status.FullReady
            }
        } elseif ($controller) {
            $controller.LocalNormal = [pscustomobject]@{
                SourceCleanupCompleted=$status.Normal.SourceCleanupCompleted
                EffectiveMode=$status.EffectiveMode
                ObservedUtc=(Get-ControllerUtc)
                BaselineUnknown=$controller.AwaitingBaseline
            }
            if ($controller.StoppedExamId -and $controller.Assignment.mode -ceq 'exam') {
                $reason = if ($collection.Errors.Count) { 'local-normal-collection-stop-failed' }
                    elseif ($status.Normal.SourceCleanupCompleted -and -not $controller.AwaitingBaseline) { 'local-normal-source-confirmed' }
                    else { 'local-normal' }
                Set-ControllerResult $controller 'overridden' $reason $status.FullReady
            }
        }
        if ($controller) { Write-ControllerJson $script:ControllerStateFile $controller }
        if ($script:FileTraceLoaded) {
            try { Complete-ExamLabFileTraceNormal $controller }
            catch { Write-Warning 'Не удалось закрыть или экспортировать локальную пробу FileIO.light.' }
        }
        if ($script:LtiClientLoaded) {
            try { Clear-ExamLabLtiProofsUnderLock -All }
            catch { Write-Warning 'Локальный normal выполнен. Очистка сертификата Guest будет повторена.' }
        }
        return $status
    } finally { $lock.Dispose() }
}
