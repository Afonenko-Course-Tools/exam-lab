# Безопасное удаление ресурсов и локальных данных ExamLab.
# Загружается в области видимости основной точки входа.

function Clear-ExamLabPendingSettingsRestore([ValidateRange(0,310)][int]$TimeoutSeconds=310) {
    $journalPath = Join-Path $examLabStatePath 'uninstall-restore-pending.json'
    if (-not (Test-Path -LiteralPath $journalPath)) { return }
    $pending = Read-ExamLabProtectedJson $journalPath
    if ($pending.TaskName -cnotmatch '\AExamLab-UninstallSettings-[0-9a-f]{32}\z' -or
        $pending.ScriptPath -cne (Join-Path $examLabStatePath ($pending.TaskName+'.ps1')) -or
        $pending.ResultPath -cne (Join-Path $examLabStatePath ($pending.TaskName+'.json')) -or
        $pending.Execute -cne $examLabPowerShell -or $pending.Hash -cnotmatch '\A[0-9A-F]{64}\z') { throw 'Invalid pending restore ownership.' }
    $timer=[Diagnostics.Stopwatch]::StartNew()
    do {
        $task=Get-ScheduledTask -TaskName $pending.TaskName -ErrorAction SilentlyContinue
        if (-not $task) { break }
        if ($task.Description -cne $pending.Description -or @($task.Actions).Count -ne 1 -or
            $task.Actions[0].Execute -cne $pending.Execute -or $task.Actions[0].Arguments -cne $pending.Arguments -or
            $task.Principal.UserId -notin 'SYSTEM','S-1-5-18' -or
            $task.Principal.LogonType -cne 'ServiceAccount' -or $task.Principal.RunLevel -cne 'Highest' -or
            $task.Settings.ExecutionTimeLimit -cne 'PT5M') { throw 'Pending restore task changed; retained.' }
        if ($task.State -ne 'Running') { break }
        if ($timer.Elapsed.TotalSeconds -gt $TimeoutSeconds) { throw 'Pending SYSTEM restore still runs; retry after completion.' }
        Start-Sleep -Milliseconds 250
    } while ($true)
    if (Test-Path -LiteralPath $pending.ScriptPath) {
        Assert-ExamLabProtectedPath $pending.ScriptPath
        if ((Get-FileHash -LiteralPath $pending.ScriptPath -Algorithm SHA256).Hash -cne $pending.Hash) { throw 'Pending restore script changed; retained.' }
    }
    if ($task) { Unregister-ScheduledTask -InputObject $task -Confirm:$false }
    foreach ($path in $pending.ScriptPath,$pending.ResultPath,$journalPath) {
        if (Test-Path -LiteralPath $path) { Assert-ExamLabProtectedPath $path; Remove-Item -LiteralPath $path -Force }
    }
}

function Remove-ExamLabInactiveLocalData($Ownership, [switch]$ManagedSshRemoved) {
    if (-not (Test-Path -LiteralPath $examLabStatePath)) {
        Write-ExamLabMaintenanceJson (Join-Path $examLabReportsPath 'uninstall-local-data.json') @()
        return
    }
    $configPath=Join-Path $examLabStatePath 'pc.json'
    $configProof=$Ownership.Trees.PSObject.Properties[$configPath]
    $configHash=if ($configProof) { $configProof.Value } else { $null }
    $records = foreach ($name in 'autologon-owned.json','recovery-ssh.json','mode.json','usb.json','pc.json',
        'prepare.log','check.log','exam.log','normal.log','operation.lock','file-trace-worker.lock') {
        $path=Join-Path $examLabStatePath $name
        $status='Absent';$reason=$null
        try {
            if (Test-Path -LiteralPath $path) {
                Assert-ExamLabProtectedPath $path
                $item=Get-Item -LiteralPath $path -Force
                if ($item -isnot [IO.FileInfo]) { throw 'Unexpected local data shape.' }
                if ($name -ceq 'autologon-owned.json') {
                    $record=Read-ExamLabProtectedJson $path
                    Assert-ExamLabRestoredAutoLogonRecord $record
                } elseif ($name -ceq 'recovery-ssh.json') {
                    if (-not $ManagedSshRemoved) { throw 'SSH ownership/removal was not confirmed; metadata retained.' }
                } elseif ($name -ceq 'mode.json') {
                    $record=Read-ExamLabProtectedJson $path
                    if (@($record.PSObject.Properties).Count -ne 3 -or $record.Revision -cne $configHash -or
                        $record.Prepared -isnot [bool] -or $record.LastCompletedMode -cne 'normal') { throw 'Mode metadata is not confirmed normal.' }
                } elseif ($name -ceq 'usb.json') {
                    $record=Read-ExamLabProtectedJson $path
                    if (@($record.PSObject.Properties).Count -ne 3 -or $record.Schema -ne 1 -or
                        $record.ConfigRevision -cne $configHash -or $record.State -cne 'Normal') { throw 'USB metadata is not confirmed normal.' }
                } elseif ($name -ceq 'pc.json') {
                    $proof=$Ownership.Trees.PSObject.Properties[$path]
                    if (-not (Test-ExamLabOwnedResource $Ownership $path) -or -not $proof -or
                        (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $proof.Value) { throw 'Local configuration ownership changed.' }
                }
                $handle=[IO.File]::Open($path,'Open','ReadWrite','None')
                $handle.Dispose()
                [IO.File]::Delete($path)
                $status='Removed'
            }
        } catch { $status='Retained';$reason=$_.Exception.Message }
        [pscustomobject]@{Path=$path;Status=$status;Reason=$reason}
    }
    $residues=@(Get-ChildItem -LiteralPath $examLabStatePath -Force | ForEach-Object {
        [pscustomobject]@{Path=$_.FullName;Status='Retained';Reason='Requires ownership review; not removed recursively.'}
    })
    Write-ExamLabMaintenanceJson (Join-Path $examLabReportsPath 'uninstall-local-data.json') @($records+$residues)
    foreach ($item in $residues) { Write-Warning "Local data residue requires review: $($item.Path)" }
}

function Remove-ExamLabOwnedRecoveryAccount {
    $path=Join-Path $examLabStatePath 'recovery-identity.json'
    if (-not (Test-Path -LiteralPath $path)) { return }
    $status='Error';$errorText=$null
    try {
        $identity=Read-ExamLabProtectedJson $path
        if (@($identity.PSObject.Properties).Count -ne 3 -or $identity.schema -ne 1 -or
            $identity.id -cnotmatch '\A[a-f0-9]{32}\z' -or ($null -ne $identity.sid -and
            $identity.sid -cnotmatch '\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z')) { throw 'Invalid recovery account ownership.' }
        $accounts=@(Get-LocalUser -ErrorAction Stop)
        $named=@($accounts | Where-Object Name -ieq 'ExamLab-Recovery')
        if ($named.Count) {
            $sid=Get-ExamLabOwnedRecoverySid $examLabStatePath $accounts {param($p) Assert-ExamLabProtectedPath $p}
            if ($named.Count -ne 1 -or [string]$named[0].PrincipalSource -cne 'Local' -or
                (Test-ExamLabRecoveryAccountInUse $sid)) { throw 'Recovery account ownership or active identity changed.' }
        } else {
            $sid=$identity.sid
            if ($sid -and @($accounts | Where-Object {$_.SID.Value -ceq $sid}).Count) { throw 'Owned recovery account was renamed; retained.' }
        }
        $directory=Join-Path $examLabReportsPath 'Recovery'
        $transactionPath=Join-Path $directory 'account.json'
        $transaction=if (Test-Path -LiteralPath $transactionPath) {Read-ExamLabProtectedJson $transactionPath}
        if ($transaction -and ($transaction.Schema -ne 1 -or $transaction.IdentityId -cne $identity.id -or
            $transaction.ExemptionOwned -isnot [bool])) { throw 'Recovery transaction ownership changed.' }
        if ($sid -and $transaction -and $transaction.ExemptionOwned) {
            $exemption='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\SharedPC\Exemptions\'+$sid
            if (Test-Path -LiteralPath $exemption) {
                $key=Get-Item -LiteralPath $exemption
                try {
                    if ($key.GetValueNames().Count -or $key.GetSubKeyNames().Count) { throw 'Recovery exemption contains foreign data.' }
                } finally {$key.Dispose()}
                Remove-Item -LiteralPath $exemption -ErrorAction Stop
            }
        }
        if ($named.Count) {
            Remove-LocalUser -SID $sid -ErrorAction Stop
            if (@(Get-LocalUser -ErrorAction Stop | Where-Object {$_.SID.Value -ceq $sid}).Count) { throw 'Recovery account removal readback failed.' }
        }
        if (Test-Path -LiteralPath $transactionPath) { Remove-Item -LiteralPath $transactionPath -Force }
        Remove-Item -LiteralPath $path -Force
        $status=if ($named.Count) {'Removed'} else {'AlreadyRemoved'}
    } catch { $errorText=$_.Exception.Message }
    Write-ExamLabMaintenanceJson (Join-Path $examLabReportsPath 'uninstall-recovery-account.json') ([pscustomobject]@{Status=$status;Error=$errorText})
    if ($status -ceq 'Error') { throw "Recovery account retained: $errorText" }
}

function Test-ExamLabRecoveryAccountInUse([string]$Sid) {
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ceq $Sid) { return $true }
    $profiles=@(Get-CimInstance -ClassName Win32_UserProfile -Filter "SID='$Sid'" -ErrorAction Stop)
    return (@($profiles | Where-Object Loaded).Count -gt 0)
}

function Assert-ExamLabUninstallNormal([bool]$Partial) {
            $normalCheck=Get-ExamLabTaskCheck 'ExamLab-Local-normal'
            if ($normalCheck.Exists) {
                Assert-ExamLabTaskCheck $normalCheck -RequireOwnership
                $normalReport = Invoke-ExamLabSystemTask 'normal'
                Assert-ExamLabNormalReport $normalReport
            } elseif (-not $Partial) { throw 'The verified local normal task is missing.' }
            else {
                # Recovery уже подтвердил отсутствие незавершённых собственных политик.
                Assert-ExamLabInactive
                $normalReport=[pscustomobject]@{Normal=[pscustomobject]@{AutoLogon='NotPending'}}
                $autoPath=Join-Path $examLabStatePath 'autologon-owned.json'
                if ((Test-Path -LiteralPath $autoPath) -and (Read-ExamLabProtectedJson $autoPath).Pause) {
                    throw 'Interrupted preparation still requires local normal to restore automatic logon; code and ownership retained.'
                }
            }
    return $normalReport
}

function Invoke-ExamLabOwnedSshRemoval {
    $state=Join-Path $examLabStatePath 'recovery-ssh.json'
    $marker=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ssh/examlab-recovery.owner'
    $result=[pscustomobject]@{Status='NotOwned';Residuals=@()}
    try {
        if ((Test-Path -LiteralPath $state) -or (Test-Path -LiteralPath $marker)) {
            $helper=Join-Path $examLabCodePath 'Prepare-ExamLabOpenSSH.ps1'
            $ownership=Read-ExamLabOwnership
            $tree=$ownership.Trees.PSObject.Properties[$examLabCodePath]
            $proof=if ($tree) {$tree.Value.PSObject.Properties['Prepare-ExamLabOpenSSH.ps1']}
            if (-not $proof -or -not (Test-Path -LiteralPath $helper)) {
                throw 'Managed SSH remains but the installed removal helper has no ownership proof; code retained.'
            }
            Assert-ExamLabProtectedPath $helper -Readable
            if ((Get-FileHash -LiteralPath $helper -Algorithm SHA256).Hash -cne $proof.Value) {
                throw 'SSH removal helper changed; code retained.'
            }
            $helperText = [IO.File]::ReadAllText($helper)
            if ($helperText.Contains('remote/ssh/modules/Keys.ps1')) {
                foreach ($name in 'Keys','Ownership','Firewall','Service','Preparation') {
                    $relative = 'remote/ssh/modules/' + $name + '.ps1'
                    $dependency = Join-Path $examLabCodePath $relative
                    # Журнал Windows хранит относительные пути с Windows-разделителями.
                    $dependencyProof = $tree.Value.PSObject.Properties[$relative.Replace('/', '\')]
                    if (-not $dependencyProof) {throw 'SSH library has no ownership proof; code retained.'}
                    Assert-ExamLabProtectedPath $dependency -Readable
                    if ((Get-FileHash -LiteralPath $dependency -Algorithm SHA256).Hash -cne $dependencyProof.Value) {
                        throw 'SSH library changed; code retained.'
                    }
                }
            }
            $result=& $helper -Action Uninstall
            if ($result.Status -cnotin 'Removed','NotOwned','NeedsReview','NeedsRestart') { throw 'Invalid SSH removal report.' }
        }
        Write-ExamLabMaintenanceJson (Join-Path $examLabReportsPath 'uninstall-ssh.json') $result
        if ($result.Status -cin 'NeedsReview','NeedsRestart') { throw 'SSH resources remain unresolved or require Windows restart and retry. See uninstall-ssh.json.' }
    } catch {
        if ($result.Status -cin 'NeedsReview','NeedsRestart') {
            Write-ExamLabMaintenanceJson (Join-Path $examLabReportsPath 'uninstall-ssh.json') $result
        } else {
            Write-ExamLabMaintenanceJson (Join-Path $examLabReportsPath 'uninstall-ssh.json') ([pscustomobject]@{Status='NeedsReview';Residuals=@($_.Exception.Message)})
        }
        throw
    }
    return $result
}

function Invoke-ExamLabPreRollbackCleanup {
    $null=Suspend-ExamLabPolling -ForLocalNormal
    # Windows changes are not file-rollback entries. Retain their trusted code until restored.
    $check=Get-ExamLabTaskCheck 'ExamLab-Local-normal'
    if ($check.Exists) {
        Assert-ExamLabTaskCheck $check -RequireOwnership
        $normal=Invoke-ExamLabSystemTask 'normal'
        if ($normal.OwnSourceNormal -ne $true -or $normal.Normal.SourceCleanupCompleted -ne $true -or
            $normal.Conflicts.Count -or $normal.Normal.Collection.Errors.Count -or
            ($normal.Normal.PSObject.Properties['AutoLogon'] -and $normal.Normal.AutoLogon -cnotin 'NotPending','Restored')) {
            throw 'Interrupted installation still requires verified local normal; trusted cleanup code retained.'
        }
    }
    Assert-ExamLabInactive
    $autoPath=Join-Path $examLabStatePath 'autologon-owned.json'
    if ((Test-Path -LiteralPath $autoPath) -and (Read-ExamLabProtectedJson $autoPath).Pause) {
        throw 'Interrupted installation automatic logon restoration is pending; trusted cleanup code retained.'
    }
    $sshResult=Invoke-ExamLabOwnedSshRemoval
    if ($sshResult.Status -ceq 'Removed' -and (Test-Path -LiteralPath (Join-Path $examLabStatePath 'recovery-ssh.json'))) {
        $sshState=Join-Path $examLabStatePath 'recovery-ssh.json'
        Assert-ExamLabProtectedPath $sshState
        Remove-Item -LiteralPath $sshState -Force
    }
    if (Test-Path -LiteralPath (Join-Path $examLabStatePath 'settings-owned.json')) {
        Invoke-ExamLabPreparationRestoreAsSystem | Out-Null
    }
    Remove-ExamLabOwnedSharedPCExemptions
    Remove-ExamLabOwnedRecoveryAccount
    if (Test-Path -LiteralPath $autoPath) {
        $restored=Read-ExamLabProtectedJson $autoPath
        Assert-ExamLabRestoredAutoLogonRecord $restored
        if ($restored.Schema -eq 2) {
            # Завершённый baseline должен читаться и кодом, который вернёт file rollback.
            $baseline=[pscustomobject][ordered]@{
                Schema=1;Sid=$restored.Sid;UserName=$restored.UserName;DomainName=$restored.DomainName
                Force=$restored.Force;Pause=$null;GuestName=$null
            }
            Write-ExamLabMaintenanceJson $autoPath $baseline
            Write-ExamLabMaintenanceJson (Join-Path $examLabReportsPath 'rollback-autologon-baseline.json') ([pscustomobject]@{
                Status='RestoredBaselinePreserved';Schema=1;WindowsValuesChanged=$false
            })
        }
    }
    return $sshResult
}

function Get-ExamLabOwnedArpCheck($Ownership) {
    $status='Absent';$reason=$null
    if (Test-Path -LiteralPath $examLabArpKey) {
        $status='Conflict'
        if (-not (Test-ExamLabOwnedResource $Ownership $examLabArpKey)) { $status='Unowned' }
        elseif (-not $Ownership.PSObject.Properties['ArpApplied'] -or -not $Ownership.PSObject.Properties['ArpBefore']) { $reason='Original/applied values were not recorded.' }
        else {
            $allowed=@('UninstallString','DisplayName','DisplayVersion','InstallLocation','NoModify','NoRepair','InstallAttemptId')
            $applied=$Ownership.ArpApplied
            $names=@($applied.PSObject.Properties.Name)
            if (-not $names.Count -or @($names | Where-Object {$_ -cnotin $allowed}).Count) { throw 'Invalid uninstall entry ownership values.' }
            $key=Get-Item -LiteralPath $examLabArpKey
            try {
                $current=@($key.GetValueNames())
                if ($key.SubKeyCount -or @($current | Where-Object {$_ -cnotin $names}).Count) { $reason='Unrecorded values or subkeys are present.' }
                else {
                    $matches=$true
                    foreach ($name in $names) {
                        $before=$Ownership.ArpBefore.PSObject.Properties[$name]
                        if (-not $before -or $before.Value.Present -isnot [bool] -or $before.Value.Present) {
                            $matches=$false; $reason='Original ARP value absence is not confirmed.'; break
                        }
                        $value=$applied.PSObject.Properties[$name].Value
                        $kind=if ($value -is [string]) {'String'} else {'DWord'}
                        if ($name -cnotin $current -or [string]$key.GetValueKind($name) -cne $kind -or $key.GetValue($name) -cne $value) {
                            $matches=$false; $reason='An applied value was changed or removed.'; break
                        }
                    }
                    if ($matches) {
                        try { Assert-ExamLabArp $Ownership; $status='Removable' }
                        catch {$reason='Uninstall entry access or identity changed.'}
                    }
                }
            } finally {$key.Dispose()}
        }
    }
    [pscustomobject]@{Status=$status;Reason=$reason}
}

function Remove-ExamLabOwnedArp($Ownership) {
    try {$check=Get-ExamLabOwnedArpCheck $Ownership}
    catch {$check=[pscustomobject]@{Status='Conflict';Reason=$_.Exception.Message}}
    Write-ExamLabMaintenanceJson (Join-Path $examLabReportsPath 'uninstall-arp.json') $check
    if ($check.Status -ceq 'Removable') { Remove-Item -LiteralPath $examLabArpKey -ErrorAction Stop; return $true }
    if ($check.Status -ceq 'Absent') {return $true}
    Write-Warning "Uninstall entry retained: $($check.Status). $($check.Reason)"
    return $false
}
