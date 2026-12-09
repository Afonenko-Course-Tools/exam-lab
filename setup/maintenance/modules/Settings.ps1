# Учёт и снятие собственных настроек Windows, без восстановления чужих политик.
# Загружается в области видимости основной точки входа.

# Только отдельные параметры, реально изменяемые подготовкой ExamLab.
function Assert-ExamLabSettingId([string]$Id) {
    if ($Id -cnotin @('SharedPC.EnableSharedPCMode','SharedPC.EnableAccountManager',
        'SharedPC.AccountModel','SharedPC.DeletionPolicy','SharedPC.SetEduPolicies',
        'SharedPC.SetPowerPolicies','SharedPC.RestrictLocalStorage',
        'Audit.UserAccountManagement','SignIn.DontDisplayLastUserName','SignIn.LocalPolicy')) {
        throw "Unknown ExamLab setting: $Id."
    }
}

function Test-ExamLabSettingValue($Left, $Right) {
    if ($Left.Present -isnot [bool] -or $Right.Present -isnot [bool]) { throw 'Invalid setting presence.' }
    return ($Left.Present -eq $Right.Present -and
        (-not $Left.Present -or (ConvertTo-Json -InputObject $Left.Value -Compress -Depth 8) -ceq
            (ConvertTo-Json -InputObject $Right.Value -Compress -Depth 8)))
}

function Read-ExamLabSettingChanges {
    $path = Join-Path $examLabStatePath 'settings-owned.json'
    if (Test-Path -LiteralPath $path) {
        $record = Read-ExamLabProtectedJson $path
        if ($record.Schema -ne 1 -or $record.Values -isnot [pscustomobject]) { throw 'Invalid settings ownership.' }
        foreach ($entry in $record.Values.PSObject.Properties) {
            Assert-ExamLabSettingId $entry.Name
            $null = Test-ExamLabSettingValue $entry.Value.Before $entry.Value.Applied
        }
        return $record
    }
    [pscustomobject]@{Schema=1; Values=[pscustomobject]@{}}
}

function Save-ExamLabSettingChange([string]$Id, $Before, $Applied) {
    Assert-ExamLabSettingId $Id
    $null = Test-ExamLabSettingValue $Before $Applied
    $record = Read-ExamLabSettingChanges
    $existing = $record.Values.PSObject.Properties[$Id]
    if ($existing) {
        if (-not (Test-ExamLabSettingValue $existing.Value.Applied $Applied)) {
            throw "ExamLab applied value changed for $Id."
        }
        if (-not (Test-ExamLabSettingValue $Before $existing.Value.Applied) -and
            -not (Test-ExamLabSettingValue $Before $existing.Value.Before)) {
            throw "Third-party change to $Id; preparation stopped."
        }
        return
    }
    Add-Member -InputObject $record.Values -NotePropertyName $Id -NotePropertyValue ([pscustomobject]@{Before=$Before; Applied=$Applied})
    Write-ExamLabMaintenanceJson (Join-Path $examLabStatePath 'settings-owned.json') $record
}

function Undo-ExamLabSettingChange([string]$Id, $Current, [scriptblock]$Restore) {
    Assert-ExamLabSettingId $Id
    $record = Read-ExamLabSettingChanges
    $entry = $record.Values.PSObject.Properties[$Id]
    $status = 'Unowned'
    if ($entry) {
        if (Test-ExamLabSettingValue $Current $entry.Value.Before) { $status='AlreadyRestored' }
        elseif (Test-ExamLabSettingValue $Current $entry.Value.Applied) {
            & $Restore $entry.Value.Before | Out-Null
            $status='Restored'
        } else { $status='Conflict'; Write-Warning "Retaining third-party change to $Id." }
    }
    [pscustomobject]@{Id=$Id; Status=$status}
}

function Get-ExamLabOwnedAuditSetting {
    if (-not ('ExamLabGuestAuditQuery' -as [type])) {
        Add-Type -TypeDefinition ([IO.File]::ReadAllText((Join-Path $PSScriptRoot '../../shared/native/ExamLabGuestAuditQuery.cs')))
    }
    [ExamLabGuestAuditQuery]::Read([Guid]'{0cce9235-69ae-11d9-bed3-505054503030}')
}

function Get-ExamLabOwnedSignInSource([string]$LgpoPath, [string]$PolicyPath, [string]$Key, [string]$Name) {
    if (-not (Test-Path -LiteralPath $PolicyPath -ErrorAction Stop)) { return 'NotConfigured' }
    Assert-ExamLabProtectedPath $PolicyPath -Readable
    $PSNativeCommandUseErrorActionPreference = $false
    $output = & $LgpoPath /parse /q /m $PolicyPath 2>&1
    if ($LASTEXITCODE -ne 0) { throw "LGPO could not read machine Registry.pol (exit code $LASTEXITCODE)." }
    $entry = '(?im)^Computer[ \t]*\r?\n{0}\r?\n{1}\r?\n([^\r\n]+)' -f [regex]::Escape($Key), [regex]::Escape($Name)
    $entries = [regex]::Matches(($output -join "`n"), $entry)
    if (-not $entries.Count) { return 'NotConfigured' }
    if ($entries.Count -ne 1) { return 'Unexpected' }
    switch ($entries[0].Groups[1].Value.Trim()) {
        'DWORD:0' { 'Shown' }
        'DWORD:1' { 'Hidden' }
        default { 'Unexpected' }
    }
}

function Restore-ExamLabPreparationSettings {
    $settings = Read-ExamLabSettingChanges
    $records = foreach ($entry in $settings.Values.PSObject.Properties) {
        $id = $entry.Name
        try {
            if ($id.StartsWith('SharedPC.')) {
                # WMI Bridge доступен SYSTEM. Не заменяем неизвестное значение догадкой.
                $name = $id.Substring(9)
                $instance = @(Get-CimInstance -Namespace 'root\cimv2\mdm\dmmap' -ClassName MDM_SharedPC -ErrorAction Stop)
                if ($instance.Count -ne 1) { throw 'Shared PC must be restored by SYSTEM; current value is unavailable.' }
                $value = $instance[0].$name
                Undo-ExamLabSettingChange $id ([pscustomobject]@{Present=($null -ne $value);Value=$value}) {
                    param($before)
                    $instance[0] | Set-CimInstance -Property @{$name=$before.Value} -ErrorAction Stop | Out-Null
                    $verified = Get-CimInstance -Namespace 'root\cimv2\mdm\dmmap' -ClassName MDM_SharedPC -ErrorAction Stop
                    if (-not (Test-ExamLabSettingValue ([pscustomobject]@{Present=($null -ne $verified.$name);Value=$verified.$name}) $before)) {
                        throw "Shared PC restore readback failed for $name."
                    }
                }
            } elseif ($id -ceq 'Audit.UserAccountManagement') {
                $value = [int](Get-ExamLabOwnedAuditSetting)
                Undo-ExamLabSettingChange $id ([pscustomobject]@{Present=$true; Value=$value}) {
                    param($before)
                    $success = if ([int]$before.Value -band 1) { 'enable' } else { 'disable' }
                    $failure = if ([int]$before.Value -band 2) { 'enable' } else { 'disable' }
                    & (Join-Path ([Environment]::GetFolderPath('System')) 'auditpol.exe') /set `
                        '/subcategory:{0cce9235-69ae-11d9-bed3-505054503030}' "/success:$success" "/failure:$failure" | Out-Null
                    if ($LASTEXITCODE -ne 0 -or [int](Get-ExamLabOwnedAuditSetting) -ne [int]$before.Value) { throw 'Audit restore failed.' }
                }
            } elseif ($id -ceq 'SignIn.LocalPolicy') {
                # LGPO также меняет effective registry value. Проверяем его до записи источника.
                $effectiveEntry = $settings.Values.PSObject.Properties['SignIn.DontDisplayLastUserName']
                if ($effectiveEntry) {
                    $effectiveKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System')
                    try {
                        $effectiveName = 'DontDisplayLastUserName'
                        $effectivePresent = $effectiveName -in $effectiveKey.GetValueNames()
                        if ($effectivePresent -and $effectiveKey.GetValueKind($effectiveName) -ne 'DWord') { throw 'Sign-in registry type changed; policy source retained.' }
                        $effectiveCurrent = [pscustomobject]@{Present=$effectivePresent;Value=$effectiveKey.GetValue($effectiveName)}
                        if (-not (Test-ExamLabSettingValue $effectiveCurrent $effectiveEntry.Value.Applied) -and
                            -not (Test-ExamLabSettingValue $effectiveCurrent $effectiveEntry.Value.Before)) {
                            throw 'Sign-in effective value changed; policy source retained.'
                        }
                    } finally { $effectiveKey.Dispose() }
                }
                $lgpo = Join-Path $examLabCodePath 'LGPO.exe'
                Assert-ExamLabProtectedPath $lgpo -Readable
                if ((Get-FileHash -LiteralPath $lgpo -Algorithm SHA256).Hash -cne '0C97F29543418B30340C4FF5D930D31E6196DD59C2CC74B6B890FA7B90C910C7') { throw 'LGPO hash mismatch.' }
                $pol = Join-Path ([Environment]::GetFolderPath('System')) 'GroupPolicy\Machine\Registry.pol'
                $key = 'Software\Microsoft\Windows\CurrentVersion\Policies\System'
                $source = Get-ExamLabOwnedSignInSource $lgpo $pol $key 'DontDisplayLastUserName'
                if ($source -cnotin 'Hidden','Shown','NotConfigured') { throw 'Unknown sign-in local policy.' }
                $value = if ($source -ceq 'Hidden') { 1 } else { 0 }
                Undo-ExamLabSettingChange $id ([pscustomobject]@{Present=($source -cne 'NotConfigured');Value=$value}) {
                    param($before)
                    $text = Join-Path $examLabStatePath 'restore-sign-in.txt'
                    try {
                        $directive = if ($before.Present) { 'DWORD:' + $before.Value } else { 'DELETE' }
                        [IO.File]::WriteAllLines($text,[string[]]@('Computer',$key,'DontDisplayLastUserName',$directive),[Text.Encoding]::Unicode)
                        & $lgpo /t $text | Out-Null
                        if ($LASTEXITCODE -ne 0) { throw 'LGPO restore failed.' }
                        $expected = if (-not $before.Present) { 'NotConfigured' } elseif ($before.Value -eq 1) { 'Hidden' } else { 'Shown' }
                        if ((Get-ExamLabOwnedSignInSource $lgpo $pol $key 'DontDisplayLastUserName') -cne $expected) { throw 'LGPO restore readback failed.' }
                    } finally { if (Test-Path -LiteralPath $text) { Remove-Item -LiteralPath $text -Force } }
                }
            } elseif ($id -ceq 'SignIn.DontDisplayLastUserName') {
                $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System',$true)
                try {
                    $name = 'DontDisplayLastUserName'
                    $present = $name -in $key.GetValueNames()
                    if ($present -and $key.GetValueKind($name) -ne 'DWord') { throw 'Sign-in registry value type changed.' }
                    $value = $key.GetValue($name)
                    Undo-ExamLabSettingChange $id ([pscustomobject]@{Present=$present;Value=$value}) {
                        param($before)
                        if ($before.Present) { $key.SetValue($name,[int]$before.Value,'DWord') }
                        else { $key.DeleteValue($name,$false) }
                    }
                } finally { $key.Dispose() }
            }
        } catch { [pscustomobject]@{Id=$id;Status='Error';Error=$_.Exception.Message} }
    }
    Write-ExamLabMaintenanceJson (Join-Path $examLabReportsPath 'uninstall-settings.json') @($records)
    if (@($records | Where-Object Status -in 'Conflict','Error').Count) {
        throw 'Preparation settings remain unresolved. See uninstall-settings.json; local ownership records retained.'
    }
    $journalPath = Join-Path $examLabStatePath 'settings-owned.json'
    if (Test-Path -LiteralPath $journalPath) { Assert-ExamLabProtectedPath $journalPath; Remove-Item -LiteralPath $journalPath -Force }
    return @($records)
}

function Invoke-ExamLabPreparationRestoreAsSystem {
    Clear-ExamLabPendingSettingsRestore
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ceq 'S-1-5-18') {
        return Restore-ExamLabPreparationSettings
    }
    $id = [Guid]::NewGuid().ToString('N')
    $taskName = 'ExamLab-UninstallSettings-' + $id
    $scriptPath = Join-Path $examLabStatePath ($taskName + '.ps1')
    $resultPath = Join-Path $examLabStatePath ($taskName + '.json')
    Assert-ExamLabProtectedPath $examLabStatePath
    $quote = { param($value) "'" + $value.Replace("'","''") + "'" }
    $body = '$ErrorActionPreference=''Stop''; try {' + "`n" +
        '. ' + (& $quote (Join-Path $examLabCodePath 'ExamLab.LocalAccounts.ps1')) + "`n" +
        '. ' + (& $quote (Join-Path $examLabCodePath 'ExamLabMaintenance.Core.ps1')) + "`n" +
        'Restore-ExamLabPreparationSettings | Out-Null' + "`n" +
        'Write-ExamLabMaintenanceJson ' + (& $quote $resultPath) + ' ([pscustomobject]@{Success=$true})' + "`n" +
        '} catch { Write-ExamLabMaintenanceJson ' + (& $quote $resultPath) + ' ([pscustomobject]@{Success=$false;Error=$_.Exception.Message}); exit 1 }'
    $scriptHash = $null
    try {
        if (Test-Path -LiteralPath $scriptPath) { throw 'Unexpected restore script collision.' }
        [IO.File]::WriteAllText($scriptPath,$body,[Text.UTF8Encoding]::new($true))
        Assert-ExamLabProtectedPath $scriptPath
        $scriptHash=(Get-FileHash -LiteralPath $scriptPath -Algorithm SHA256).Hash
        $action = New-ScheduledTaskAction -Execute $examLabPowerShell -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $scriptPath + '"')
        Write-ExamLabMaintenanceJson (Join-Path $examLabStatePath 'uninstall-restore-pending.json') ([pscustomobject]@{
            TaskName=$taskName;ScriptPath=$scriptPath;ResultPath=$resultPath;Execute=$examLabPowerShell
            Arguments=$action.Arguments;Description=('ExamLab owned settings restoration ' + $id)
            Hash=$scriptHash
        })
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
        $null = Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings -Description ('ExamLab owned settings restoration ' + $id) -ErrorAction Stop
        Start-ScheduledTask -TaskName $taskName -ErrorAction Stop
        $timer = [Diagnostics.Stopwatch]::StartNew()
        do {
            Start-Sleep -Milliseconds 250
            if (Test-Path -LiteralPath $resultPath) {
                $result = Read-ExamLabProtectedJson $resultPath
                if (-not $result.Success) { throw "SYSTEM settings restore failed: $($result.Error)" }
                return
            }
        } while ($timer.Elapsed.TotalSeconds -lt 310)
        throw 'SYSTEM settings restore timed out; inspect uninstall-settings.json.'
    } finally {
        $pendingPath=Join-Path $examLabStatePath 'uninstall-restore-pending.json'
        if (Test-Path -LiteralPath $pendingPath) {
            # Общий путь проверяет hash script, SYSTEM principal и точное действие.
            Clear-ExamLabPendingSettingsRestore -TimeoutSeconds 5
        } elseif (Test-Path -LiteralPath $scriptPath) {
            Assert-ExamLabProtectedPath $scriptPath
            if ($scriptHash -and (Get-FileHash -LiteralPath $scriptPath -Algorithm SHA256).Hash -ceq $scriptHash) {
                Remove-Item -LiteralPath $scriptPath -Force
            } else { throw 'Temporary restore script changed before journaling; retained.' }
        }
    }
}

function Save-ExamLabSharedPCExemption([string]$Sid, [bool]$Present) {
    if ($Sid -cnotmatch '\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z') { throw 'Invalid exemption SID.' }
    $path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\SharedPC\Exemptions\' + $Sid
    $ownership = Read-ExamLabOwnership
    Register-ExamLabResource $ownership $path $Present
}

function Remove-ExamLabOwnedSharedPCExemptions {
    $ownership = Read-ExamLabOwnership
    $prefix = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\SharedPC\Exemptions\'
    $records = foreach ($entry in $ownership.Resources.PSObject.Properties) {
        if (-not $entry.Name.StartsWith($prefix,[StringComparison]::Ordinal)) { continue }
        $sid = $entry.Name.Substring($prefix.Length)
        if ($sid -cnotmatch '\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z') { throw 'Invalid owned exemption SID.' }
        $status='Reused'
        if ($entry.Value -ceq 'Created') {
            $status='Absent'
            if (Test-Path -LiteralPath $entry.Name) {
                $key = Get-Item -LiteralPath $entry.Name
                try {
                    if ($key.GetValueNames().Count -or $key.GetSubKeyNames().Count) { $status='Conflict' }
                    else { $status='Removed' }
                } finally { $key.Dispose() }
                if ($status -ceq 'Removed') { Remove-Item -LiteralPath $entry.Name -ErrorAction Stop }
            }
        }
        [pscustomobject]@{Path=$entry.Name;Status=$status}
    }
    Write-ExamLabMaintenanceJson (Join-Path $examLabReportsPath 'uninstall-exemptions.json') @($records)
    if (@($records | Where-Object Status -ceq 'Conflict').Count) { throw 'Shared PC exemptions contain third-party values; retained. See uninstall-exemptions.json.' }
}
