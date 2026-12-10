# Адресная очистка подтверждённых ресурсов предыдущей установки.
# Загружается в области видимости основной точки входа.

function Remove-ExamLabOwnedTree($Ownership, [string]$Path, [switch]$RetainMaintenance) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $tree = $Ownership.Trees.PSObject.Properties[$Path]
    if (-not (Test-ExamLabOwnedResource $Ownership $Path) -or -not $tree) {
        Write-Warning "Retaining $Path because ownership is unconfirmed."
        return
    }
    $items = @(Get-ExamLabProtectedTreeItems $Path | Sort-Object FullName -Descending)
    foreach ($item in $items) {
        $relative = $item.FullName.Substring($Path.Length + 1).Replace('\', '/')
        if ($RetainMaintenance -and ($relative.StartsWith('maintenance/') -or
            $relative.StartsWith('accounts/native/') -or $relative -ceq 'shared/native/ExamLabGuestAuditQuery.cs')) { continue }
        if ($RetainMaintenance -and $item -is [IO.FileInfo] -and $item.DirectoryName -ieq $Path -and
            $item.Name -in @('ExamLabMaintenance.ps1', 'ExamLabMaintenance.Core.ps1', 'ExamLab.LocalAccounts.ps1')) { continue }
        $record = $tree.Value.PSObject.Properties[$item.FullName.Substring($Path.Length + 1)]
        if (-not $record) {
            Write-Warning "Retaining unrecorded resource $($item.FullName)."
            continue
        }
        if ($item.PSIsContainer) {
            if ($record.Value -ceq 'Directory' -and -not @(Get-ChildItem -LiteralPath $item.FullName -Force).Count) {
                [IO.Directory]::Delete($item.FullName)
            }
        } elseif ((Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash -ceq $record.Value) {
            Remove-Item -LiteralPath $item.FullName -Force
        } else { Write-Warning "Retaining changed file $($item.FullName)." }
    }
    if (-not @(Get-ChildItem -LiteralPath $Path -Force).Count) { [IO.Directory]::Delete($Path) }
}

function Remove-ExamLabOwnedAlertRegistration($Ownership) {
    $alertKey = 'HKLM:\SOFTWARE\ExamLabAlertPilot'
    $sourceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\ExamLab-Alert'
    foreach ($resource in @($alertKey, 'ExamLab-Alert event source')) {
        $path = if ($resource -eq $alertKey) { $alertKey } else { $sourceKey }
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $mutable = if ($resource -eq $alertKey) { @('Status') } else { @() }
        $record = $ownership.Trees.PSObject.Properties[$resource]
        if ((Test-ExamLabOwnedResource $ownership $resource) -and $record -and
            (Get-ExamLabRegistryFingerprint $path $mutable) -ceq $record.Value) {
            if ($resource -eq $alertKey) { Remove-Item -LiteralPath $alertKey }
            else {
                Add-Type -AssemblyName System.Diagnostics.EventLog
                [Diagnostics.EventLog]::DeleteEventSource('ExamLab-Alert')
            }
        } else { Write-Warning "Retaining changed or reused registration $path." }
    }
}

function Remove-ExamLabWazuhInstallation {
    $marker = 'HKLM:\SOFTWARE\ExamLabWazuhPilot'
    if (-not (Test-Path -LiteralPath $marker)) { return }
    $folder = Join-Path $examLabProgramFiles 'ExamLabWazuh'
    $runner = Join-Path $folder 'Install-ExamLabWazuh.ps1'
    Assert-ExamLabProtectedPath $folder -Readable
    Assert-ExamLabProtectedPath $runner -Readable
    $hash = Get-ItemPropertyValue -LiteralPath $marker -Name 'SourceSha256'
    if ((Get-FileHash -LiteralPath $runner -Algorithm SHA256).Hash -cne $hash) {
        throw 'The installed Wazuh runner differs from its ownership record.'
    }
    $PSNativeCommandUseErrorActionPreference = $false
    & $examLabPowerShell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $runner -Action Uninstall | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Local Wazuh removal failed with exit code $LASTEXITCODE." }
    [pscustomobject]@{ Target = 'Wazuh agent'; Status = 'Removed' }
}

function Invoke-ExamLabConfirmedCleanup([string]$Release) {
    Assert-ExamLabInactive
    $ownership = Read-ExamLabOwnership
    $stale = @(Get-ExamLabTaskCheck | Where-Object {
        $_.Exists -and ($ownership.Version -cne $Release -or $_.Differences.Count)
    })
    foreach ($check in $stale) {
        if (-not $check.Owned -or @($check.Differences | Where-Object Field -eq 'Task.Dacl').Count) {
            throw "Ownership of obsolete task $($check.Name) could not be verified. See the task details in the diagnostic archive."
        }
    }
    $operation = $null
    $poll = $null
    $pollWasEnabled = $false
    $pollRemoved = $false
    try {
        if (Test-Path -LiteralPath $examLabStatePath) {
            Assert-ExamLabProtectedPath $examLabStatePath
            $lockPath = Join-Path $examLabStatePath 'operation.lock'
            if (Test-Path -LiteralPath $lockPath) { Assert-ExamLabProtectedPath $lockPath }
            $operation = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None')
        }
        Assert-ExamLabInactive
        $folder = Get-ExamLabTaskFolder
        $tasks = @(foreach ($candidate in $stale) {
            $check = Get-ExamLabTaskCheck $candidate.Name
            if (-not $check.Exists -or -not $check.Owned -or $check.Source -cne $candidate.Source -or
                @($check.Differences | Where-Object Field -eq 'Task.Dacl').Count) {
                throw "The scheduled task changed during cleanup: $($candidate.Name)."
            }
            $task = Get-ExamLabRegisteredTask $check.Name $folder
            if (-not $task) { throw "The scheduled task disappeared during cleanup: $($check.Name)." }
            if ($check.Name -eq $examLabPollTask) { $poll = $task }
            elseif ($task.GetInstances(0).Count) { throw "Wait for the running ExamLab task $($check.Name) before cleaning." }
            [pscustomobject]@{ Name=$check.Name; Task=$task }
        })
        if ($poll) {
            $pollWasEnabled = $poll.Enabled
            $poll.Enabled = $false
            if ($poll.GetInstances(0).Count) { $poll.Stop(0) }
            $timer = [Diagnostics.Stopwatch]::StartNew()
            while ($poll.GetInstances(0).Count) {
                if ($timer.Elapsed.TotalSeconds -ge 5) { throw 'The obsolete poll task could not be stopped.' }
                Start-Sleep -Milliseconds 100
            }
        }
        Assert-ExamLabInactive
        foreach ($entry in $tasks) {
            if ($entry.Task.GetInstances(0).Count) { throw "Wait for the running ExamLab task $($entry.Name) before cleaning." }
            $folder.DeleteTask($entry.Name, 0)
            if ($entry.Name -eq $examLabPollTask) { $pollRemoved = $true }
            $ownership.TasksVerified.PSObject.Properties.Remove($entry.Name)
            Save-ExamLabOwnership $ownership
            [pscustomobject]@{ Target=$entry.Name; Status='Removed' }
        }
        if (-not $ownership.Version) {
            Remove-ExamLabWazuhInstallation
            Remove-ExamLabOwnedAlertRegistration $ownership
            foreach ($name in 'ExamLabAlert', 'ExamLabBrowser', 'ExamLabIdea', 'ExamLabGradleCache') {
                Remove-ExamLabOwnedTree $ownership (Join-Path $examLabProgramFiles $name)
            }
            [pscustomobject]@{ Target='Shared PC'; Status='ReviewRequired'; Reason='Check permanent Windows configuration and existing enrollment separately.' }
        }
    } finally {
        if ($pollWasEnabled -and -not $pollRemoved) {
            try { $poll.Enabled = $true }
            catch { Write-Warning "Could not restore the enabled poll task: $_" }
        }
        if ($operation) { $operation.Dispose() }
    }
}
