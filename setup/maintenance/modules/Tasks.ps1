# Защищённые задачи SYSTEM и управление опросом.
# Загружается в области видимости основной точки входа.

function Get-ExamLabTaskDefinition([string]$Name) {
    if ($Name -cnotin $examLabTaskNames) { throw "Unexpected task name: $Name." }
    $poll = $Name -ceq $examLabPollTask
    $arguments = if ($poll) {
        '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Action poll' -f (Join-Path $examLabCodePath 'exam-lab.ps1')
    } else {
        '-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f (Join-Path $examLabCodePath ('task-' + $Name.Substring('ExamLab-Local-'.Length) + '.ps1'))
    }
    $trigger = if ($poll) {
        [ordered]@{
            Type = 8; Enabled = $true; StartBoundary = ''; EndBoundary = ''; Delay = 'PT0S'
            ExecutionTimeLimit = 'P3D'; Interval = 'PT0S'; Duration = 'PT0S'; StopAtDurationEnd = $false
        }
    }
    [ordered]@{
        Actions = @([ordered]@{ Type = 0; Path = $examLabPowerShell; Arguments = $arguments; WorkingDirectory = '' })
        Principal = [ordered]@{ UserId = 'S-1-5-18'; GroupId = ''; LogonType = 5; RunLevel = 1 }
        Triggers = @($trigger | Where-Object { $null -ne $_ })
        Settings = [ordered]@{
            ExecutionTimeLimit = $(if ($poll) { 'PT0S' } else { 'PT10M' })
            MultipleInstances = 2; DisallowStartIfOnBatteries = $false; StopIfGoingOnBatteries = $false
            RestartCount = $(if ($poll) { 3 } else { 0 })
            RestartInterval = $(if ($poll) { 'PT1M' } else { 'PT0S' })
            AllowDemandStart = $true; AllowHardTerminate = $true; StartWhenAvailable = $false
            RunOnlyIfIdle = $false; RunOnlyIfNetworkAvailable = $false; WakeToRun = $false
            Hidden = $false; DeleteExpiredTaskAfter = 'PT0S'; Priority = 7
        }
        Dacl = $examLabTaskDacl
    }
}

function Get-ExamLabTaskFolder {
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $scheduler.GetFolder('\')
}

function Get-ExamLabRegisteredTask([string]$Name, $Folder = (Get-ExamLabTaskFolder)) {
    try { $Folder.GetTask($Name) }
    catch {
        $cause = $_.Exception
        while ($cause.InnerException) { $cause = $cause.InnerException }
        if ($cause.HResult -ne -2147024894) { throw } # HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)
    }
}

function ConvertTo-ExamLabTaskDuration([string]$Value, [string]$Default = 'PT0S') {
    if (-not $Value) { return $Default }
    [Xml.XmlConvert]::ToString([Xml.XmlConvert]::ToTimeSpan($Value))
}

function ConvertTo-ExamLabTaskDacl([string]$Value) {
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($Value)
    $rules = @(foreach ($ace in $descriptor.DiscretionaryAcl) {
        $bytes = [byte[]]::new($ace.BinaryLength)
        $ace.GetBinaryForm($bytes, 0)
        [Convert]::ToHexString($bytes)
    })
    [ordered]@{
        Protected = [bool]($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)
        CanonicalRules = @($rules | Sort-Object)
    }
}

function Compare-ExamLabTaskFields([string]$Field, $Expected, $Actual) {
    if ($Expected -is [Collections.IDictionary] -and $Actual -is [Collections.IDictionary]) {
        foreach ($key in $Expected.Keys) { Compare-ExamLabTaskFields "$Field.$key" $Expected[$key] $Actual[$key] }
    } elseif ($Expected -is [array] -and $Actual -is [array] -and $Expected.Count -eq $Actual.Count) {
        for ($index = 0; $index -lt $Expected.Count; $index++) {
            Compare-ExamLabTaskFields "$Field[$index]" $Expected[$index] $Actual[$index]
        }
    } elseif ($Field -eq 'Task.Actions[0].Path' -and $Expected -ieq $Actual) {
        return
    } elseif ($Expected -is [array] -or $Actual -is [array] -or $Expected -cne $Actual) {
        [pscustomobject]@{ Field = $Field; Expected = $Expected; Actual = $Actual }
    }
}

function Get-ExamLabTaskCheck([string[]]$Names = $examLabTaskNames) {
    $folder = Get-ExamLabTaskFolder
    $ownership = Read-ExamLabOwnership
    foreach ($name in $Names) {
        $expected = Get-ExamLabTaskDefinition $name
        $registered = Get-ExamLabRegisteredTask $name $folder
        $actual = $null
        $enabled = $false
        $state = $null
        $source = $null
        $owned = $false
        $differences = @()
        if ($registered) {
            $definition = $registered.Definition
            $principal = $definition.Principal
            $user = [string]$principal.UserId
            if ($user -and $user -notmatch '^S-\d') {
                try { $user = [Security.Principal.NTAccount]::new($user).Translate([Security.Principal.SecurityIdentifier]).Value }
                catch [Security.Principal.IdentityNotMappedException] { }
            }
            $settings = [ordered]@{}
            foreach ($key in $expected.Settings.Keys) {
                $value = $definition.Settings.$key
                $settings[$key] = if ($expected.Settings[$key] -is [string]) {
                    ConvertTo-ExamLabTaskDuration $value
                } else { $value }
            }
            $actual = [ordered]@{
                Actions = @(for ($index = 1; $index -le $definition.Actions.Count; $index++) {
                    $action = $definition.Actions.Item($index)
                    $fields = [ordered]@{ Type = [int]$action.Type }
                    if ($action.Type -eq 0) {
                        foreach ($key in 'Path', 'Arguments', 'WorkingDirectory') { $fields[$key] = [string]$action.$key }
                    }
                    $fields
                })
                Principal = [ordered]@{
                    UserId = $user; GroupId = [string]$principal.GroupId
                    LogonType = [int]$principal.LogonType; RunLevel = [int]$principal.RunLevel
                }
                Triggers = @(for ($index = 1; $index -le $definition.Triggers.Count; $index++) {
                    $trigger = $definition.Triggers.Item($index)
                    $fields = [ordered]@{
                        Type = [int]$trigger.Type; Enabled = [bool]$trigger.Enabled
                        StartBoundary = [string]$trigger.StartBoundary; EndBoundary = [string]$trigger.EndBoundary
                        ExecutionTimeLimit = ConvertTo-ExamLabTaskDuration $trigger.ExecutionTimeLimit 'P3D'
                        Interval = ConvertTo-ExamLabTaskDuration $trigger.Repetition.Interval
                        Duration = ConvertTo-ExamLabTaskDuration $trigger.Repetition.Duration
                        StopAtDurationEnd = [bool]$trigger.Repetition.StopAtDurationEnd
                    }
                    if ($trigger.Type -eq 8) { $fields.Delay = ConvertTo-ExamLabTaskDuration $trigger.Delay }
                    $fields
                })
                Settings = $settings
                Dacl = [string]$registered.GetSecurityDescriptor(4) # DACL_SECURITY_INFORMATION
            }
            $expectedDacl = ConvertTo-ExamLabTaskDacl $expected.Dacl
            $actualDacl = ConvertTo-ExamLabTaskDacl $actual.Dacl
            $differences = @(foreach ($section in 'Actions', 'Principal', 'Triggers', 'Settings') {
                Compare-ExamLabTaskFields "Task.$section" $expected[$section] $actual[$section]
            })
            if (@(Compare-ExamLabTaskFields 'Task.Dacl' $expectedDacl $actualDacl).Count) {
                $differences += [pscustomobject]@{ Field = 'Task.Dacl'; Expected = $expected.Dacl; Actual = $actual.Dacl }
            }
            $enabled = [bool]$registered.Enabled
            $state = [int]$registered.State
            $source = [string]$definition.RegistrationInfo.Source
            $proof = $ownership.TasksVerified.PSObject.Properties[$name]
            if ($proof -and (Test-ExamLabOwnedResource $ownership $name)) {
                $owned = ($proof.Value -is [string] -and $proof.Value -ceq $source) -or
                    ($proof.Value -is [bool] -and $proof.Value -and -not $source)
            }
        }
        [pscustomobject]@{
            Name = $name; Exists = [bool]$registered; Owned = $owned; Enabled = $enabled; State = $state
            Source = $source; Expected = $expected; Actual = $actual; Differences = $differences
        }
    }
}

function Assert-ExamLabTaskCheck($Check, [switch]$RequireOwnership) {
    if ($Check.Differences.Count) {
        throw "Scheduled task $($Check.Name) differs in $($Check.Differences.Field -join ', ')."
    }
    if ($Check.Exists -and $RequireOwnership -and -not $Check.Owned) {
        throw "Scheduled task $($Check.Name) has unconfirmed ownership."
    }
}

function Get-ExamLabTask([string]$Name, [switch]$RequireOwnership) {
    $check = Get-ExamLabTaskCheck $Name
    Assert-ExamLabTaskCheck $check -RequireOwnership:$RequireOwnership
    if ($check.Exists) { Get-ScheduledTask -TaskName $Name -TaskPath '\' }
}

function New-ExamLabScheduledTask([string]$Name, [string]$Source) {
    $expected = Get-ExamLabTaskDefinition $Name
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $definition = $scheduler.NewTask(0)
    $definition.RegistrationInfo.Source = $Source
    $definition.RegistrationInfo.Description = 'ExamLab'
    foreach ($key in 'UserId', 'LogonType', 'RunLevel') { $definition.Principal.$key = $expected.Principal[$key] }
    foreach ($item in $expected.Actions) {
        $action = $definition.Actions.Create($item.Type)
        foreach ($key in 'Path', 'Arguments', 'WorkingDirectory') { $action.$key = $item[$key] }
    }
    foreach ($item in $expected.Triggers) {
        $trigger = $definition.Triggers.Create($item.Type)
        $trigger.Enabled = $item.Enabled
        # Empty boundaries, zero delay/repetition and the default execution limit are the scheduler defaults.
    }
    foreach ($key in $expected.Settings.Keys) {
        if ($key -eq 'DeleteExpiredTaskAfter' -or ($key -eq 'RestartInterval' -and -not $expected.Settings.RestartCount)) { continue }
        $definition.Settings.$key = $expected.Settings[$key]
    }
    $definition.Settings.Enabled = $false
    # TASK_CREATE | TASK_DONT_ADD_PRINCIPAL_ACE. Existing tasks are never overwritten here.
    $null = $scheduler.GetFolder('\').RegisterTaskDefinition($Name, $definition, 0x12,
        $expected.Principal.UserId, $null, $expected.Principal.LogonType, $expected.Dacl)
}

function Suspend-ExamLabPolling([switch]$ForLocalNormal) {
    $operation = $null
    try {
        if (Test-Path -LiteralPath $examLabStatePath) {
            Assert-ExamLabProtectedPath $examLabStatePath
            $path = Join-Path $examLabStatePath 'operation.lock'
            if (Test-Path -LiteralPath $path) { Assert-ExamLabProtectedPath $path }
            $operation = [IO.File]::Open($path, 'OpenOrCreate', 'ReadWrite', 'None')
        }
        if (-not $ForLocalNormal) { Assert-ExamLabInactive }
        $check = Get-ExamLabTaskCheck $examLabPollTask
        Assert-ExamLabTaskCheck $check -RequireOwnership
        $task = if ($check.Exists) { Get-ScheduledTask -TaskName $examLabPollTask -TaskPath '\' }
        if (-not $task) { return $false }
        $wasEnabled = $task.State -ne 'Disabled'
        try {
            if ($wasEnabled) {
                if (-not $ForLocalNormal) { Save-ExamLabTaskEnabledChange $check }
                Disable-ScheduledTask -InputObject $task | Out-Null
            }
            $scheduler = New-Object -ComObject Schedule.Service
            $scheduler.Connect()
            $registered = $scheduler.GetFolder('\').GetTask($examLabPollTask)
            if ($registered.GetInstances(0).Count -gt 0) { Stop-ScheduledTask -InputObject $task }
            $timer = [Diagnostics.Stopwatch]::StartNew()
            while ($registered.GetInstances(0).Count -gt 0) {
                if ($timer.Elapsed.TotalSeconds -ge 5) { throw 'The poll task could not be stopped.' }
                Start-Sleep -Milliseconds 100
            }
            return $wasEnabled
        } catch {
            $failure = $_
            if ($wasEnabled -and -not $ForLocalNormal) {
                try { Enable-ScheduledTask -InputObject $task | Out-Null }
                catch { Write-Warning "Could not restore the enabled poll task: $_" }
            }
            throw $failure
        }
    } finally { if ($operation) { $operation.Dispose() } }
}

function Start-ExamLabPolling {
    $task = Get-ExamLabTask $examLabPollTask -RequireOwnership
    if (-not $task) { throw 'The ExamLab poll task is missing.' }
    if ($task.State -eq 'Disabled') { $task = Enable-ScheduledTask -InputObject $task }
    if ($task.State -ne 'Running') { Start-ScheduledTask -InputObject $task }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        if ((Get-ExamLabTask $examLabPollTask).State -eq 'Running') { return }
        Start-Sleep -Milliseconds 250
    } while ($timer.Elapsed.TotalSeconds -lt 10)
    throw 'The ExamLab poll task did not start.'
}

function Invoke-ExamLabSystemTask([string]$Action, [int]$TimeoutSeconds = 120) {
    $taskName = 'ExamLab-Local-' + $Action
    $task = Get-ExamLabTask $taskName -RequireOwnership
    if (-not $task -or $task.State -ne 'Ready') { throw "$taskName is not ready." }
    $folder = Get-ExamLabTaskFolder
    $registered = Get-ExamLabRegisteredTask $taskName $folder
    if (-not $registered) { throw "$taskName is not registered." }
    $reportPath = Join-Path $examLabStatePath ($Action + '.log')
    $previousReport = [IO.File]::GetLastWriteTimeUtc($reportPath)
    # При повторном запуске CIM может вернуть метаданные предыдущего вызова.
    $previousRun = $registered.LastRunTime
    if ($previousRun -ge (Get-Date).AddSeconds(-1)) { Start-Sleep -Seconds 2 }
    Write-Host "Starting $taskName as SYSTEM. Waiting up to $TimeoutSeconds seconds."
    Start-ScheduledTask -InputObject $task
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $nextNotice = 30
    do {
        Start-Sleep -Milliseconds 500
        $task = Get-ExamLabTask $taskName
        $registered = Get-ExamLabRegisteredTask $taskName $folder
        if ($task.State -eq 'Ready' -and $registered.LastRunTime -gt $previousRun -and $registered.LastTaskResult -ne 0x41301) {
            if ($registered.LastTaskResult -ne 0) { throw "$taskName failed with result $($registered.LastTaskResult). See $reportPath." }
            if ([IO.File]::GetLastWriteTimeUtc($reportPath) -gt $previousReport) {
                return (Read-ExamLabProtectedJson $reportPath)
            }
        }
        if ($timer.Elapsed.TotalSeconds -ge $nextNotice) {
            Write-Host "Waiting for $taskName ($([int]$timer.Elapsed.TotalSeconds) s, state $($task.State))."
            $nextNotice += 30
        }
    } while ($timer.Elapsed.TotalSeconds -lt $TimeoutSeconds)
    throw "Timed out waiting for $taskName. See $reportPath."
}
