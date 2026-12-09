# Shared by the trusted bootstrap and the installed local maintenance entry point.
$examLabProgramFiles = [Environment]::GetFolderPath('ProgramFiles')
$examLabCodePath = Join-Path $examLabProgramFiles 'ExamLab'
$examLabStatePath = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ExamLab'
$examLabReportsPath = Join-Path $examLabProgramFiles 'ExamLabSetupReports'
$examLabFinalReport = Join-Path $examLabReportsPath 'install-final.json'
$examLabOwnershipPath = Join-Path $examLabReportsPath 'ownership.json'
$examLabInstallChangesPath = Join-Path $examLabReportsPath 'installation-pending.json'
$examLabPowerShell = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PowerShell\7\pwsh.exe'
$examLabPollTask = 'ExamLab-Controller-Poll'
$examLabTaskNames = @('ExamLab-Local-prepare', 'ExamLab-Local-check', 'ExamLab-Local-exam', 'ExamLab-Local-normal', $examLabPollTask)
$examLabArpKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ExamLab'
$examLabTaskDacl = 'D:P(A;;FA;;;SY)(A;;FA;;;BA)'
# BEGIN EXAMLAB BOOTSTRAP PRIVATE PATHS
$script:examLabTrustedSids = $null

function Get-ExamLabTrustedSids {
    if (-not $script:examLabTrustedSids) {
        $options = @{ IncludeBuiltIn = $true }
        # The Desktop bootstrap sets $work to its private attempt directory before calling this.
        if ($PSVersionTable.PSEdition -eq 'Desktop') { $options.CompilerTempPath = $work }
        $script:examLabTrustedSids = @(Get-ExamLabAdministratorSids @options)
    }
    $script:examLabTrustedSids
}

function Assert-ExamLabProtectedPath([string]$Path, [switch]$Readable) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point: $Path." }
    $admins = Get-ExamLabTrustedSids
    $acl = Get-Acl -LiteralPath $Path
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $admins) {
        throw "Unexpected owner: $Path."
    }
    $writes = [Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor
        [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [Security.AccessControl.FileSystemRights]::TakeOwnership
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -in $admins) { continue }
        if ($rule.IdentityReference.Value -eq 'S-1-3-0' -and
            ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
        if ($Readable -and $rule.IsInherited -and
            $rule.IdentityReference.Value -eq 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') { continue }
        if (-not $Readable -or ($rule.FileSystemRights -band $writes)) { throw "Unsafe access: $Path." }
    }
}

function New-ExamLabPrivateDirectory([string]$Path) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($value in 'S-1-5-18', 'S-1-5-32-544') {
        $sid = [Security.Principal.SecurityIdentifier]::new($value)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    }
    if ($PSVersionTable.PSEdition -eq 'Desktop') { [void][IO.Directory]::CreateDirectory($Path, $acl) }
    else { [void][IO.FileSystemAclExtensions]::CreateDirectory($acl, $Path) }
}
# END EXAMLAB BOOTSTRAP PRIVATE PATHS

function Write-ExamLabMaintenanceJson([string]$Path, $Value, [switch]$InstallChange) {
    $track = $InstallChange -and (Test-Path -LiteralPath $examLabInstallChangesPath)
    $temporary = $Path + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
    if ($track) { Save-ExamLabInstallTemporaryFile $temporary $false }
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes(($Value | ConvertTo-Json -Depth 10 -Compress))
        $stream = [IO.File]::Open($temporary, 'CreateNew', 'Write', 'None')
        try {
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
        if ($track) {
            Set-ExamLabInstallFile $temporary $Path
        } elseif ([IO.File]::Exists($Path)) { [IO.File]::Replace($temporary, $Path, [NullString]::Value) }
        else { [IO.File]::Move($temporary, $Path) }
    } finally { [IO.File]::Delete($temporary) }
}

function Read-ExamLabProtectedJson([string]$Path) {
    Assert-ExamLabProtectedPath $Path
    $stream = [IO.File]::Open($Path, 'Open', 'Read', [IO.FileShare]::Read -bor [IO.FileShare]::Delete)
    try {
        if ($stream.Length -gt 4MB) { throw "Unexpected JSON size: $Path." }
        $reader = [IO.StreamReader]::new($stream)
        try { $reader.ReadToEnd() | ConvertFrom-Json -DateKind String } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
}

function Test-ExamLabStoppedAssignment($State) {
    if ($State -isnot [pscustomobject] -or -not $State.PSObject.Properties['Assignment']) { return $false }
    if ($null -eq $State.Assignment) { return $true }
    if ($State.Assignment.mode -ceq 'normal') { return $true }
    if ($State.Assignment.mode -cne 'exam') { return $false }
    if ($State.PSObject.Properties['Result'] -and $State.Result -and $State.Result.reason -ceq 'local-normal-collection-stop-failed') { return $false }
    return ($State.Assignment.examId -is [string] -and $State.Assignment.examId -and
        $State.StoppedExamId -ceq $State.Assignment.examId -and $State.LocalNormal -and
        $State.LocalNormal.SourceCleanupCompleted -is [bool] -and $State.LocalNormal.SourceCleanupCompleted -and
        $State.LocalNormal.BaselineUnknown -is [bool] -and -not $State.LocalNormal.BaselineUnknown)
}

function Assert-ExamLabInactive {
    if (-not (Test-Path -LiteralPath $examLabStatePath)) { return }
    Assert-ExamLabProtectedPath $examLabStatePath
    foreach ($name in 'state.json', 'network-owned.json') {
        if (Test-Path -LiteralPath (Join-Path $examLabStatePath $name)) {
            throw 'ExamLab maintenance requires local normal and no unfinished policy changes.'
        }
    }
    $usbPath = Join-Path $examLabStatePath 'usb.json'
    if ((Test-Path -LiteralPath $usbPath) -and (Read-ExamLabProtectedJson $usbPath).State -cne 'Normal') {
        throw 'ExamLab maintenance requires local normal and no unfinished USB change.'
    }
    $modePath = Join-Path $examLabStatePath 'mode.json'
    if (Test-Path -LiteralPath $modePath) {
        $mode = Read-ExamLabProtectedJson $modePath
        if (-not $mode -or $mode.LastCompletedMode -cnotin @($null, 'normal')) {
            throw 'ExamLab maintenance requires local normal.'
        }
    }
    $controllerPath = Join-Path $examLabStatePath 'controller-state.json'
    if ((Test-Path -LiteralPath $controllerPath) -and
        -not (Test-ExamLabStoppedAssignment (Read-ExamLabProtectedJson $controllerPath))) {
        throw 'An exam is still assigned. Finish it with local normal before maintenance.'
    }
}

function Open-ExamLabMaintenanceLock([switch]$AllowLocalNormal) {
    if (-not $AllowLocalNormal -and -not (Test-Path -LiteralPath $examLabInstallChangesPath)) { Assert-ExamLabInactive }
    if (-not (Test-Path -LiteralPath $examLabReportsPath)) { New-ExamLabPrivateDirectory $examLabReportsPath }
    Assert-ExamLabProtectedPath $examLabReportsPath
    $path = Join-Path $examLabReportsPath 'maintenance.lock'
    if (Test-Path -LiteralPath $path) { Assert-ExamLabProtectedPath $path }
    try { [IO.File]::Open($path, 'OpenOrCreate', 'ReadWrite', 'None') }
    catch { throw 'Another ExamLab installation or maintenance action is running.' }
}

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
    $reportPath = Join-Path $examLabStatePath ($Action + '.log')
    $previousReport = [IO.File]::GetLastWriteTimeUtc($reportPath)
    $previousRun = (Get-ScheduledTaskInfo -InputObject $task).LastRunTime
    if ($previousRun -ge (Get-Date).AddSeconds(-1)) { Start-Sleep -Seconds 2 }
    Write-Host "Starting $taskName as SYSTEM. Waiting up to $TimeoutSeconds seconds."
    Start-ScheduledTask -InputObject $task
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $nextNotice = 30
    do {
        Start-Sleep -Milliseconds 500
        $task = Get-ExamLabTask $taskName
        $result = Get-ScheduledTaskInfo -InputObject $task
        if ($task.State -eq 'Ready' -and $result.LastRunTime -gt $previousRun -and $result.LastTaskResult -ne 0x41301) {
            if ($result.LastTaskResult -ne 0) { throw "$taskName failed with result $($result.LastTaskResult). See $reportPath." }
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

function Read-ExamLabOwnership {
    if (Test-Path -LiteralPath $examLabOwnershipPath) {
        $state = Read-ExamLabProtectedJson $examLabOwnershipPath
        if (-not $state -or $state.Schema -ne 1 -or $state.Disabled -isnot [bool] -or
            $state.Resources -isnot [pscustomobject] -or $state.Trees -isnot [pscustomobject] -or
            $state.Roots -isnot [pscustomobject] -or $state.TasksVerified -isnot [pscustomobject]) { throw 'Invalid ExamLab ownership record.' }
        return $state
    }
    [pscustomobject]@{
        Schema = 1; Disabled = $false; Version = $null; RebootBootUtc = $null; Removing = $false
        Resources = [pscustomobject]@{}; Trees = [pscustomobject]@{}; Roots = [pscustomobject]@{}; TasksVerified = [pscustomobject]@{}
    }
}

function Save-ExamLabOwnership($Ownership) {
    Write-ExamLabMaintenanceJson $examLabOwnershipPath $Ownership -InstallChange
}

function Register-ExamLabResource($Ownership, [string]$Name, [bool]$Exists) {
    $record = $Ownership.Resources.PSObject.Properties[$Name]
    if (-not $record -or (-not $Exists -and $record.Value -cne 'Created')) {
        $kind = if ($Exists) { 'Reused' } else { 'Created' }
        Add-Member -InputObject $Ownership.Resources -NotePropertyName $Name -NotePropertyValue $kind -Force
        Save-ExamLabOwnership $Ownership
    }
    if (-not $Exists -and ($Ownership.Trees.PSObject.Properties[$Name] -or $Ownership.TasksVerified.PSObject.Properties[$Name])) {
        $Ownership.Trees.PSObject.Properties.Remove($Name)
        $Ownership.TasksVerified.PSObject.Properties.Remove($Name)
        Save-ExamLabOwnership $Ownership
    }
}

function Test-ExamLabOwnedResource($Ownership, [string]$Name) {
    $record = $Ownership.Resources.PSObject.Properties[$Name]
    return ($record -and $record.Value -ceq 'Created')
}

function Open-ExamLabInstallWorkerLock {
    Assert-ExamLabProtectedPath $examLabReportsPath
    $path = Join-Path $examLabReportsPath 'installation-worker.lock'
    if (Test-Path -LiteralPath $path) { Assert-ExamLabProtectedPath $path }
    try { [IO.File]::Open($path, 'OpenOrCreate', 'ReadWrite', 'None') }
    catch { throw 'An ExamLab local installation worker is still running.' }
}

function Read-ExamLabInstallChanges {
    if (-not (Test-Path -LiteralPath $examLabInstallChangesPath)) { return }
    $journal = Read-ExamLabProtectedJson $examLabInstallChangesPath
    if ($journal.Schema -ne 1 -or $journal.Id -cnotmatch '\A[0-9a-f]{32}\z' -or
        $journal.Committed -isnot [bool] -or $journal.Changes -isnot [array]) {
        throw 'Invalid pending ExamLab installation record.'
    }
    $journal
}

function Start-ExamLabInstallChanges {
    if (Read-ExamLabInstallChanges) { throw 'Recover the previous ExamLab installation before applying changes.' }
    Write-ExamLabMaintenanceJson $examLabInstallChangesPath ([ordered]@{
        Schema = 1; Id = [Guid]::NewGuid().ToString('N'); Committed = $false; Changes = @()
    })
}

function Add-ExamLabInstallChange($Change) {
    $journal = Read-ExamLabInstallChanges
    if (-not $journal -or $journal.Committed) { throw 'No open ExamLab installation attempt.' }
    $journal.Changes += $Change
    Write-ExamLabMaintenanceJson $examLabInstallChangesPath $journal
}

function Add-ExamLabInstallResidual([string]$Target, [string]$Reason) {
    Add-ExamLabInstallChange ([ordered]@{ Kind = 'Residual'; Target = $Target; Reason = $Reason })
}

function Save-ExamLabInstallTemporaryFile([string]$Path, [bool]$Readable) {
    if (Test-Path -LiteralPath $Path) { throw "A temporary installation file already exists at $Path." }
    Add-ExamLabInstallChange ([ordered]@{ Kind = 'TemporaryFile'; Target = $Path; Readable = $Readable })
}

function Remove-ExamLabInstallTemporaryFile($Change) {
    if (-not (Test-Path -LiteralPath $Change.Target)) { return }
    Assert-ExamLabProtectedPath $Change.Target -Readable:$Change.Readable
    if (-not [IO.File]::Exists($Change.Target)) { throw "Expected a temporary file at $($Change.Target)." }
    [IO.File]::Delete($Change.Target)
}

function Get-ExamLabProtectedFileHash([string]$Path, [bool]$Readable) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    Assert-ExamLabProtectedPath $Path -Readable:$Readable
    if (-not [IO.File]::Exists($Path)) { throw "Expected a protected file at $Path." }
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function Set-ExamLabInstallFile([string]$Staged, [string]$Target, [switch]$Readable, [string]$ExpectedPriorHash) {
    $prior = Get-ExamLabProtectedFileHash $Target $Readable
    if ($PSBoundParameters.ContainsKey('ExpectedPriorHash') -and "$prior" -cne "$ExpectedPriorHash") {
        throw "The file changed before installation: $Target."
    }
    $next = Get-ExamLabProtectedFileHash $Staged $Readable
    if (-not $next) { throw "Missing staged installation file $Staged." }
    if ($prior -ceq $next) { return }
    $backup = $Target + '.' + [Guid]::NewGuid().ToString('N') + '.previous'
    Add-ExamLabInstallChange ([ordered]@{
        Kind = 'File'; Target = $Target; Staged = $Staged; Backup = $backup
        Prior = $prior; Applied = $next; Readable = [bool]$Readable
    })
    if ($prior) { [IO.File]::Replace($Staged, $Target, $backup) }
    else { [IO.File]::Move($Staged, $Target) }
}

function Remove-ExamLabInstallFile([string]$Target) {
    $prior = Get-ExamLabProtectedFileHash $Target $false
    if (-not $prior) { return }
    $backup = $Target + '.' + [Guid]::NewGuid().ToString('N') + '.previous'
    Add-ExamLabInstallChange ([ordered]@{
        Kind = 'File'; Target = $Target; Staged = $null; Backup = $backup
        Prior = $prior; Applied = $null; Readable = $false
    })
    [IO.File]::Move($Target, $backup)
}

function Save-ExamLabTaskEnabledChange($Check) {
    if (-not (Test-Path -LiteralPath $examLabInstallChangesPath)) { return }
    if (-not $Check.Owned) { throw "Cannot change an unconfirmed task: $($Check.Name)." }
    Add-ExamLabInstallChange ([ordered]@{
        Kind = 'TaskEnabled'; Target = $Check.Name; Source = $Check.Source; Prior = $Check.Enabled
    })
}

function Add-ExamLabInstallTask([string]$Name) {
    $journal = Read-ExamLabInstallChanges
    if (-not $journal) { throw 'No open ExamLab installation attempt.' }
    $source = 'ExamLab/' + $journal.Id
    Add-ExamLabInstallChange ([ordered]@{ Kind = 'TaskCreated'; Target = $Name; Source = $source })
    New-ExamLabScheduledTask $Name $source
    $source
}

function Remove-ExamLabInstallFileStaging($Change) {
    foreach ($entry in @(@{ Path = $Change.Staged; Hash = $Change.Applied }, @{ Path = $Change.Backup; Hash = $Change.Prior })) {
        if (-not $entry.Path) { continue }
        $hash = Get-ExamLabProtectedFileHash $entry.Path $Change.Readable
        if (-not $hash) { continue }
        if ($hash -cne $entry.Hash) { throw "File changed during installation: $($entry.Path)." }
        [IO.File]::Delete($entry.Path)
    }
}

function Undo-ExamLabInstallChange($Change) {
    switch ($Change.Kind) {
        'TemporaryFile' { Remove-ExamLabInstallTemporaryFile $Change }
        'File' {
            $current = Get-ExamLabProtectedFileHash $Change.Target $Change.Readable
            if ($current -cne $Change.Prior) {
                if ($current -cne $Change.Applied) { throw "File changed during installation: $($Change.Target)." }
                if ($Change.Prior) {
                    $backup = Get-ExamLabProtectedFileHash $Change.Backup $Change.Readable
                    if ($backup -cne $Change.Prior) { throw "The previous file version cannot be verified: $($Change.Target)." }
                    if ($current) { [IO.File]::Replace($Change.Backup, $Change.Target, [NullString]::Value) }
                    else { [IO.File]::Move($Change.Backup, $Change.Target) }
                } else { [IO.File]::Delete($Change.Target) }
            }
            Remove-ExamLabInstallFileStaging $Change
        }
        'TaskCreated' {
            $check = Get-ExamLabTaskCheck $Change.Target
            if (-not $check.Exists) { return }
            if ($check.Source -cne $Change.Source) { throw "Scheduled task ownership changed: $($Change.Target)." }
            Assert-ExamLabTaskCheck $check
            $folder = Get-ExamLabTaskFolder
            $task = Get-ExamLabRegisteredTask $Change.Target $folder
            $task.Enabled = $false
            if ($task.GetInstances(0).Count) { $task.Stop(0) }
            if ($task.GetInstances(0).Count) { throw "Scheduled task is still running: $($Change.Target)." }
            $folder.DeleteTask($Change.Target, 0)
        }
        'TaskEnabled' {
            $check = Get-ExamLabTaskCheck $Change.Target
            Assert-ExamLabTaskCheck $check -RequireOwnership
            if (-not $check.Exists -or $check.Source -cne $Change.Source) {
                throw "Scheduled task ownership changed: $($Change.Target)."
            }
            $task = Get-ExamLabRegisteredTask $Change.Target
            if ($check.Enabled -ne $Change.Prior) { $task.Enabled = $Change.Prior }
            if (-not $Change.Prior -and $task.GetInstances(0).Count) { $task.Stop(0) }
            elseif ($Change.Prior -and $Change.Target -ceq $examLabPollTask) { Start-ExamLabPolling }
        }
        'Directory' {
            if (-not (Test-Path -LiteralPath $Change.Target)) { return }
            Assert-ExamLabProtectedPath $Change.Target -Readable
            if (-not [IO.Directory]::Exists($Change.Target) -or @(Get-ChildItem -LiteralPath $Change.Target -Force).Count) {
                throw "The installation directory is no longer empty: $($Change.Target)."
            }
            [IO.Directory]::Delete($Change.Target)
        }
        'Arp' { Undo-ExamLabArpChange $Change }
        'Root' {
            $store = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
            try {
                $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite -bor [Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
                foreach ($certificate in $store.Certificates.Find('FindByThumbprint', $Change.Target, $false)) {
                    $sha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($certificate.RawData))
                    if ($sha256 -cne $Change.Sha256) { throw "Certificate with changed content: $($Change.Target)." }
                    $store.Remove($certificate)
                }
            } finally { $store.Dispose() }
        }
        default { throw "Unknown ExamLab installation change: $($Change.Kind)." }
    }
}

function Undo-ExamLabInstallChanges {
    if (-not (Test-Path -LiteralPath $examLabInstallChangesPath)) { return }
    $results = [Collections.Generic.List[object]]::new()
    $operation = $null
    $worker = Open-ExamLabInstallWorkerLock
    try {
        $journal = Read-ExamLabInstallChanges
        if (-not $journal) { return }
        if (-not $journal.Committed -and (Test-Path -LiteralPath $examLabStatePath)) {
            Assert-ExamLabProtectedPath $examLabStatePath
            $path = Join-Path $examLabStatePath 'operation.lock'
            if (Test-Path -LiteralPath $path) { Assert-ExamLabProtectedPath $path }
            $operation = [IO.File]::Open($path, 'OpenOrCreate', 'ReadWrite', 'None')
            Assert-ExamLabInactive
        }
        while ($journal.Changes.Count) {
            $count = $journal.Changes.Count
            $change = $journal.Changes[$count - 1]
            try {
                if ($journal.Committed) {
                    if ($change.Kind -ceq 'File') { Remove-ExamLabInstallFileStaging $change }
                    elseif ($change.Kind -ceq 'TemporaryFile') { Remove-ExamLabInstallTemporaryFile $change }
                } elseif ($change.Kind -ceq 'Residual') {
                    $results.Add([pscustomobject]@{
                        Kind = $change.Kind; Target = $change.Target; Status = 'ReviewRequired'; Reason = $change.Reason
                    })
                } else {
                    Undo-ExamLabInstallChange $change
                    $results.Add([pscustomobject]@{ Kind = $change.Kind; Target = $change.Target; Status = 'RolledBack' })
                }
                $journal.Changes = @($journal.Changes | Select-Object -First ($count - 1))
                Write-ExamLabMaintenanceJson $examLabInstallChangesPath $journal
            } catch {
                $results.Add([pscustomobject]@{
                    Kind = $change.Kind; Target = $change.Target; Status = 'Conflict'; Error = $_.Exception.Message
                })
                break
            }
        }
        if (-not $journal.Changes.Count -and -not @($results | Where-Object Status -eq 'Conflict').Count) {
            [IO.File]::Delete($examLabInstallChangesPath)
        }
    } finally {
        if ($operation) { $operation.Dispose() }
        $worker.Dispose()
    }
    $results
}

function Invoke-ExamLabInstallRecovery {
    if (Test-Path -LiteralPath $examLabInstallChangesPath) {
        $pending=Read-ExamLabInstallChanges
        if ($pending -and -not $pending.Committed) { $null=Invoke-ExamLabPreRollbackCleanup }
    }
    $results = @(Undo-ExamLabInstallChanges)
    $results
    if (@($results | Where-Object Status -eq 'Conflict').Count) {
        throw "The previous ExamLab installation has unresolved changes. See $examLabInstallChangesPath."
    }
    Assert-ExamLabInactive
}

function Remove-ExamLabOwnedTree($Ownership, [string]$Path, [switch]$RetainMaintenance) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $tree = $Ownership.Trees.PSObject.Properties[$Path]
    if (-not (Test-ExamLabOwnedResource $Ownership $Path) -or -not $tree) {
        Write-Warning "Retaining $Path because ownership is unconfirmed."
        return
    }
    $items = @(Get-ExamLabProtectedTreeItems $Path | Sort-Object FullName -Descending)
    foreach ($item in $items) {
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

function Complete-ExamLabInstallChanges {
    $journal = Read-ExamLabInstallChanges
    if (-not $journal) { return }
    $journal.Committed = $true
    Write-ExamLabMaintenanceJson $examLabInstallChangesPath $journal
    $cleanup = @(Undo-ExamLabInstallChanges)
    foreach ($item in $cleanup) { Write-Warning "Installation backup cleanup deferred for $($item.Target): $($item.Error)" }
}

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

function Set-ExamLabRootTrust($Ownership, $Certificates, [switch]$BootstrapAddedFirstRoot, [switch]$PassThru) {
    $store = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
    try {
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite -bor [Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
        $bootstrapRoot = if ($BootstrapAddedFirstRoot) { $Certificates[0].Thumbprint }
        foreach ($certificate in $Certificates) {
            $sha256 = Get-CertificateSha256 $certificate.RawData
            $present = @($store.Certificates.Find('FindByThumbprint', $certificate.Thumbprint, $false))
            if (@($present | Where-Object { (Get-CertificateSha256 $_.RawData) -cne $sha256 }).Count) {
                throw 'An existing root certificate conflicts with this release.'
            }
            $bootstrapCreated = $bootstrapRoot -and $certificate.Thumbprint -ceq $bootstrapRoot
            if ($bootstrapCreated -and -not $present.Count) { throw 'The verified bootstrap root is absent.' }
            if (-not $Ownership.Roots.PSObject.Properties[$sha256]) {
                $kind = if ($present.Count -and -not $bootstrapCreated) { 'Reused' } else { 'Created' }
                Add-Member -InputObject $Ownership.Roots -NotePropertyName $sha256 -NotePropertyValue $kind
                Save-ExamLabOwnership $Ownership
            }
            if (-not $present.Count) {
                if (Test-Path -LiteralPath $examLabInstallChangesPath) {
                    Add-ExamLabInstallChange ([ordered]@{ Kind = 'Root'; Target = $certificate.Thumbprint; Sha256 = $sha256 })
                }
                $store.Add($certificate)
            }
            $verified = @($store.Certificates.Find('FindByThumbprint', $certificate.Thumbprint, $false) |
                Where-Object { (Get-CertificateSha256 $_.RawData) -ceq $sha256 })
            if (-not $verified.Count) { throw 'Windows Root store readback failed.' }
            if ($PassThru) {
                [pscustomobject]@{ Subject = $certificate.Subject; Added = (-not $present.Count); SHA256 = $sha256 }
            } else { Write-Host "ExamLab verified root certificate: $sha256" }
        }
    } finally { $store.Dispose() }
}

function Get-ExamLabProtectedTreeItems([string]$Path) {
    Assert-ExamLabProtectedPath $Path -Readable
    foreach ($item in Get-ChildItem -LiteralPath $Path -Force) {
        Assert-ExamLabProtectedPath $item.FullName -Readable
        $item
        if ($item.PSIsContainer) { Get-ExamLabProtectedTreeItems $item.FullName }
    }
}

function Save-ExamLabOwnedTree($Ownership, [string]$Path, [string[]]$VerifiedFiles) {
    if (-not (Test-ExamLabOwnedResource $Ownership $Path) -or -not (Test-Path -LiteralPath $Path)) { return }
    $previous = $Ownership.Trees.PSObject.Properties[$Path]
    $verifiedOnly = $PSBoundParameters.ContainsKey('VerifiedFiles')
    $hashes = [ordered]@{}
    foreach ($item in Get-ExamLabProtectedTreeItems $Path) {
        $name = $item.FullName.Substring($Path.Length + 1)
        $prior = if ($previous) { $previous.Value.PSObject.Properties[$name] } else { $null }
        $listed = $verifiedOnly -and ($item.FullName -in $VerifiedFiles -or ($item.PSIsContainer -and
            @($VerifiedFiles | Where-Object {
                $_ -and $_.StartsWith($item.FullName + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)
            }).Count))
        if ($prior -and -not $listed) {
            $hashes[$name] = $prior.Value
        } elseif ($listed -or (-not $previous -and -not $verifiedOnly)) {
            $hashes[$name] = if ($item.PSIsContainer) { 'Directory' } else { (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash }
        }
    }
    Add-Member -InputObject $Ownership.Trees -NotePropertyName $Path -NotePropertyValue ([pscustomobject]$hashes) -Force
    Save-ExamLabOwnership $Ownership
}

function Save-ExamLabOwnedFile($Ownership, [string]$Path) {
    if (-not (Test-ExamLabOwnedResource $Ownership $Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "File is a reparse point: $Path." }
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    $record = $Ownership.Trees.PSObject.Properties[$Path]
    if (-not $record -or $record.Value -cne $hash) {
        Add-Member -InputObject $Ownership.Trees -NotePropertyName $Path -NotePropertyValue $hash -Force
        Save-ExamLabOwnership $Ownership
    }
}

function Complete-ExamLabInstallation($Ownership, [string]$Version) {
    $path = Join-Path $examLabStatePath 'operation.lock'
    if (Test-Path -LiteralPath $path) { Assert-ExamLabProtectedPath $path }
    $operation = [IO.File]::Open($path, 'OpenOrCreate', 'ReadWrite', 'None')
    try {
        Assert-ExamLabInactive
        try {
            $check = Get-ExamLabTaskCheck $examLabPollTask
            Assert-ExamLabTaskCheck $check -RequireOwnership
            if ($check.Exists -and -not $check.Enabled) { Save-ExamLabTaskEnabledChange $check }
            Start-ExamLabPolling
            Publish-ExamLabInstallation $Ownership $Version
        } catch {
            $failure = $_
            try {
                $task = Get-ExamLabTask $examLabPollTask -RequireOwnership
                if ($task -and $task.State -ne 'Disabled') {
                    Disable-ScheduledTask -InputObject $task | Out-Null
                    if ($task.State -in @('Running', 'Queued')) { Stop-ScheduledTask -InputObject $task }
                }
            } catch { Write-Warning "Could not stop the poll task after installation failed: $_" }
            throw $failure
        }
    } finally { $operation.Dispose() }
}

function Copy-ExamLabFileAtomically([string]$Source, [string]$Target) {
    $temporary = $Target + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
    try {
        [IO.File]::Copy($Source, $temporary)
        if ([IO.File]::Exists($Target)) { [IO.File]::Replace($temporary, $Target, [NullString]::Value) }
        else { [IO.File]::Move($temporary, $Target) }
    } finally { [IO.File]::Delete($temporary) }
}

function Get-ExamLabRegistryFingerprint([string]$Path, [string[]]$MutableNames) {
    $key = Get-Item -LiteralPath $Path
    try {
        $values = [ordered]@{}
        foreach ($name in $key.GetValueNames() | Sort-Object) {
            if ($name -in $MutableNames) { continue }
            $values[$name] = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        }
        $sections = [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group -bor
            [Security.AccessControl.AccessControlSections]::Access
        $acl = ([Microsoft.Win32.RegistryAclExtensions]::GetAccessControl($key, $sections)).GetSecurityDescriptorSddlForm($sections)
        $data = [Text.Encoding]::UTF8.GetBytes(([ordered]@{
            acl = $acl; names = $values; subKeys = @($key.GetSubKeyNames() | Sort-Object)
        } | ConvertTo-Json -Compress -Depth 6))
    } finally { $key.Dispose() }
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($algorithm.ComputeHash($data)).Replace('-', '') }
    finally { $algorithm.Dispose() }
}

function Save-ExamLabAlertRegistration($Ownership) {
    $alertKey = 'HKLM:\SOFTWARE\ExamLabAlertPilot'
    $sourceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\ExamLab-Alert'
    foreach ($resource in @($alertKey, 'ExamLab-Alert event source')) {
        if (-not (Test-ExamLabOwnedResource $Ownership $resource) -or $Ownership.Trees.PSObject.Properties[$resource]) { continue }
        $path = if ($resource -eq $alertKey) { $alertKey } else { $sourceKey }
        $mutable = if ($resource -eq $alertKey) { @('Status') } else { @() }
        Add-Member -InputObject $Ownership.Trees -NotePropertyName $resource -NotePropertyValue (Get-ExamLabRegistryFingerprint $path $mutable)
    }
    Save-ExamLabOwnership $Ownership
}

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
            Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class ExamLabGuestAuditQuery {
    [StructLayout(LayoutKind.Sequential)]
    private struct AuditPolicyInformation {
        public Guid Subcategory;
        public uint Setting;
        public Guid Category;
    }

    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool AuditQuerySystemPolicy(ref Guid subcategory, uint count, out IntPtr policy);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern void AuditFree(IntPtr buffer);

    public static uint Read(Guid subcategory) {
        if (!AuditQuerySystemPolicy(ref subcategory, 1, out IntPtr buffer))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        if (buffer == IntPtr.Zero)
            throw new InvalidOperationException("Missing system audit policy.");
        try {
            AuditPolicyInformation policy = Marshal.PtrToStructure<AuditPolicyInformation>(buffer);
            if (policy.Subcategory != subcategory || policy.Setting > 4)
                throw new InvalidOperationException("Unexpected audit subcategory or setting.");
            return policy.Setting;
        } finally {
            AuditFree(buffer);
        }
    }
}
'@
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

function Save-ExamLabCachedDownloads($Artifacts) {
    $path = Join-Path $examLabReportsPath 'downloads-owned.json'
    $known = @()
    if (Test-Path -LiteralPath $path) { $known = @(Read-ExamLabProtectedJson $path) }
    foreach ($artifact in $Artifacts) {
        if ($artifact.Name -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._-]+\z' -or
            $artifact.SHA256 -notmatch '\A[0-9a-fA-F]{64}\z' -or [long]$artifact.Bytes -le 0) {
            throw 'Invalid pinned download.'
        }
        $known = @($known | Where-Object { $_.Name -cne $artifact.Name -or $_.SHA256 -cne $artifact.SHA256 })
        $known += [pscustomobject]@{Name=$artifact.Name;SHA256=$artifact.SHA256;Bytes=[long]$artifact.Bytes}
    }
    Write-ExamLabMaintenanceJson $path @($known)
}

function Remove-ExamLabCachedDownloads {
    $path = Join-Path $examLabReportsPath 'downloads-owned.json'
    if (-not (Test-Path -LiteralPath $path)) { return }
    $cache = Join-Path $examLabReportsPath 'Downloads'
    $records = foreach ($artifact in @(Read-ExamLabProtectedJson $path)) {
        if ($artifact.Name -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._-]+\z' -or $artifact.SHA256 -notmatch '\A[0-9a-fA-F]{64}\z') { throw 'Invalid download ownership record.' }
        foreach ($name in $artifact.Name, "$($artifact.Name).$($artifact.SHA256).partial") {
            $target = Join-Path $cache $name
            $status='Absent'; $errorText=$null
            try {
                if (Test-Path -LiteralPath $target) {
                    Assert-ExamLabProtectedPath $cache
                    Assert-ExamLabProtectedPath $target
                    $item = Get-Item -LiteralPath $target -Force
                    if ($item.PSIsContainer -or $item.Length -gt [long]$artifact.Bytes) { throw 'Unexpected download shape or size.' }
                    if ($name -ceq $artifact.Name -and ($item.Length -ne [long]$artifact.Bytes -or
                        (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ine $artifact.SHA256)) { throw 'Pinned download changed.' }
                    [IO.File]::Delete($target)
                    $status='Removed'
                }
            } catch { $status='Retained';$errorText=$_.Exception.Message;Write-Warning "Download retained: $target ($errorText)" }
            [pscustomobject]@{Path=$target;Status=$status;Error=$errorText}
        }
    }
    Write-ExamLabMaintenanceJson (Join-Path $examLabReportsPath 'uninstall-downloads.json') @($records)
    if (Test-Path -LiteralPath $cache) {
        foreach ($item in Get-ChildItem -LiteralPath $cache -Force) { Write-Warning "Download residue requires review: $($item.FullName)" }
    }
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

function Invoke-ExamLabUpgradeNormal {
    $pcPath=Join-Path $examLabStatePath 'pc.json'
    if (-not (Test-Path -LiteralPath $pcPath)) { Assert-ExamLabInactive; return }
    Assert-ExamLabProtectedPath $pcPath
    $check=Get-ExamLabTaskCheck 'ExamLab-Local-normal'
    if (-not $check.Exists) {
        if (Test-Path -LiteralPath $examLabInstallChangesPath) {
            # До установки задач конфигурация могла быть только staged; recovery удалит её по journal.
            Assert-ExamLabInactive
            return
        }
        throw 'Existing ExamLab configuration requires its owned local normal task before upgrade.'
    }
    Assert-ExamLabTaskCheck $check -RequireOwnership
    # Poll stop releases operation.lock before the child SYSTEM task starts.
    $null=Suspend-ExamLabPolling -ForLocalNormal
    # Installed task still uses installed scripts and the unchanged pc.json revision.
    $normal=Invoke-ExamLabSystemTask 'normal'
    if ($normal.OwnSourceNormal -ne $true -or $normal.Normal.SourceCleanupCompleted -ne $true -or
        $normal.Conflicts.Count -or $normal.Normal.Collection.Errors.Count -or
        ($normal.Normal.PSObject.Properties['AutoLogon'] -and $normal.Normal.AutoLogon -cnotin 'NotPending','Restored')) {
        throw 'Existing configuration did not reach confirmed local normal; upgrade stopped before replacing pc.json.'
    }
    Assert-ExamLabInactive
}

function Get-ExamLabRetiredRootCandidates($Ownership, $Certificates, [string[]]$KeepSha256) {
    foreach ($pin in $KeepSha256) {if ($pin -notmatch '\A[0-9a-fA-F]{64}\z') {throw 'Invalid active root pin.'}}
    foreach ($certificate in $Certificates) {
        $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($certificate.RawData))
        $proof=$Ownership.Roots.PSObject.Properties[$sha]
        if ($proof -and $proof.Value -ceq 'Created' -and $KeepSha256 -notcontains $sha) {
            $certificate
        }
    }
}

function Remove-ExamLabRetiredOwnedRoots($Ownership, [string[]]$KeepSha256) {
    $records=[Collections.Generic.List[object]]::new()
    $store=[Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine')
    try {
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite -bor [Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
        foreach ($certificate in @(Get-ExamLabRetiredRootCandidates $Ownership $store.Certificates $KeepSha256)) {
            $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($certificate.RawData))
            try {
                $store.Remove($certificate)
                $Ownership.Roots.PSObject.Properties.Remove($sha)
                Save-ExamLabOwnership $Ownership
                $records.Add([pscustomobject]@{SHA256=$sha;Status='Removed'})
            } catch {
                $records.Add([pscustomobject]@{SHA256=$sha;Status='NeedsReview';Error=$_.Exception.Message})
                Write-Warning "Owned obsolete root retained or requires ledger review: $sha."
            }
        }
    } catch {
        $records.Add([pscustomobject]@{SHA256=$null;Status='NeedsReview';Error=$_.Exception.Message})
        Write-Warning 'Owned certificate retirement requires review; successful installation retained.'
    } finally {$store.Dispose()}
    Write-ExamLabMaintenanceJson (Join-Path $examLabReportsPath 'retired-owned-roots.json') @($records)
}

function Assert-ExamLabRestoredAutoLogonRecord($Record) {
    $fields=@('Schema','Sid','UserName','DomainName','Force','Pause','GuestName')
    if ($Record.Schema -eq 2) {$fields+='Values'}
    if (($Record.Schema -isnot [int] -and $Record.Schema -isnot [long]) -or $Record.Schema -notin 1,2 -or
        @($Record.PSObject.Properties).Count -ne $fields.Count -or
        @($Record.PSObject.Properties.Name | Where-Object {$_ -cnotin $fields}).Count -or
        $null -ne $Record.Pause -or $null -ne $Record.GuestName -or
        $Record.Sid -cnotmatch '\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z' -or
        ($null -ne $Record.DomainName -and $Record.DomainName -isnot [string]) -or
        ($Record.DomainName -and $Record.DomainName -ine $env:COMPUTERNAME -and $Record.DomainName -cne '.') -or
        ($null -ne $Record.Force -and ($Record.Force -isnot [string] -or $Record.Force -cne '0')) -or
        $Record.UserName -isnot [string] -or $Record.UserName -notmatch '\A[^\\/:*?"<>|\x00-\x1f]{1,64}\z') {
        throw 'Restored automatic logon ownership is invalid.'
    }
    if ($Record.Schema -eq 1) {return}
    if ($Record.Values -isnot [pscustomobject] -or @($Record.Values.PSObject.Properties).Count -ne 2 -or
        @($Record.Values.PSObject.Properties.Name | Where-Object {$_ -cnotin 'AutoAdminLogon','DefaultUserName'}).Count) {
        throw 'Restored automatic logon values are invalid.'
    }
    foreach ($name in 'AutoAdminLogon','DefaultUserName') {
        $entry=$Record.Values.$name
        $expected=if ($name -ceq 'AutoAdminLogon') {'1'} else {$Record.UserName}
        if ($entry -isnot [pscustomobject] -or @($entry.PSObject.Properties).Count -ne 2 -or
            @($entry.PSObject.Properties.Name | Where-Object {$_ -cnotin 'Original','Applied'}).Count) {throw 'Invalid automatic logon value record.'}
        foreach ($kind in 'Original','Applied') {
            $value=$entry.$kind
            if ($value -isnot [pscustomobject] -or @($value.PSObject.Properties).Count -ne 3 -or
                @($value.PSObject.Properties.Name | Where-Object {$_ -cnotin 'Present','Kind','Value'}).Count -or
                $value.Present -isnot [bool] -or -not $value.Present -or $value.Kind -cne 'String' -or
                $value.Value -isnot [string] -or $value.Value -cne $expected) {throw 'Automatic logon value has not been restored.'}
        }
    }
}

function Save-ExamLabUnownedLegacyWinRmReport {
    try {
        $rules=@(Get-NetFirewallRule -PolicyStore PersistentStore -Name 'ExamLab-WinRM-*' -ErrorAction SilentlyContinue)
        $report=[pscustomobject]@{
            Status=$(if ($rules.Count) {'NeedsReview'} else {'Absent'})
            Rules=@($rules | Select-Object -ExpandProperty Name)
            Reason='Legacy WinRM has no persistent ownership proof; rules, listeners and system service are preserved.'
        }
        if ($rules.Count) {Write-Warning 'Legacy WinRM rules require ownership review; no WinRM resources were removed.'}
    } catch {$report=[pscustomobject]@{Status='NeedsReview';Rules=@();Reason=$_.Exception.Message}}
    Write-ExamLabMaintenanceJson (Join-Path $examLabReportsPath 'uninstall-legacy-winrm.json') $report
}
