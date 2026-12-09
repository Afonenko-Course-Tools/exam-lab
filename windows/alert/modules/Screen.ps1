# Библиотека функций подсистемы alert; подключается в области видимости владельца.

function Test-GuestDesktop([string]$Sid, [int]$SessionId) {
    $explorers = Get-CimInstance Win32_Process -Filter "Name='explorer.exe' AND SessionId=$SessionId"
    $desktop = $explorers | Where-Object {
        (Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid).Sid -eq $Sid
    } | Select-Object -First 1
    return $null -ne $desktop
}

function Get-AlertTaskFolder {
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $scheduler.GetFolder('\')
}

function Find-AlertScreen($Folder, [string]$Id) {
    $name = "ExamLab-Alert-Pilot-$Id"
    foreach ($candidate in $Folder.GetTasks(1)) {
        if ($candidate.Name -ceq $name) { return $candidate }
    }
}

function Register-AlertScreen($State) {
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -Disable `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $screen = Join-Path $base 'Show-ExamLabAlert.ps1'
    $arguments = '-NoLogo -NoProfile -NonInteractive -STA -WindowStyle Hidden -ExecutionPolicy Bypass ' +
        ('-File "{0}" -RunId {1} -GuestSid {2} -GuestSessionId {3}' -f $screen, $State.RunId, $State.GuestSid, $State.SessionId)
    $action = New-ScheduledTaskAction -Execute $powerShell -Argument $arguments -WorkingDirectory $base
    $taskPrincipal = New-ScheduledTaskPrincipal -UserId $State.GuestSid -LogonType Interactive -RunLevel Limited
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes 1)
    $name = "ExamLab-Alert-Pilot-$($State.RunId)"
    Register-ScheduledTask -TaskName $name -Action $action -Principal $taskPrincipal `
        -Settings $settings -Trigger $trigger -Description 'ExamLab: экран текущего Guest' | Out-Null
    try {
        (Get-AlertTaskFolder).GetTask($name).SetSecurityDescriptor('D:P(A;;FA;;;SY)(A;;FA;;;BA)', 16)
        Enable-ScheduledTask -TaskName $name | Out-Null
    } catch {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
        throw
    }
}

function Remove-AlertScreen($State) {
    $folder = Get-AlertTaskFolder
    $task = Find-AlertScreen $folder $State.RunId
    if ($task) {
        $task.Enabled = $false
        if ($task.GetInstances(0).Count -gt 0) {
            try { $task.Stop(0) } catch { if ($task.GetInstances(0).Count -gt 0) { throw } }
            $deadline = [DateTime]::UtcNow.AddSeconds(2)
            while ($task.GetInstances(0).Count -gt 0) {
                if ([DateTime]::UtcNow -ge $deadline) { throw 'Процесс задачи экрана ещё работает.' }
                Start-Sleep -Milliseconds 100
            }
        }
        $folder.DeleteTask($task.Name, 0)
    }
    if (Find-AlertScreen $folder $State.RunId) { throw 'Задача экрана сохранилась после снятия.' }
}
