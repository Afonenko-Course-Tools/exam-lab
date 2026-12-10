# Установка управляемого входа Moodle и адресные ярлыки.
# Загружается в области видимости основной точки входа.

function Install-PilotMoodleLauncher([string]$Launcher, [string]$Content, $Ownership) {
    $browserRoot = [IO.Path]::GetDirectoryName($Launcher)
    $filename = [IO.Path]::GetFileName($Launcher)
    $rootExists = Test-Path -LiteralPath $browserRoot
    $currentHash = $null
    if ($rootExists) {
        Assert-ExamLabProtectedPath $browserRoot -Readable
        $currentHash = Get-ExamLabProtectedFileHash $Launcher $true
        if ($currentHash -and [IO.File]::ReadAllText($Launcher) -ceq $Content) { return }
        $tree = $Ownership.Trees.PSObject.Properties[$browserRoot]
        $record = if ($tree) { $tree.Value.PSObject.Properties[$filename] }
        if (-not $currentHash -or -not (Test-ExamLabOwnedResource $Ownership $browserRoot) -or
            -not $record -or $currentHash -cne $record.Value) {
            throw 'An existing ExamLabBrowser installation requires administrator review.'
        }
    }

    $browserStage = Join-Path $stage 'browser'
    New-SetupDirectory $browserStage -ReadOnlyForUsers
    $stagedLauncher = Join-Path $browserStage $filename
    [IO.File]::WriteAllText($stagedLauncher, $Content, [Text.Encoding]::ASCII)
    if (-not $rootExists) {
        Add-ExamLabInstallChange ([ordered]@{ Kind='Directory'; Target=$browserRoot })
        New-SetupDirectory $browserRoot -ReadOnlyForUsers
    }
    Set-ExamLabInstallFile $stagedLauncher $Launcher -Readable -ExpectedPriorHash $currentHash
    Save-ExamLabOwnedTree $Ownership $browserRoot -VerifiedFiles @($Launcher)
}

function Install-PilotMoodleShortcut($Ownership) {
    $activity = $moodleActivityUrl
    if (-not $activity) { return }
    $software = Read-ExamLabProtectedJson $softwareReport
    $edge = Join-Path $software.After.Edge.Selected.Path 'msedge.exe'
    Assert-ExamLabProtectedPath $edge -Readable
    if (-not (Test-Path -LiteralPath $edge -PathType Leaf)) { throw 'Microsoft Edge is missing.' }
    $launcher = Join-Path $programFiles 'ExamLabBrowser\Open-ExamLabMoodle.cmd'
    $content = "@echo off`r`nsetlocal DisableDelayedExpansion`r`n"
    $ltiConfiguration = Join-Path $package 'windows\lti-client.json'
    if ((Test-Path -LiteralPath $ltiConfiguration) -and (Read-ExamLabProtectedJson $ltiConfiguration)) {
        $wait = Join-Path $examLabCodePath 'Wait-ExamLabLtiCertificate.ps1'
        Assert-ExamLabProtectedPath $wait -Readable
        $pwsh = Join-Path $programFiles 'PowerShell\7\pwsh.exe'
        $content += ('"{0}" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{1}"' -f $pwsh, $wait) +
            "`r`nif errorlevel 1 exit /b 1`r`n"
    }
    $content += ('start "" "{0}" --user-data-dir="%LOCALAPPDATA%\ExamLab\Edge" "{1}"' -f $edge, $activity) + "`r`n"
    Install-PilotMoodleLauncher $launcher $content $Ownership

    $desktop = [Environment]::GetFolderPath('CommonDesktopDirectory')
    $linkPath = Join-Path $desktop 'ExamLab - Moodle.lnk'
    $shell = New-Object -ComObject WScript.Shell
    if (Test-Path -LiteralPath $linkPath) {
        Assert-ExamLabProtectedPath $linkPath -Readable
        $link = $shell.CreateShortcut($linkPath)
        if ($link.TargetPath -ine $launcher -or $link.Arguments) { throw 'A different ExamLab - Moodle shortcut already exists.' }
    } else {
        $shortcutStage = Join-Path $stage 'browser-shortcut'
        New-SetupDirectory $shortcutStage -ReadOnlyForUsers
        $stagedLink = Join-Path $shortcutStage 'ExamLab - Moodle.lnk'
        $link = $shell.CreateShortcut($stagedLink)
        $link.TargetPath = $launcher
        $link.IconLocation = "$edge,0"
        $link.WindowStyle = 7
        $link.Save()
        Set-ExamLabInstallFile $stagedLink $linkPath -Readable
    }
    Write-Host 'Desktop shortcut created: ExamLab - Moodle'
}
