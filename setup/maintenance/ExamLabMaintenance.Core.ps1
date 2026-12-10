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
. (Join-Path $PSScriptRoot 'modules/PrivatePaths.ps1')

function Write-ExamLabMaintenanceJson([string]$Path, $Value, [switch]$InstallChange) {
    $track = $InstallChange -and (Test-Path -LiteralPath $examLabInstallChangesPath)
    $temporary = $Path + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
    if ($track) { Save-ExamLabInstallTemporaryFile $temporary $false }
    try {
        $json = $Value | ConvertTo-Json -Depth 10 -Compress
        if ($null -eq $json) { $json = ConvertTo-Json -InputObject $Value -Depth 10 -Compress }
        $bytes = [Text.Encoding]::UTF8.GetBytes($json)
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

. (Join-Path $PSScriptRoot 'modules/Tasks.ps1')
. (Join-Path $PSScriptRoot 'modules/Ownership.ps1')
. (Join-Path $PSScriptRoot 'modules/Journal.ps1')
. (Join-Path $PSScriptRoot 'modules/Cleanup.ps1')
. (Join-Path $PSScriptRoot 'modules/Registration.ps1')
. (Join-Path $PSScriptRoot 'modules/Settings.ps1')
. (Join-Path $PSScriptRoot 'modules/Downloads.ps1')
. (Join-Path $PSScriptRoot 'modules/Uninstall.ps1')
. (Join-Path $PSScriptRoot 'modules/Upgrade.ps1')
