# Переносимая проверка журнала на файловой системе. Windows ACL и планировщик здесь не проверяются.

Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

$temporary = Join-Path ([IO.Path]::GetTempPath()) ('exam-lab-rollback-' + [guid]::NewGuid().ToString('N'))
$examLabReportsPath = $temporary
$examLabStatePath = $temporary
$examLabInstallChangesPath = Join-Path $temporary 'installation-pending.json'
$examLabOwnershipPath = Join-Path $temporary 'ownership.json'
[void][IO.Directory]::CreateDirectory($temporary)
try {
    $core = Join-Path $PSScriptRoot '../../../setup/maintenance/ExamLabMaintenance.Core.ps1'
    $errors = $null
    $ast = (Get-ExamLabTestAst ($core) ([ref]$null) ([ref]$errors))
    if ($errors.Count) { throw ($errors | Out-String) }
    foreach ($definition in $ast.EndBlock.Statements) {
        if ($definition -is [Management.Automation.Language.FunctionDefinitionAst]) {
            . ([ScriptBlock]::Create($definition.Extent.Text))
        }
    }
    function Assert-ExamLabProtectedPath([string]$Path, [switch]$Readable) {
        if (-not (Test-Path -LiteralPath $Path) -or
            -not ([IO.Path]::GetFullPath($Path)).StartsWith($script:temporary, [StringComparison]::Ordinal)) {
            throw "Unexpected test path $Path."
        }
    }
    # Этот тест проверяет файловый журнал. Windows cleanup отдельно проверяется
    # в interrupted-system-cleanup-logic.ps1 и не вызывается на Linux.
    function Invoke-ExamLabPreRollbackCleanup {}
    function Assert-FileContent([string]$Path, [string]$Expected) {
        if ([IO.File]::ReadAllText($Path) -cne $Expected) { throw "Unexpected file contents at $Path." }
    }

    $target = Join-Path $temporary 'installed.txt'
    $staged = Join-Path $temporary 'staged.txt'
    [IO.File]::WriteAllText($target, 'previous')
    Start-ExamLabInstallChanges
    [IO.File]::WriteAllText($staged, 'first')
    Set-ExamLabInstallFile $staged $target
    [IO.File]::WriteAllText($staged, 'second')
    Set-ExamLabInstallFile $staged $target
    Assert-FileContent $target 'second'
    $result = @(Invoke-ExamLabInstallRecovery)
    if ($result.Count -ne 2 -or $result.Status -contains 'Conflict') { throw 'Expected two rolled back versions.' }
    Assert-FileContent $target 'previous'
    if (Read-ExamLabInstallChanges) { throw 'Resolved installation journal was retained.' }

    Start-ExamLabInstallChanges
    [IO.File]::WriteAllText($staged, 'ours')
    Set-ExamLabInstallFile $staged $target
    [IO.File]::WriteAllText($target, 'foreign change')
    $result = @(Undo-ExamLabInstallChanges)
    if ($result.Count -ne 1 -or $result[0].Status -cne 'Conflict') { throw 'Foreign file change was not reported.' }
    Assert-FileContent $target 'foreign change'
    if (-not (Read-ExamLabInstallChanges)) { throw 'Unresolved changes were lost.' }
    [IO.File]::WriteAllText($target, 'ours')
    $null = Invoke-ExamLabInstallRecovery
    Assert-FileContent $target 'previous'

    Start-ExamLabInstallChanges
    [IO.File]::WriteAllText($staged, 'recorded')
    Add-ExamLabInstallChange ([ordered]@{
        Kind = 'File'; Target = $target; Staged = $staged; Backup = ($target + '.previous')
        Prior = (Get-FileHash -LiteralPath $target).Hash; Applied = (Get-FileHash -LiteralPath $staged).Hash
        Readable = $false
    })
    $null = Invoke-ExamLabInstallRecovery
    Assert-FileContent $target 'previous'
    if (Test-Path -LiteralPath $staged) { throw 'Unapplied staging file was retained.' }

    Start-ExamLabInstallChanges
    [IO.File]::WriteAllText($staged, 'committed')
    Set-ExamLabInstallFile $staged $target
    $journal = Read-ExamLabInstallChanges
    $journal.Committed = $true
    Write-ExamLabMaintenanceJson $examLabInstallChangesPath $journal
    $null = Invoke-ExamLabInstallRecovery
    Assert-FileContent $target 'committed'
    if (Read-ExamLabInstallChanges) { throw 'Committed installation journal was retained.' }

    Start-ExamLabInstallChanges
    Remove-ExamLabInstallFile $target
    if (Test-Path -LiteralPath $target) { throw 'Expected tracked removal.' }
    $null = Invoke-ExamLabInstallRecovery
    Assert-FileContent $target 'committed'

    Start-ExamLabInstallChanges
    Save-ExamLabInstallTemporaryFile $staged $false
    [IO.File]::WriteAllText($staged, 'interrupted write')
    Add-ExamLabInstallResidual 'Shared PC' 'Effective policy requires inspection.'
    $result = @(Invoke-ExamLabInstallRecovery)
    if ($result.Count -ne 2 -or $result[0].Status -cne 'ReviewRequired' -or
        $result[0].Target -cne 'Shared PC' -or (Test-Path -LiteralPath $staged)) {
        throw 'Recovery lost the interrupted staging file or durable residual report.'
    }

    Start-ExamLabInstallChanges
    $openWorker = ${function:Open-ExamLabInstallWorkerLock}
    function Open-ExamLabInstallWorkerLock {
        $worker = & $openWorker
        # Имитируем запись прежнего дочернего процесса перед получением блокировки повтором.
        Save-ExamLabInstallTemporaryFile $staged $false
        [IO.File]::WriteAllText($staged, 'last worker change')
        $worker
    }
    try {
        $result = @(Invoke-ExamLabInstallRecovery)
        if ($result.Count -ne 1 -or $result[0].Status -cne 'RolledBack' -or (Test-Path -LiteralPath $staged)) {
            throw 'Recovery omitted the last changes made by the previous worker.'
        }
    } finally { Set-Item Function:Open-ExamLabInstallWorkerLock $openWorker }

    $installer = (Read-ExamLabTestSource (Join-Path $PSScriptRoot '../../../setup/installer/Install-FromHttps.ps1.in')) -creplace '@[A-Z0-9_]+@', '0'
    $installerAst = [Management.Automation.Language.Parser]::ParseInput($installer, [ref]$null, [ref]$null)
    $launcherDefinition = $installerAst.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Install-PilotMoodleLauncher'
    }, $true)
    . ([ScriptBlock]::Create($launcherDefinition.Extent.Text))
    function New-SetupDirectory([string]$Path, [switch]$ReadOnlyForUsers) {
        [void][IO.Directory]::CreateDirectory($Path)
        if ($changeDuringStaging -and $Path -ceq (Join-Path $stage 'browser')) {
            [IO.File]::WriteAllText($launcher, 'changed during staging')
        }
    }
    $changeDuringStaging = $false
    $stage = Join-Path $temporary 'stage'
    $browser = Join-Path $temporary 'ExamLabBrowser'
    $launcher = Join-Path $browser 'Open-ExamLabMoodle.cmd'
    $oldContent = 'https://old.example/mod/lti/view.php?id=1'
    $newContent = 'https://new.example/mod/lti/view.php?id=2'
    $ownership = Read-ExamLabOwnership
    Register-ExamLabResource $ownership $browser $false
    Start-ExamLabInstallChanges
    Install-PilotMoodleLauncher $launcher $oldContent $ownership
    Complete-ExamLabInstallChanges
    $oldProof = (Read-ExamLabOwnership).Trees.PSObject.Properties[$browser].Value.'Open-ExamLabMoodle.cmd'

    Start-ExamLabInstallChanges
    Install-PilotMoodleLauncher $launcher $newContent (Read-ExamLabOwnership)
    Assert-FileContent $launcher $newContent
    $null = Invoke-ExamLabInstallRecovery
    Assert-FileContent $launcher $oldContent
    if ((Read-ExamLabOwnership).Trees.PSObject.Properties[$browser].Value.'Open-ExamLabMoodle.cmd' -cne $oldProof) {
        throw 'Rollback did not restore Moodle launcher ownership proof.'
    }

    Start-ExamLabInstallChanges
    Install-PilotMoodleLauncher $launcher $newContent (Read-ExamLabOwnership)
    Complete-ExamLabInstallChanges
    $ownership = Read-ExamLabOwnership
    $newProof = $ownership.Trees.PSObject.Properties[$browser].Value.'Open-ExamLabMoodle.cmd'
    if ($newProof -ceq $oldProof -or $newProof -cne (Get-FileHash -LiteralPath $launcher).Hash) {
        throw 'Moodle launcher ownership proof did not follow the updated file.'
    }
    Start-ExamLabInstallChanges
    Install-PilotMoodleLauncher $launcher $newContent $ownership
    if ((Read-ExamLabInstallChanges).Changes.Count) { throw 'Repeating Apply rewrote the current Moodle launcher.' }
    [IO.File]::WriteAllText($launcher, 'foreign change')
    $blocked = $false
    try { Install-PilotMoodleLauncher $launcher $newContent $ownership }
    catch { $blocked = $_.Exception.Message -like '*ExamLabBrowser installation requires administrator review*' }
    if (-not $blocked) { throw 'A foreign change to the Moodle launcher was not rejected.' }
    Assert-FileContent $launcher 'foreign change'
    [IO.File]::WriteAllText($launcher, $newContent)
    $changeDuringStaging = $true
    $blocked = $false
    try { Install-PilotMoodleLauncher $launcher $oldContent $ownership }
    catch { $blocked = $_.Exception.Message -like 'The file changed before installation:*' }
    if (-not $blocked -or (Read-ExamLabInstallChanges).Changes.Count) {
        throw 'An intervening change to the Moodle launcher was not rejected before journaling.'
    }
    Assert-FileContent $launcher 'changed during staging'
    $null = Invoke-ExamLabInstallRecovery

    $folder = Join-Path $temporary 'owned-tree'
    $nested = Join-Path $folder 'nested'
    [void][IO.Directory]::CreateDirectory($nested)
    $approved = Join-Path $nested 'approved.txt'
    $unapproved = Join-Path $nested 'unapproved.txt'
    [IO.File]::WriteAllText($approved, 'approved')
    [IO.File]::WriteAllText($unapproved, 'unapproved')
    $issued = [pscustomobject]@{
        Resources = [pscustomobject]@{ $folder = 'Created' }; Trees = [pscustomobject]@{}
    }
    Save-ExamLabOwnedTree $issued $folder
    if (@($issued.Trees.PSObject.Properties[$folder].Value.PSObject.Properties).Count -ne 3) {
        throw 'Initial capture without a whitelist omitted owned content.'
    }
    $issued.Trees = [pscustomobject]@{}
    Save-ExamLabOwnedTree $issued $folder -VerifiedFiles @()
    if (@($issued.Trees.PSObject.Properties[$folder].Value.PSObject.Properties).Count) {
        throw 'An empty explicit whitelist accepted files.'
    }
    $issued.Trees = [pscustomobject]@{}
    Save-ExamLabOwnedTree $issued $folder -VerifiedFiles @($null, $approved)
    $record = $issued.Trees.PSObject.Properties[$folder].Value
    if (@($record.PSObject.Properties).Count -ne 2 -or $record.nested -cne 'Directory' -or
        -not $record.PSObject.Properties[(Join-Path 'nested' 'approved.txt')]) {
        throw 'An explicit whitelist did not capture the verified file and its parent.'
    }

    if ((ConvertTo-ExamLabTaskDuration 'PT72H') -cne (ConvertTo-ExamLabTaskDuration 'P3D')) {
        throw 'Equivalent Task Scheduler durations have different representations.'
    }
    $expected = [ordered]@{ Arguments = '-Valid'; WorkingDirectory = '' }
    $actual = [ordered]@{ Arguments = '-Other'; WorkingDirectory = '' }
    $differences = @(Compare-ExamLabTaskFields 'Task.Actions[0]' $expected $actual)
    if ($differences.Count -ne 1 -or $differences[0].Field -cne 'Task.Actions[0].Arguments') {
        throw 'Task comparison omitted the changed action field.'
    }
    'PASS: журнал установки, обновление ярлыка Moodle, сохранность чужого файла и сверка задач. Windows API не вызывались.'
} finally {
    Remove-Item -LiteralPath $temporary -Recurse -Force
}
