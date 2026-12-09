# Проверяет отдельные значения и повторы; Windows API здесь не вызываются.

Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
$ast=(Get-ExamLabTestAst ((Join-Path $PSScriptRoot '../../../setup/maintenance/ExamLabMaintenance.Core.ps1')) ([ref]$null) ([ref]$null))
foreach ($name in 'Assert-ExamLabSettingId','Test-ExamLabSettingValue','Save-ExamLabSettingChange','Undo-ExamLabSettingChange') {
    $definition=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true)
    . ([ScriptBlock]::Create($definition.Extent.Text))
}
$examLabStatePath='/tmp'
$script:record=[pscustomobject]@{Schema=1;Values=[pscustomobject]@{}}
function Read-ExamLabSettingChanges { $script:record }
function Write-ExamLabMaintenanceJson($Path,$Value) { $script:record=$Value }
$absent=[pscustomobject]@{Present=$false;Value=$null}
$zero=[pscustomobject]@{Present=$true;Value=0}
$one=[pscustomobject]@{Present=$true;Value=1}
$id='SignIn.DontDisplayLastUserName'
Save-ExamLabSettingChange $id $absent $zero
Save-ExamLabSettingChange $id $zero $zero
if ($record.Values.$id.Before.Present) { throw 'Repeated apply lost absence.' }
$script:restored=$null
$result=Undo-ExamLabSettingChange $id $one {param($before) throw 'Foreign value overwritten.'}
if ($result.Status -cne 'Conflict') { throw 'Foreign change not reported.' }
$result=Undo-ExamLabSettingChange $id $zero {param($before) $script:restored=$before}
if ($result.Status -cne 'Restored' -or $restored.Present) { throw 'Created value not removed.' }
$result=Undo-ExamLabSettingChange $id $absent {throw 'Repeated removal mutated setting.'}
if ($result.Status -cne 'AlreadyRestored') { throw 'Repeated removal not recognized.' }
$failed=$false
try { Save-ExamLabSettingChange $id $one $zero } catch {$failed=$true}
if (-not $failed) { throw 'Preparation overwrote foreign change.' }
$failed=$false
try { Save-ExamLabSettingChange 'HKLM.WholeBranch' $one $zero } catch {$failed=$true}
if (-not $failed) { throw 'Unlisted value accepted.' }
# Capture survives interruption before mutation and leaves the original alone.
$id='SharedPC.AccountModel'
Save-ExamLabSettingChange $id $one ([pscustomobject]@{Present=$true;Value=2})
if ((Undo-ExamLabSettingChange $id $one {throw 'Untouched original overwritten.'}).Status -cne 'AlreadyRestored') {throw 'Interrupted apply not preserved.'}
'PASS: presence, original/applied, foreign conflict, interruption and repeat restoration.'

$definition=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Clear-ExamLabPendingSettingsRestore'},$true)
. ([ScriptBlock]::Create($definition.Extent.Text))
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('exam-lab-pending-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($temporary)
$examLabStatePath=$temporary
$examLabPowerShell='trusted-pwsh'
$taskName='ExamLab-UninstallSettings-'+('a'*32)
$scriptPath=Join-Path $temporary ($taskName+'.ps1')
$resultPath=Join-Path $temporary ($taskName+'.json')
$journalPath=Join-Path $temporary 'uninstall-restore-pending.json'
[IO.File]::WriteAllText($scriptPath,'known script')
[IO.File]::WriteAllText($journalPath,'fixture journal')
$script:pending=[pscustomobject]@{
    TaskName=$taskName;ScriptPath=$scriptPath;ResultPath=$resultPath;Execute=$examLabPowerShell
    Arguments='known arguments';Description='known description';Hash=(Get-FileHash $scriptPath -Algorithm SHA256).Hash
}
$script:fakeTask=[pscustomobject]@{Description='known description';State='Ready';Principal=[pscustomobject]@{UserId='SYSTEM';LogonType='ServiceAccount';RunLevel='Highest'};Settings=[pscustomobject]@{ExecutionTimeLimit='PT5M'};Actions=@([pscustomobject]@{Execute=$examLabPowerShell;Arguments='known arguments'})}
$script:taskRemoved=$false
function Read-ExamLabProtectedJson($Path) { $script:pending }
function Assert-ExamLabProtectedPath($Path) { if (-not (Test-Path -LiteralPath $Path)) {throw 'Missing fixture path.'} }
function Get-ScheduledTask { $script:fakeTask }
function Unregister-ScheduledTask { $script:taskRemoved=$true; $script:fakeTask=$null }
try {
    $script:fakeTask.State='Running'
    $failed=$false
    try { Clear-ExamLabPendingSettingsRestore -TimeoutSeconds 0 } catch {$failed=$true}
    if (-not $failed -or $taskRemoved -or -not (Test-Path $scriptPath)) {throw 'Timeout destroyed a running task.'}
    $script:fakeTask.State='Ready'
    $script:fakeTask.Actions[0].Arguments='foreign arguments'
    $failed=$false
    try { Clear-ExamLabPendingSettingsRestore } catch {$failed=$true}
    if (-not $failed -or $taskRemoved) {throw 'Foreign task overwritten.'}
    $script:fakeTask.Actions[0].Arguments='known arguments'
    [IO.File]::WriteAllText($scriptPath,'foreign script')
    $failed=$false
    try { Clear-ExamLabPendingSettingsRestore } catch {$failed=$true}
    if (-not $failed -or $taskRemoved -or -not (Test-Path $scriptPath)) {throw 'Foreign script deleted.'}
    [IO.File]::WriteAllText($scriptPath,'known script')
    Clear-ExamLabPendingSettingsRestore
    if (-not $taskRemoved -or (Test-Path $scriptPath) -or (Test-Path $journalPath)) {throw 'Interrupted task cleanup incomplete.'}
    Clear-ExamLabPendingSettingsRestore
    'PASS: interrupted restore task, timeout, foreign task and repeated cleanup.'
} finally {Remove-Item $temporary -Recurse -Force}
