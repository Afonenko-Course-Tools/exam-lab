# Проверяет сохранение trusted cleanup code до удаления Windows side effects.

Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference='Stop';Set-StrictMode -Version 2
$ast=(Get-ExamLabTestAst ((Join-Path $PSScriptRoot '../../../setup/maintenance/ExamLabMaintenance.Core.ps1')) ([ref]$null) ([ref]$null))
$definition=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-ExamLabPreRollbackCleanup'},$true)
. ([ScriptBlock]::Create($definition.Extent.Text))
$examLabStatePath=Join-Path ([IO.Path]::GetTempPath()) ('exam-lab-interrupted-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($examLabStatePath)
$script:steps=[Collections.Generic.List[string]]::new();$script:sshConflict=$false
function Suspend-ExamLabPolling([switch]$ForLocalNormal) {
    if (-not $ForLocalNormal) {throw 'Pre-rollback used unsafe polling stop.'}
    $script:steps.Add('stop-poll')
}
function Get-ExamLabTaskCheck { [pscustomobject]@{Exists=$true} }
function Assert-ExamLabTaskCheck { $script:steps.Add('proof') }
function Invoke-ExamLabSystemTask {
    $script:steps.Add('normal')
    [pscustomobject]@{OwnSourceNormal=$true;Conflicts=@();Normal=[pscustomobject]@{SourceCleanupCompleted=$true;AutoLogon='Restored';Collection=[pscustomobject]@{Errors=@()}}}
}
function Assert-ExamLabInactive { $script:steps.Add('inactive') }
function Invoke-ExamLabOwnedSshRemoval {
    $script:steps.Add('ssh')
    if ($script:sshConflict) {throw 'SSH conflict'}
    [pscustomobject]@{Status='Removed'}
}
function Invoke-ExamLabPreparationRestoreAsSystem {$script:steps.Add('settings')}
function Remove-ExamLabOwnedSharedPCExemptions {$script:steps.Add('exemptions')}
function Remove-ExamLabOwnedRecoveryAccount {$script:steps.Add('recovery')}
try {
    [IO.File]::WriteAllText((Join-Path $examLabStatePath 'settings-owned.json'),'fixture')
    $null=Invoke-ExamLabPreRollbackCleanup
    if (($script:steps -join ',') -cne 'stop-poll,proof,normal,inactive,ssh,settings,exemptions,recovery') {throw 'Cleanup ordering changed.'}
    $script:steps.Clear();$script:sshConflict=$true;$failed=$false
    try {$null=Invoke-ExamLabPreRollbackCleanup} catch {$failed=$true}
    if (-not $failed -or ($script:steps -join ',') -cne 'stop-poll,proof,normal,inactive,ssh') {throw 'Conflict did not stop cleanup before removing code.'}
    $source=[IO.File]::ReadAllText((Join-Path $PSScriptRoot '../../../setup/installer/Install-FromHttps.ps1.in'))
    $catch=$source.Substring($source.IndexOf("            Add-InstallPhase 'rollback'",[StringComparison]::Ordinal))
    if (-not $catch.Contains('Invoke-ExamLabInstallRecovery') -or $catch.Contains('Undo-ExamLabInstallChanges')) {throw 'Installer catch bypasses central recovery.'}
    $definition=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-ExamLabInstallRecovery'},$true)
    . ([ScriptBlock]::Create($definition.Extent.Text))
    $examLabInstallChangesPath=Join-Path $examLabStatePath 'installation-pending.json'
    [IO.File]::WriteAllText($examLabInstallChangesPath,'pending fixture')
    $script:committed=$false
    function Read-ExamLabInstallChanges {[pscustomobject]@{Committed=$script:committed}}
    function Undo-ExamLabInstallChanges {$script:steps.Add('undo')}
    $script:sshConflict=$false;$script:steps.Clear()
    $null=Invoke-ExamLabInstallRecovery
    if (($script:steps -join ',') -cne 'stop-poll,proof,normal,inactive,ssh,settings,exemptions,recovery,undo,inactive') {throw 'Repeated Apply recovery bypasses cleanup ordering.'}
    $script:sshConflict=$true;$script:steps.Clear();$failed=$false
    try {$null=Invoke-ExamLabInstallRecovery} catch {$failed=$true}
    if (-not $failed -or $script:steps.Contains('undo')) {throw 'Repeated Apply destroyed trusted code after conflict.'}
    $script:committed=$true;$script:steps.Clear()
    $null=Invoke-ExamLabInstallRecovery
    if (($script:steps -join ',') -cne 'undo,inactive') {throw 'Committed file cleanup reverted Windows preparation.'}
    $definition = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Write-ExamLabMaintenanceJson' }, $true)
    . ([ScriptBlock]::Create($definition.Extent.Text))
    $emptyReport = Join-Path $examLabStatePath 'empty-report.json'
    Write-ExamLabMaintenanceJson $emptyReport @()
    if ([IO.File]::ReadAllText($emptyReport) -cne '[]') { throw 'Пустой отчёт очистки должен сохраняться как JSON-массив.' }
    'PASS: repeated Apply pending recovery, committed cleanup and conflict before rollback.'
    'PASS: interrupted install restores Windows side effects before rollback; conflict preserves trusted code.'
} finally {Remove-Item $examLabStatePath -Recurse -Force}
