# Алгоритмы частичного удаления и SID ownership; Windows API заменены fixtures.

Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
. ([ScriptBlock]::Create((Read-ExamLabTestSource (Join-Path $PSScriptRoot '../../../windows/accounts/ExamLab.LocalAccounts.ps1'))))
$ast=(Get-ExamLabTestAst ((Join-Path $PSScriptRoot '../../../setup/maintenance/ExamLabMaintenance.Core.ps1')) ([ref]$null) ([ref]$null))
foreach ($name in 'Assert-ExamLabUninstallNormal','Remove-ExamLabOwnedRecoveryAccount') {
    $definition=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true)
    . ([ScriptBlock]::Create($definition.Extent.Text))
}
$examLabStatePath=Join-Path ([IO.Path]::GetTempPath()) ('exam-lab-partial-'+[Guid]::NewGuid().ToString('N'))
$examLabReportsPath=$examLabStatePath
[void][IO.Directory]::CreateDirectory($examLabStatePath)
$script:hasNormal=$false;$script:active=$false;$script:normalCalls=0;$script:inUse=$false
function Get-ExamLabTaskCheck($Name) {
    if ($Name -cne 'ExamLab-Local-normal') {throw 'Partial uninstall required an unrelated task.'}
    [pscustomobject]@{Exists=$script:hasNormal}
}
function Assert-ExamLabTaskCheck {}
function Assert-ExamLabInactive {if ($script:active) {throw 'Normal is required.'}}
function Assert-ExamLabNormalReport {}
function Invoke-ExamLabSystemTask { $script:normalCalls++;[pscustomobject]@{Normal=[pscustomobject]@{AutoLogon='Restored'}} }
function Read-ExamLabProtectedJson($Path) {Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json}
function Write-ExamLabMaintenanceJson($Path,$Value) {ConvertTo-Json -InputObject $Value -Depth 8 | Set-Content -LiteralPath $Path}
function Assert-ExamLabProtectedPath($Path) {if (-not (Test-Path -LiteralPath $Path)) {throw 'Fixture missing.'}}
function Get-LocalUser { $script:users }
function Remove-LocalUser($SID) {$script:users=@($script:users | Where-Object {$_.SID.Value -cne $SID})}
function Test-ExamLabRecoveryAccountInUse { $script:inUse }
try {
    $null=Assert-ExamLabUninstallNormal -Partial $true
    $null=Assert-ExamLabUninstallNormal -Partial $true
    if ($script:normalCalls) {throw 'Absent partial normal task was invoked.'}
    $script:active=$true;$failed=$false
    try {$null=Assert-ExamLabUninstallNormal -Partial $true} catch {$failed=$true}
    if (-not $failed) {throw 'Partial uninstall removed active policies.'}
    $script:active=$false
    $script:hasNormal=$true
    $null=Assert-ExamLabUninstallNormal -Partial $true
    if ($script:normalCalls -ne 1) {throw 'Existing normal task not used.'}
    $path=Join-Path $examLabStatePath 'recovery-identity.json'
    $identity=[pscustomobject]@{schema=1;id=('a'*32);sid='S-1-5-21-1-2-3-1001'}
    $owned=[pscustomobject]@{Name='ExamLab-Recovery';PrincipalSource='Local';Description=('ExamLabRecovery:'+('a'*32));SID=[pscustomobject]@{Value=$identity.sid}}
    $script:users=@($owned)
    Write-ExamLabMaintenanceJson $path $identity
    $script:inUse=$true;$failed=$false
    try {Remove-ExamLabOwnedRecoveryAccount} catch {$failed=$true}
    if (-not $failed -or -not $script:users.Count) {throw 'Active recovery identity removed.'}
    $script:inUse=$false
    $owned.Description='foreign description';$failed=$false
    try {Remove-ExamLabOwnedRecoveryAccount} catch {$failed=$true}
    if (-not $failed -or -not (Test-Path $path) -or -not $script:users.Count) {throw 'Foreign account removed.'}
    $owned.Description='ExamLabRecovery:'+('a'*32)
    Remove-ExamLabOwnedRecoveryAccount
    Remove-ExamLabOwnedRecoveryAccount
    if ($script:users.Count -or (Test-Path $path)) {throw 'Owned account remains.'}
    # Interrupted create: identity exists but account was never created.
    $identity.sid=$null
    Write-ExamLabMaintenanceJson $path $identity
    Remove-ExamLabOwnedRecoveryAccount
    if (Test-Path $path) {throw 'Interrupted create metadata remains.'}
    'PASS: interrupted/repeated partial cleanup, required normal, exact SID/name/description and active-user preservation.'
} finally {Remove-Item $examLabStatePath -Recurse -Force}

# Сквозной порядок важен: rollback удаляет установленный SSH helper.
$maintenanceText=[IO.File]::ReadAllText((Join-Path $PSScriptRoot '../../../setup/maintenance/ExamLabMaintenance.ps1'))
$maintenanceAst=[Management.Automation.Language.Parser]::ParseInput($maintenanceText,[ref]$null,[ref]$null)
$recoveryDefinition=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-ExamLabInstallRecovery'},$true)
$recoveryText=$recoveryDefinition.Extent.Text
if ($recoveryText.IndexOf('Invoke-ExamLabPreRollbackCleanup',[StringComparison]::Ordinal) -gt
    $recoveryText.IndexOf('Undo-ExamLabInstallChanges',[StringComparison]::Ordinal)) {throw 'Central recovery destroys code before cleanup.'}
$rollback=$maintenanceAst.Find({param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -ceq 'Invoke-ExamLabInstallRecovery'},$true)
$loadedHelper=$maintenanceAst.Find({param($n)
    $n -is [Management.Automation.Language.CommandAst] -and $n.InvocationOperator -eq 'Dot' -and
    $n.CommandElements.Count -eq 1 -and $n.CommandElements[0].Extent.Text -ceq '$localAccounts'
},$true)
if (-not $loadedHelper -or $loadedHelper.Extent.StartOffset -ge $rollback.Extent.StartOffset) {throw 'Recovery SID proof helper not loaded before rollback.'}
$definition=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-ExamLabOwnedSshRemoval'},$true)
. ([ScriptBlock]::Create($definition.Extent.Text))
$examLabStatePath=Join-Path ([IO.Path]::GetTempPath()) ('exam-lab-ssh-partial-'+[Guid]::NewGuid().ToString('N'))
$examLabReportsPath=$examLabStatePath
$examLabCodePath=Join-Path $examLabStatePath 'code'
[void][IO.Directory]::CreateDirectory($examLabCodePath)
$sshPath=Join-Path $examLabStatePath 'recovery-ssh.json'
$helper=Join-Path $examLabCodePath 'Prepare-ExamLabOpenSSH.ps1'
$sentinel=Join-Path $examLabStatePath 'invoked.txt'
$body='param($Action) if ($Action -cne ''Uninstall'') {throw ''Unexpected action''}; [IO.File]::AppendAllText('''+$sentinel.Replace("'","''")+''',''x''); [pscustomobject]@{Status=''Removed'';Residuals=@()}'
$script:sshOwnership=[pscustomobject]@{Trees=[pscustomobject]@{}}
function Read-ExamLabOwnership {$script:sshOwnership}
try {
    [IO.File]::WriteAllText($sshPath,'known state')
    [IO.File]::WriteAllText($helper,$body)
    $proof=[pscustomobject]@{'Prepare-ExamLabOpenSSH.ps1'=(Get-FileHash $helper -Algorithm SHA256).Hash}
    Add-Member -InputObject $script:sshOwnership.Trees -NotePropertyName $examLabCodePath -NotePropertyValue $proof
    if ((Invoke-ExamLabOwnedSshRemoval).Status -cne 'Removed') {throw 'Owned SSH removal was not invoked.'}
    # У нового helper принадлежность относится также к вынесенным библиотекам.
    [IO.File]::WriteAllText($helper,$body + "`n# remote/ssh/modules/Keys.ps1")
    $proof.'Prepare-ExamLabOpenSSH.ps1'=(Get-FileHash $helper -Algorithm SHA256).Hash
    foreach ($name in 'Keys','Ownership','Firewall','Service','Preparation') {
        $relative='remote/ssh/modules/' + $name + '.ps1'
        $dependency=Join-Path $examLabCodePath $relative
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $dependency))
        [IO.File]::WriteAllText($dependency,'# module fixture')
        Add-Member -InputObject $proof -NotePropertyName $relative.Replace('/','\') -NotePropertyValue (Get-FileHash $dependency -Algorithm SHA256).Hash
    }
    [IO.File]::AppendAllText((Join-Path $examLabCodePath 'remote/ssh/modules/Keys.ps1'),'# changed')
    $before=[IO.File]::ReadAllText($sentinel)
    $failed=$false;try {$null=Invoke-ExamLabOwnedSshRemoval} catch {$failed=$true}
    if (-not $failed -or [IO.File]::ReadAllText($sentinel) -cne $before) {throw 'Changed SSH library executed.'}
    # Subsequent rollback removed helper/state: repeated partial uninstall is harmless.
    Remove-Item $helper,$sshPath
    if ((Invoke-ExamLabOwnedSshRemoval).Status -cne 'NotOwned') {throw 'Repeated SSH removal required missing helper.'}
    [IO.File]::WriteAllText($sshPath,'known state')
    [IO.File]::WriteAllText($helper,$body+' # foreign change')
    $before=[IO.File]::ReadAllText($sentinel)
    $failed=$false
    try {$null=Invoke-ExamLabOwnedSshRemoval} catch {$failed=$true}
    if (-not $failed -or [IO.File]::ReadAllText($sentinel) -cne $before -or -not (Test-Path $helper)) {throw 'Changed SSH helper executed/deleted.'}
    [IO.File]::WriteAllText($helper,'param($Action) [pscustomobject]@{Status=''NeedsReview'';Residuals=@(''foreign SSH key'')}')
    $proof.'Prepare-ExamLabOpenSSH.ps1'=(Get-FileHash $helper -Algorithm SHA256).Hash
    $failed=$false
    try {$null=Invoke-ExamLabOwnedSshRemoval} catch {$failed=$true}
    if (-not $failed -or -not (Test-Path $helper) -or (Read-ExamLabProtectedJson (Join-Path $examLabReportsPath 'uninstall-ssh.json')).Status -cne 'NeedsReview') {throw 'NeedsReview did not preserve helper/report.'}
    [IO.File]::WriteAllText($helper,'param($Action) [pscustomobject]@{Status=''NeedsRestart'';Residuals=@(''Windows restart required'')}')
    $proof.'Prepare-ExamLabOpenSSH.ps1'=(Get-FileHash $helper -Algorithm SHA256).Hash
    $failed=$false
    try {$null=Invoke-ExamLabOwnedSshRemoval} catch {$failed=$true}
    if (-not $failed -or -not (Test-Path $helper) -or (Read-ExamLabProtectedJson (Join-Path $examLabReportsPath 'uninstall-ssh.json')).Status -cne 'NeedsRestart') {throw 'SSH restart requirement did not preserve helper/report.'}
    'PASS: SSH cleanup before rollback, trusted separate SID helper, partial repeat and changed-helper/NeedsReview preservation.'
} finally {Remove-Item $examLabStatePath -Recurse -Force}
