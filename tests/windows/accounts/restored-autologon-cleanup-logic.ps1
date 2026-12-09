# Только journal cleanup/rollback format, никаких Winlogon writes.

Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference='Stop';Set-StrictMode -Version 2
$ast=(Get-ExamLabTestAst ((Join-Path $PSScriptRoot '../../../setup/maintenance/ExamLabMaintenance.Core.ps1')) ([ref]$null) ([ref]$null))
foreach ($name in 'Assert-ExamLabRestoredAutoLogonRecord','Remove-ExamLabInactiveLocalData','Invoke-ExamLabPreRollbackCleanup') {
    $definition=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true)
    . ([ScriptBlock]::Create($definition.Extent.Text))
}
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('exam-lab-restored-auto-'+[Guid]::NewGuid().ToString('N'))
$examLabStatePath=Join-Path $temporary 'state';$examLabReportsPath=Join-Path $temporary 'reports'
[void][IO.Directory]::CreateDirectory($examLabStatePath);[void][IO.Directory]::CreateDirectory($examLabReportsPath)
function Assert-ExamLabProtectedPath($Path) {if (-not (Test-Path -LiteralPath $Path)) {throw 'Fixture missing.'}}
function Read-ExamLabProtectedJson($Path) {Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json}
function Write-ExamLabMaintenanceJson($Path,$Value) {ConvertTo-Json -InputObject $Value -Depth 10 | Set-Content -LiteralPath $Path}
function Suspend-ExamLabPolling {}
function Get-ExamLabTaskCheck {[pscustomobject]@{Exists=$true}}
function Assert-ExamLabTaskCheck {}
function Invoke-ExamLabSystemTask {[pscustomobject]@{OwnSourceNormal=$true;Conflicts=@();Normal=[pscustomobject]@{SourceCleanupCompleted=$true;AutoLogon='Restored';Collection=[pscustomobject]@{Errors=@()}}}}
function Assert-ExamLabInactive {}
function Invoke-ExamLabOwnedSshRemoval {[pscustomobject]@{Status='NotOwned'}}
function Remove-ExamLabOwnedSharedPCExemptions {}
function Remove-ExamLabOwnedRecoveryAccount {}
function New-RestoredAutoRecord {
    [pscustomobject]@{Schema=2;Sid='S-1-5-21-1-2-3-1001';UserName='ordinary';DomainName=$null;Force=$null;Pause=$null;GuestName=$null
        Values=[pscustomobject]@{
            AutoAdminLogon=[pscustomobject]@{Original=[pscustomobject]@{Present=$true;Kind='String';Value='1'};Applied=[pscustomobject]@{Present=$true;Kind='String';Value='1'}}
            DefaultUserName=[pscustomobject]@{Original=[pscustomobject]@{Present=$true;Kind='String';Value='ordinary'};Applied=[pscustomobject]@{Present=$true;Kind='String';Value='ordinary'}}}}
}
try {
    $path=Join-Path $examLabStatePath 'autologon-owned.json'
    $record=New-RestoredAutoRecord
    Write-ExamLabMaintenanceJson $path $record
    $null=Invoke-ExamLabPreRollbackCleanup
    $baseline=Read-ExamLabProtectedJson $path
    if ($baseline.Schema -ne 1 -or @($baseline.PSObject.Properties).Count -ne 7 -or $baseline.UserName -cne 'ordinary' -or $null -ne $baseline.Pause) {throw 'Restored schema2 not preserved in old-code baseline format.'}
    Write-ExamLabMaintenanceJson $path (New-RestoredAutoRecord)
    Remove-ExamLabInactiveLocalData ([pscustomobject]@{Trees=[pscustomobject]@{}})
    if (Test-Path -LiteralPath $path) {throw 'Successful uninstall retained restored schema2.'}
    $record=New-RestoredAutoRecord;$record.Values.AutoAdminLogon.Applied.Value='0'
    Write-ExamLabMaintenanceJson $path $record
    Remove-ExamLabInactiveLocalData ([pscustomobject]@{Trees=[pscustomobject]@{}})
    if (-not (Test-Path -LiteralPath $path)) {throw 'Unrestored flag journal deleted.'}
    $report=Read-ExamLabProtectedJson (Join-Path $examLabReportsPath 'uninstall-local-data.json')
    if (($report | Where-Object Path -ceq $path).Status -notcontains 'Retained') {throw 'Conflict omitted from report.'}
    $record=New-RestoredAutoRecord;$record.Values.DefaultUserName.Applied.Value='foreign'
    $failed=$false;try {Assert-ExamLabRestoredAutoLogonRecord $record} catch {$failed=$true}
    if (-not $failed) {throw 'Foreign username accepted as restored.'}
    $record=New-RestoredAutoRecord;$record.DomainName='foreign-domain'
    $failed=$false;try {Assert-ExamLabRestoredAutoLogonRecord $record} catch {$failed=$true}
    if (-not $failed) {throw 'Foreign domain accepted for old-code baseline.'}
    $tampered=[pscustomobject]@{Schema=1;Pause=$null;Foreign='keep'}
    $failed=$false;try {Assert-ExamLabRestoredAutoLogonRecord $tampered} catch {$failed=$true}
    if (-not $failed) {throw 'Unknown schema1 shape accepted for cleanup.'}
    Assert-ExamLabRestoredAutoLogonRecord $baseline
    'PASS: strict schema2 uninstall cleanup, unresolved values retained, restored schema1 baseline preserved for file rollback.'
} finally {Remove-Item $temporary -Recurse -Force}
