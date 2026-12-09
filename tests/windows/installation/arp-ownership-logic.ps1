# Только короткий applied footprint ARP; посторонние registry values не теряются.

Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference='Stop';Set-StrictMode -Version 2
$ast=(Get-ExamLabTestAst ((Join-Path $PSScriptRoot '../../../setup/maintenance/ExamLabMaintenance.Core.ps1')) ([ref]$null) ([ref]$null))
foreach ($name in 'Get-ExamLabOwnedArpCheck','Remove-ExamLabOwnedArp','Publish-ExamLabInstallation') {
    $definition=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true)
    . ([ScriptBlock]::Create($definition.Extent.Text))
}
$examLabArpKey='fixture-arp';$examLabReportsPath='/tmp';$examLabCodePath='code'
$script:present=$true;$script:deleted=$false;$script:owned=$true
$values=[ordered]@{DisplayName='ExamLab';NoModify=1}
$key=[pscustomobject]@{SubKeyCount=0;Values=$values}
$key | Add-Member ScriptMethod GetValueNames { @($this.Values.Keys) }
$key | Add-Member ScriptMethod GetValueKind {param($n) if ($this.Values[$n] -is [string]) {'String'} else {'DWord'} }
$key | Add-Member ScriptMethod GetValue {param($n) $this.Values[$n]}
$key | Add-Member ScriptMethod Dispose {}
function Test-Path { $script:present }
function Get-Item { $key }
function Assert-ExamLabArp {}
function Test-ExamLabOwnedResource {$script:owned}
function Write-ExamLabMaintenanceJson($Path,$Value) {$script:report=$Value}
function Remove-Item {$script:present=$false;$script:deleted=$true}
$ownership=[pscustomobject]@{ArpApplied=[pscustomobject]@{DisplayName='ExamLab';NoModify=1};ArpBefore=[pscustomobject]@{DisplayName=[pscustomobject]@{Present=$false;Kind=$null;Value=$null};NoModify=[pscustomobject]@{Present=$false;Kind=$null;Value=$null}}}
$values.ForeignSetting='keep'
if ((Remove-ExamLabOwnedArp $ownership) -or $deleted -or $report.Status -cne 'Conflict') {throw 'Foreign ARP value was removed.'}
$values.Remove('ForeignSetting');$values.NoModify=0
if ((Remove-ExamLabOwnedArp $ownership) -or $deleted) {throw 'Changed applied ARP value was removed.'}
$values.NoModify=1;$key.SubKeyCount=1
if ((Remove-ExamLabOwnedArp $ownership) -or $deleted) {throw 'ARP subtree was removed.'}
$key.SubKeyCount=0
if (-not (Remove-ExamLabOwnedArp $ownership) -or -not $deleted) {throw 'Exact created ARP entry was not removed.'}
if (-not (Remove-ExamLabOwnedArp $ownership) -or $report.Status -cne 'Absent') {throw 'Repeated ARP removal not idempotent.'}
'PASS: exact ARP applied footprint, foreign values/subkeys preserved, repeated removal.'

function Read-ExamLabInstallChanges {$null}
function Get-ExamLabArpCommand {'known-command'}
$script:present=$true;$script:deleted=$false
$legacy=[pscustomobject]@{}
$failed=$false;try {Publish-ExamLabInstallation $legacy 'new-version'} catch {$failed=$_.Exception.Message -like '*uninstall entry changed*'}
if (-not $failed -or $deleted -or $legacy.PSObject.Properties['ArpBefore']) {throw 'Legacy ARP original/applied values were blindly adopted.'}
$script:owned=$false
$failed=$false;try {Publish-ExamLabInstallation $ownership 'new-version'} catch {$failed=$_.Exception.Message -like '*reused or unowned*'}
if (-not $failed -or $deleted -or $values.NoModify -ne 1) {throw 'Enable rewrote reused ARP outside a journal.'}
'PASS: missing applied proof and reused ARP rejected before journal-free Enable writes.'
