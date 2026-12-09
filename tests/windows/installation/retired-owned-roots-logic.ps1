# Только выбор точных owned root fingerprints; настоящий store здесь не изменяется.

Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference='Stop';Set-StrictMode -Version 2
$ast=(Get-ExamLabTestAst ((Join-Path $PSScriptRoot '../../../setup/maintenance/ExamLabMaintenance.Core.ps1')) ([ref]$null) ([ref]$null))
$definition=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-ExamLabRetiredRootCandidates'},$true)
. ([ScriptBlock]::Create($definition.Extent.Text))
$certificates=@(foreach ($n in 1..5) {[pscustomobject]@{RawData=[byte[]]@($n);Id=$n}})
$pins=@($certificates | ForEach-Object {[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($_.RawData))})
$ownership=[pscustomobject]@{Roots=[pscustomobject]@{}}
foreach ($n in 0..3) {Add-Member -InputObject $ownership.Roots -NotePropertyName $pins[$n] -NotePropertyValue $(if ($n -eq 3) {'Reused'} else {'Created'})}
# Keep controller + LTI issuer, remove only the retired Created root.
$candidates=@(Get-ExamLabRetiredRootCandidates $ownership $certificates @($pins[0].ToLowerInvariant(),$pins[1]))
if ($candidates.Count -ne 1 -or $candidates[0].Id -ne 3) {throw 'Retirement crossed current controller/LTI, reused or foreign roots.'}
$ownership.Roots.PSObject.Properties.Remove($pins[2])
if (@(Get-ExamLabRetiredRootCandidates $ownership $certificates @($pins[0],$pins[1])).Count) {throw 'Repeated retirement adopted unowned root.'}
'PASS: exact owned root retirement retains active controller/LTI, reused and foreign certificates.'
