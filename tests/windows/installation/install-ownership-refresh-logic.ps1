# Публикация после SYSTEM prepare не должна перезаписывать его ownership.
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
$source=[IO.File]::ReadAllText((Join-Path $PSScriptRoot '../../../setup/installer/Install-FromHttps.ps1.in'))
$start=$source.IndexOf("        Add-InstallPhase 'publish-local-installation'",[StringComparison]::Ordinal)
$end=$source.IndexOf('        $systemChanges = $false',$start,[StringComparison]::Ordinal)
if ($start -lt 0 -or $end -lt 0) {throw 'Publish phase unavailable.'}
$publication=[ScriptBlock]::Create($source.Substring($start,$end-$start))
$ownership=[pscustomobject]@{Resources=[pscustomobject]@{}}
$script:diskOwnership=[pscustomobject]@{Resources=[pscustomobject]@{ExemptionForOrdinarySid='Created'}}
$script:reads=0;$script:writes=0
$examLabCodePath='code';$programFiles='programs';$examLabStatePath='state';$verifiedCode=@('code/file.ps1')
function Join-Path($Path,$ChildPath) {
    if (-not $Path) { $Path='fixture-desktop' }
    [IO.Path]::Combine($Path,$ChildPath)
}
function Add-InstallPhase {}
function Read-ExamLabOwnership {$script:reads++;return $script:diskOwnership}
function Assert-OwnershipFresh($Value) {
    if (-not $Value.Resources.PSObject.Properties['ExemptionForOrdinarySid'] -or
        $Value.Resources.ExemptionForOrdinarySid -cne 'Created') {throw 'SYSTEM ownership proof lost during publication.'}
    $script:writes++
}
function Install-PilotMoodleShortcut($Value) {Assert-OwnershipFresh $Value}
function Save-ExamLabOwnedTree($Value) {Assert-OwnershipFresh $Value}
function Save-ExamLabOwnedFile($Value) {Assert-OwnershipFresh $Value}
function Save-ExamLabAlertRegistration($Value) {Assert-OwnershipFresh $Value}
function Complete-ExamLabInstallation($Value) {Assert-OwnershipFresh $Value}
function Complete-ExamLabInstallChanges {}
& $publication
if ($script:reads -ne 1 -or $script:writes -lt 7) {throw 'Fresh ownership was not passed through all publication writers.'}
# Новый SYSTEM writer существует до этой фазы; старый объект выше не менялся по ссылке.
if ($ownership.Resources.PSObject.Properties['ExemptionForOrdinarySid']) {throw 'Fixture accidentally shared old/new state.'}
'PASS: fresh SYSTEM exemption ownership survives every parent publication writer.'
