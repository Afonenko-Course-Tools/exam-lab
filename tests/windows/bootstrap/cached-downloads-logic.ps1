# Проверка удаления закреплённых загрузок, без Windows ACL.

Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
$ast=(Get-ExamLabTestAst ((Join-Path $PSScriptRoot '../../../setup/maintenance/ExamLabMaintenance.Core.ps1')) ([ref]$null) ([ref]$null))
foreach ($name in 'Save-ExamLabCachedDownloads','Remove-ExamLabCachedDownloads') {
    $definition=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true)
    . ([ScriptBlock]::Create($definition.Extent.Text))
}
$bootstrap = Get-ExamLabTestAst (Join-Path $PSScriptRoot '../../../setup/bootstrap/modules/Artifacts.ps1') ([ref]$null) ([ref]$null)
foreach ($name in 'Get-SuppliedArtifact','Save-Artifact','Test-Artifact') {
    $definition = $bootstrap.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name }, $true)
    . ([ScriptBlock]::Create($definition.Extent.Text))
}
$examLabReportsPath=Join-Path ([IO.Path]::GetTempPath()) ('exam-lab-downloads-'+[Guid]::NewGuid().ToString('N'))
$cache=Join-Path $examLabReportsPath 'Downloads'
[void][IO.Directory]::CreateDirectory($cache)
function Assert-ExamLabProtectedPath($Path) {if (-not (Test-Path -LiteralPath $Path)) {throw 'Fixture path absent.'}}
function Read-ExamLabProtectedJson($Path) {Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json}
function Write-ExamLabMaintenanceJson($Path,$Value) {ConvertTo-Json -InputObject $Value -Depth 8 | Set-Content -LiteralPath $Path}
function Invoke-ArtifactCacheCommit([scriptblock]$Commit) { & $Commit }
try {
    $file=Join-Path $cache 'known.msi'
    $sourceDirectory = Join-Path $examLabReportsPath 'media'
    [void][IO.Directory]::CreateDirectory((Join-Path $sourceDirectory 'tools'))
    $package = Join-Path $sourceDirectory 'tools/known.msi'
    [IO.File]::WriteAllText($package, 'known installer')
    (Get-Item -LiteralPath $package).IsReadOnly = $true
    $toolPath = 'fixture/tools'
    $artifact = [pscustomobject]@{Name='known.msi'; Tool=$true; Bytes=(Get-Item $package).Length; SHA256=(Get-FileHash $package -Algorithm SHA256).Hash}
    Save-Artifact $artifact
    if ((Get-Item -LiteralPath $file).IsReadOnly -or -not (Get-Item -LiteralPath $package).IsReadOnly) {
        throw 'Импорт должен снять ReadOnly с собственной копии и сохранить исходный файл.'
    }
    Save-ExamLabCachedDownloads @($artifact)
    Save-ExamLabCachedDownloads @($artifact)
    if (@(Read-ExamLabProtectedJson (Join-Path $examLabReportsPath 'downloads-owned.json')).Count -ne 1) {throw 'Repeated capture duplicated artifact.'}
    $partial=Join-Path $cache "$($artifact.Name).$($artifact.SHA256).partial"
    [IO.File]::WriteAllText($partial,'partial')
    $foreign=Join-Path $cache 'unrelated.msi'
    [IO.File]::WriteAllText($foreign,'foreign file')
    Remove-ExamLabCachedDownloads
    if ((Test-Path $file) -or (Test-Path $partial) -or -not (Test-Path $foreign)) {throw 'Owned cleanup crossed its scope.'}
    Remove-ExamLabCachedDownloads
    [IO.File]::WriteAllText($file,'changed')
    Remove-ExamLabCachedDownloads
    $report=Read-ExamLabProtectedJson (Join-Path $examLabReportsPath 'uninstall-downloads.json')
    if (-not (Test-Path $file) -or ($report | Where-Object Path -ceq $file).Status -cne 'Retained') {throw 'Changed download not preserved and reported.'}
    'PASS: successful/partial download cleanup, repeated removal and foreign content preservation.'
} finally {Remove-Item $examLabReportsPath -Recurse -Force}
