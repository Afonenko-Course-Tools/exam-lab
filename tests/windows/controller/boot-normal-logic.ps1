# Переносимый тест порядка восстановления; не подтверждает тайминг Winlogon.

Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference='Stop'
$ast = (Get-ExamLabTestAst ((Join-Path $PSScriptRoot '../../../windows/runtime/ExamLab.psm1')) ([ref]$null) ([ref]$null))
$definition = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-ExamLabBootNormal'}, $true)
. ([ScriptBlock]::Create($definition.Extent.Text))
$script:DataRoot = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory $script:DataRoot
function Test-ExistingFile($Path) { Test-Path -LiteralPath $Path }
function Assert-SafePath($Path) {}
function Write-ControllerJson($Path,$Value) { $Value | ConvertTo-Json | Set-Content -LiteralPath $Path }
$script:calls=0
$script:fail=$false
$script:pendingUsb=$false
$script:identityDrift=$false
function Set-ExamLabMode($Mode) {
    if ($Mode -cne 'normal') { throw 'Expected normal' }
    $script:calls++
    if ($script:fail) { throw 'Interrupted' }
    [pscustomobject]@{
        Prepared=$true; IdentityUnconfirmed=$script:identityDrift; Conflicts=@(); OwnSourceNormal=$true
        EffectiveMode=if ($script:pendingUsb) { 'Unconfirmed' } else { 'normal' }
        Components=[pscustomobject]@{Usb=[pscustomobject]@{EffectiveReadbackPending=$script:pendingUsb}}
        Normal=[pscustomobject]@{SourceCleanupCompleted=$true;Collection=[pscustomobject]@{Errors=@()};AutoLogon='Restored'}
    }
}
try {
    Invoke-ExamLabBootNormal '2026-12-09T10:00:00.000Z'
    Invoke-ExamLabBootNormal '2026-12-09T10:00:00.000Z'
    if ($script:calls -ne 1) { throw 'Same boot restarted normal' }
    $script:fail=$true
    try { Invoke-ExamLabBootNormal '2026-12-09T11:00:00.000Z'; throw 'Failure expected' } catch { if ($_.Exception.Message -ne 'Interrupted') { throw } }
    $script:fail=$false
    Invoke-ExamLabBootNormal '2026-12-09T11:00:00.000Z'
    Invoke-ExamLabBootNormal '2026-12-09T11:00:00.000Z'
    if ($script:calls -ne 3) { throw 'Interrupted normal was not retried exactly once' }
    $script:pendingUsb = $true
    Invoke-ExamLabBootNormal '2026-12-09T12:00:00.000Z'
    $marker = Join-Path $script:DataRoot 'controller-boot-normal.json'
    if ((Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json -DateKind String).BootUtc -cne '2026-12-09T12:00:00.000Z') {
        throw 'Ожидание USB readback после входа не должно блокировать локальный normal при загрузке.'
    }
    $script:identityDrift = $true
    try { Invoke-ExamLabBootNormal '2026-12-09T13:00:00.000Z'; throw 'Failure expected' }
    catch { if ($_.Exception.Message -cne 'Восстановление normal при загрузке не подтверждено.') { throw } }
    'PASS: новая загрузка восстанавливает normal, прерывание повторяется, рестарт в той же загрузке сохраняет сеанс.'
} finally { Remove-Item -LiteralPath $script:DataRoot -Recurse -Force }
