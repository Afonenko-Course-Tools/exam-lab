# Переносимый тест настоящих выражений разбора HTTP header и допуска exam; Windows не испытывается.

Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$module = (Get-ExamLabTestAst ((Join-Path $PSScriptRoot '../../../windows/controller/ExamLab.Controller.psm1')) ([ref]$null) ([ref]$null))
$header = $module.Find({ param($n)
    $n -is [Management.Automation.Language.IfStatementAst] -and
    $n.Extent.Text.StartsWith("if (`$response.Headers.Contains('X-ExamLab-Assignment-Boot'))")
}, $true)
if (-not $header) { throw 'Не найден разбор boot header.' }
$parseHeader = [scriptblock]::Create('param($response); $assignmentBoot=$null; ' + $header.Extent.Text + '; $assignmentBoot')
$main = (Get-ExamLabTestAst ((Join-Path $PSScriptRoot '../../../windows/runtime/ExamLab.psm1')) ([ref]$null) ([ref]$null))
$guard = $main.Find({ param($n)
    $n -is [Management.Automation.Language.IfStatementAst] -and
    $n.Extent.Text.StartsWith("if (`$assignment.mode -ceq 'exam' -and `$response.AssignmentBootUtc -cne `$bootUtc)")
}, $true)
if (-not $guard) { throw 'Не найден допуск текущей загрузки.' }
$check = [scriptblock]::Create('param($assignment,$response,$bootUtc); ' + $guard.Extent.Text)
function Assert-Rejected([scriptblock]$Operation) {
    $rejected=$false
    try { & $Operation } catch { $rejected=$true }
    if (-not $rejected) { throw 'Недопустимый boot допущен.' }
}
$boot = '2026-12-09T12:30:45.123Z'
$http = [Net.Http.HttpResponseMessage]::new()
try {
    if (& $parseHeader $http) { throw 'Отсутствующий header не должен создавать boot.' }
    $null = $http.Headers.TryAddWithoutValidation('X-ExamLab-Assignment-Boot', $boot)
    if ((& $parseHeader $http) -cne $boot) { throw 'Корректный header изменён.' }
    $null = $http.Headers.Remove('X-ExamLab-Assignment-Boot')
    $null = $http.Headers.TryAddWithoutValidation('X-ExamLab-Assignment-Boot', @($boot, $boot))
    Assert-Rejected { & $parseHeader $http }
    $null = $http.Headers.Remove('X-ExamLab-Assignment-Boot')
    $null = $http.Headers.TryAddWithoutValidation('X-ExamLab-Assignment-Boot', 'not-a-boot')
    Assert-Rejected { & $parseHeader $http }
    foreach ($wrongBoot in @($null, '2026-12-09T11:30:45.123Z')) {
        Assert-Rejected { & $check ([pscustomobject]@{mode='exam'}) ([pscustomobject]@{AssignmentBootUtc=$wrongBoot}) $boot }
    }
    & $check ([pscustomobject]@{mode='exam'}) ([pscustomobject]@{AssignmentBootUtc=$boot}) $boot
    & $check ([pscustomobject]@{mode='normal'}) ([pscustomobject]@{AssignmentBootUtc=$null}) $boot
    'PASS: корректный boot принимается; отсутствующий, чужой, повторный и повреждённый header не допускают exam.'
} finally { $http.Dispose() }
