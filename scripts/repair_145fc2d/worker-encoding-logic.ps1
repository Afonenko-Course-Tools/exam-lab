# Реальный дочерний pwsh и Tee-Object. Сведения о Windows и готовность PS7 подменены.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
. (Join-Path $PSScriptRoot '../../../setup/bootstrap/modules/Runtime.ps1')
function Get-CimInstance {
    [pscustomobject]@{ Architecture=9; ProductType=1; BuildNumber=19045; LastBootUpTime=[DateTime]::Now }
}
function Initialize-ExamLabPowerShell { return 0 }
function Test-PowerShellRuntimeMetadata { return $true }
function Out-Host {
    process { $script:screen.Add([string]$_) }
}
$work = Join-Path ([IO.Path]::GetTempPath()) ('exam lab ' + [Guid]::NewGuid().ToString('N'))
$nativeEntry = Join-Path $work 'worker.ps1'
$report = $work
$pwsh = (Get-Process -Id $PID).Path
$original = [Console]::OutputEncoding
try {
    [void][IO.Directory]::CreateDirectory($work)
    [IO.File]::WriteAllText($nativeEntry, @'
param([string]$WorkerDirectory)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
Write-Host 'Запись владения читается.'
[Console]::Error.WriteLine('Сбой — ёж')
exit 3
'@, [Text.UTF8Encoding]::new($true))
    foreach ($case in @('Check',866), @('Apply',1251), @('Verify',65001), @('Prefetch',866)) {
        $action, $page = $case
        $script:screen = [Collections.Generic.List[string]]::new()
        [Console]::OutputEncoding = [Text.Encoding]::GetEncoding($page)
        $result = Invoke-ExamLabPowerShellWorker
        if ([Console]::OutputEncoding.CodePage -ne $page) { throw "Не восстановлена кодировка $page." }
        if ($result -ne 3) { throw "Изменился код завершения для $action." }
        $log = [IO.File]::ReadAllText((Join-Path $report 'powershell-console.log'))
        foreach ($expected in 'Запись владения читается.', 'Сбой — ёж') {
            if (-not $log.Contains($expected) -or -not ($screen -join ' ').Contains($expected)) {
                throw "Текст повреждён в режиме $action, страница $page."
            }
        }
    }
    $action = 'Apply'
    $release = 'a' * 40
    function Assert-ExamLabProtectedPath {}
    [IO.File]::WriteAllText($nativeEntry, 'exit 0')
    $completion = Join-Path $report 'install-completed.json'
    foreach ($version in '', ('b' * 40), $release) {
        if ($version) { @{Action='Apply';Release=$version} | ConvertTo-Json | Set-Content $completion }
        try {
            $code = Invoke-ExamLabPowerShellWorker
        } catch {
            if ($version -eq $release -or $_.Exception.Message -notmatch 'подтвержд') { throw }
            continue
        }
        if ($version -ne $release -or $code -ne 0) { throw 'Неверная проверка нулевого кода дочернего Apply.' }
    }
} finally {
    [Console]::OutputEncoding = $original
    if ([IO.Directory]::Exists($work)) { [IO.Directory]::Delete($work, $true) }
}
'PASS: передача русских сообщений и ошибок pwsh в консоль и журнал при CP866, CP1251 и UTF-8.'
