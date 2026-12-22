$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/../../../windows/runtime/modules/StrictPrograms.ps1"
. "$PSScriptRoot/../../../setup/inventory/modules/GuestApplications.ps1"
& {
    $old=$env:SystemRoot
    try {
        $env:SystemRoot='C:\Windows'
        function Get-Process {
            [pscustomobject]@{SessionId=1;UserName='a';ProcessName='explorer';Path='C:\Windows\explorer.exe'}
            [pscustomobject]@{SessionId=1;UserName='b';ProcessName='system';Path='C:\Windows\other.exe'}
            [pscustomobject]@{SessionId=2;UserName='a';ProcessName='other';Path='C:\Windows\other.exe'}
            [pscustomobject]@{SessionId=1;UserName='a';ProcessName='app';Path='C:\Program Files\Test\app.exe'}
        }
        $items=@(Get-GuestDesktopImages)
        if ($items.Count -ne 2 -or $items[1].ExecutablePath -notlike '*\app.exe') {throw 'Процессы другого сеанса'}
    } finally { $env:SystemRoot=$old }
}
$allowed=@(Get-GuestExamExecutables)
foreach ($path in $allowed) { if ((Get-GuestAppDecision $path $allowed) -ne 'allow') {throw $path} }
foreach ($path in 'C:\Program Files (x86)\ABBYY Lingvo x6\LvAgent.exe','C:\Program Files (x86)\Skillbrains\lightshot\5.5.0.7\Lightshot.exe') {
    if ((Get-GuestAppDecision $path $allowed) -ne 'close') {throw $path}
}
foreach ($path in 'C:\Program Files\Vendor\bin\app.exe','C:\Program Files (x86)\VMware\VMware Workstation\vmware-tray.exe',
    'C:\Program Files\Vendor\..\app.exe','C:\Program Files\ossec-agent\service.exe',
    'C:\Program Files\Vendor\app:other.exe','C:\Program Files\Microsoft\foo.exe','C:\Program Files\Vendor\A~1.exe',
    'C:\Program Files\JetBrains\Other.exe','C:\Users\private\notes.exe','\\unc\share\tool.exe','C:\Windows\System32\other.exe','') {
    if ((Get-GuestAppDecision $path $allowed) -ne 'review') {throw "Опасное завершение $path"}
}
if ((Get-GuestAppDecision 'C:\Windows\System32\igfxTray.exe' $allowed) -ne 'helper') {throw 'Драйвер'}
if ((Get-GuestAppDecision 'C:\Windows\System32\userinit.exe' $allowed) -ne 'wait') {throw 'Не распознано начало входа'}
if ((Get-GuestAppDecision 'C:\Temp\userinit.exe' $allowed) -ne 'review') {throw 'Распознавание только по имени'}
if (Get-GuestStartupImage 'C:\Program Files\App\app.exe /flag') {throw 'Неоднозначная команда'}
function Get-GuestDesktopImages { foreach ($path in 'C:\Windows\explorer.exe','C:\Users\private\notes.exe','C:\Windows\System32\igfxTray.exe',$null) { [pscustomobject]@{ExecutablePath=$path} } }
function Get-GuestCommonStartup {}
function Get-GuestStartupFolder {}
function Get-GuestProfileStartup {}
function Get-GuestLoadedStartup { [pscustomobject]@{ExecutablePath='C:\Users\private\notes.exe';Scope='Run'} }
function Get-GuestMachineStartup { [pscustomobject]@{ExecutablePath=$candidate;Scope='Run';Direct=$direct} }
function Get-GuestStartupTasks { [pscustomobject]@{ExecutablePath='C:\Windows\System32\cmd.exe';Scope='system'} }
function Get-GuestServices {
    [pscustomobject]@{ExecutablePath='C:\Program Files\Vendor\bin\app.exe';Scope='Auto/Running'}
    [pscustomobject]@{ExecutablePath='C:\Windows\System32\svchost.exe';Scope='Manual/Running'}
}
function Assert-StrictTrustedFiles { $script:verified=$true }
$candidate='C:\Windows\System32\SecurityHealthSystray.exe'
$direct=$true
$script:verified=$false
Assert-StrictStartup
if (!$verified) { throw 'Пропущена проверка пути' }
$report=Get-GuestApplicationInventory
if ($report.incomplete -or $report.counts.systemCandidate -ne 1 -or $report.startupReview -ne 3 -or
    $report.services.auto -ne 1 -or $report.services.running -ne 2 -or $report.services.review -ne 1 -or
    $report.counts.review -ne 5 -or $report.counts.allow -ne 1 -or $report.counts.helper -ne 1) {throw ($report|ConvertTo-Json -Depth 6)}
if (($report|ConvertTo-Json -Depth 6) -match 'private|notes|secret|Vendor|C:\\') {throw 'Лишние данные в отчёте'}
function Assert-StartupRefused {
    $failed=$false
    try { Assert-StrictStartup } catch { $failed=$true }
    if (!$failed) { throw 'Неизвестный автозапуск допущен' }
}
$direct=$false
Assert-StartupRefused
$direct=$true
foreach ($candidate in 'C:\Windows\System32\cmd.exe','C:\Users\private\SecurityHealthSystray.exe',
    'C:\Program Files\PowerShell\7\pwsh.exe','C:\Windows\System32\..\System32\SecurityHealthSystray.exe',$null) {
    Assert-StartupRefused
    if ((Get-GuestApplicationInventory).sharedReview -ne 1) { throw 'Пропуск общего автозапуска' }
}
$candidate='C:\Windows\System32\SecurityHealthSystray.exe'
function Get-GuestCommonStartup { [pscustomobject]@{ExecutablePath=$null;Issue='startup-entry-review'} }
Assert-StartupRefused
function Get-GuestServices {throw 'private'}
$report=Get-GuestApplicationInventory
if (!$report.incomplete -or 'service-unavailable' -notin $report.issues) {throw 'Не обнаружена недоступность источника'}
'PASS: прогноз Guest, автозапуск, приватность, задания и службы.'
& {
    $light='C:\Program Files (x86)\Skillbrains\lightshot\Lightshot.exe'
    $lingvo='"C:\Program Files (x86)\ABBYY Lingvo x6\LvAgent.exe" /STARTUP'
    function Test-Path { $collision }
    $collision=$false
    if ((Get-GuestOptionalStartup $light) -ne $light -or !(Get-GuestOptionalStartup $lingvo)) {throw 'Пропущено приложение'}
    foreach ($command in "$lingvo extra","$light /flag",($light -replace 'lightshot.exe','other.exe')) {
        if (Get-GuestOptionalStartup $command) {throw 'Опасное разрешение запуска'}
    }
    $collision=$true
    if (Get-GuestOptionalStartup $light) {throw 'Неоднозначный путь'}
    function Get-AuthenticodeSignature { [pscustomobject]@{Status='NotSigned'} }
    $rejected=$false
    try { Assert-GuestOptionalPublisher $light } catch { $rejected=$true }
    if (!$rejected) {throw 'Пропуск проверки издателя'}
}
