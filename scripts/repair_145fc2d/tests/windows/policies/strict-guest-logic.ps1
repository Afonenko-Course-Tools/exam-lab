# Проверка связки контроллера с компонентами. Системные вызовы заменены моделями.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. "$PSScriptRoot/../../../windows/runtime/modules/StrictPrograms.ps1"
. "$PSScriptRoot/../../../windows/runtime/modules/StrictGuest.ps1"
$script:DataRoot=$PSScriptRoot
$script:LtiClientLoaded=$true
$script:revoked=0
$script:files=$true
$script:apps=$true
$script:changes=0
$targetGuest=[pscustomobject]@{GuestSid='sid';SessionId=4;GuestSessionId='session';BootUtc='boot';Revision=1}
$assignment=[pscustomobject]@{mode='exam';deviceId='test-seat';examId='strict-java'}
function Get-ExamLabControllerGuestBinding { $targetGuest }
function Get-CimInstance { [pscustomobject]@{Name='extra';ExecutablePath=$script:running} }
function Invoke-CimMethod { [pscustomobject]@{ReturnValue=0;Sid='sid'} }
$script:running='one'
function Assert-StrictStartup {}
function Get-ExamLabGuestPolicyPlan { [pscustomobject]@{AllowedExe=@('one');VolumeId='volume';DataRoot='E:\';DeniedPaths=@('path')} }
function Get-ControllerConsoleLogon { [pscustomobject]@{ Sid='sid';SessionId=4;AuthenticationId=72 } }
function Clear-SharedReadAudit {}
function Clear-StrictPreparation {}
function Set-PreparationProgress {}
function Test-ExistingFile { $false }
function Enable-StrictGuestFiles([scriptblock]$ValidateGuest) { if (!(& $ValidateGuest)) { throw 'SID' }; $script:changes++ }
function Enable-StrictGuestApps([scriptblock]$ValidateGuest) { if (!(& $ValidateGuest)) { throw 'SID' }; $script:changes++ }
function Test-StrictGuestFiles { $script:files }
function Test-StrictGuestApps { $script:apps }
function Clear-ExamLabLtiProofsUnderLock { $script:revoked++ }
function Disable-StrictGuestFiles { throw 'ACL' }
function Disable-StrictGuestApps { $script:changes++ }
Assert-StrictGuest $assignment $targetGuest -Apply
if ($changes -ne 2 -or $revoked) {throw 'Пропуск ограничений'}
foreach ($failure in 'apps','files','session','running') {
    if ($failure -eq 'running') { $script:running='extra' }
    $script:apps=$failure -ne 'apps'
    $script:files=$failure -ne 'files'
    $expected=$targetGuest.PSObject.Copy()
    if ($failure -eq 'session') {$expected.Revision=2}
    $rejected=$false
    try { Assert-StrictGuest $assignment $expected } catch { $rejected=$true }
    if (!$rejected) {throw "Не закрыт допуск: $failure"}
}
if ($revoked -ne 4) {throw 'Пропуск отзыва сертификата'}
try { Clear-StrictGuest; throw 'Пропущен сбой очистки' } catch { if ($_.Exception.Message -ne 'ACL') { throw } }
if ($changes -ne 3) {throw 'После сбоя ACL не сняты правила запуска'}
$assignment.deviceId='other'
$assignment.examId='java'
if (!(Test-StrictAssignment $assignment)) {throw 'Пропуск ограничений для экзамена без префикса'}
if (Test-StrictAssignment ([pscustomobject]@{mode='normal'})) {throw 'Ограничения в normal'}
$assignment.examId='java-physical-exam-any'
if (!(Test-StrictAssignment $assignment)) {throw 'Пропуск нового запуска'}
& {
    $script:planReads=0
    $script:running='one'
    $script:files=$script:apps=$true
    function Get-ExamLabGuestPolicyPlan {
        $script:planReads++
        [pscustomobject]@{
            AllowedExe=@('one'); VolumeId='volume'; DeniedPaths=@('path')
            DataRoot=if ($script:planReads -eq 1) {'E:\'} else {'F:\'}
        }
    }
    try { Assert-StrictGuest $assignment $targetGuest -Apply; throw 'Пропущена смена буквы' }
    catch { if ($_.Exception.Message -notmatch 'Область файловой политики') { throw } }
}
'PASS: проверка обоих компонентов, смены сеанса и независимой очистки.'

# Даже совпадение временного имени с шаблоном при наличии в ordinary не даёт прав на изменение.
. "$PSScriptRoot/../../../windows/runtime/modules/Observation.ps1"
$script:ConfigFile=Join-Path $PSScriptRoot '../../../examples/pc.example.json'
$script:SharedPcGuestName='^shpctac[a-f0-9]{5}$'
$script:testSid='S-1-5-21-1-2-3-1018'
function Get-ControllerConsoleLogon { [pscustomobject]@{ Sid=$script:testSid } }
function Get-ExamLabAdministratorSids { 'S-1-5-18' }
function Assert-SafePath {}
function Test-ExamNetworkConfig {}
function Test-DeclaredConfig { [pscustomobject]@{OrdinaryAccounts=@([pscustomobject]@{Sid=$script:testSid})} }
function Get-LocalUser { [pscustomobject]@{Name='shpctac0fffa';Enabled=$true} }
function Get-ExamLabGuestCreationEvent { throw 'Проверка события до исключения обычного SID' }
if ($IsWindows) {
    if ((Get-ExamLabActiveGuest ([datetime]::UtcNow)).Status -ne 'GuestListedAsOrdinary') {throw 'Пропущен обычный SID'}
} else {
    $source=(Get-Command Get-ExamLabActiveGuest).Definition
    if ($source.IndexOf('OrdinaryAccounts.Sid') -lt 0 -or $source.IndexOf('OrdinaryAccounts.Sid') -gt $source.IndexOf('Get-ExamLabGuestCreationEvent')) {throw 'Нет раннего исключения обычного SID'}
}

& {
    $script:stillRunning = $false
    function Get-ExamLabControllerGuestBinding { $targetGuest }
    function Get-CimInstance($ClassName,$Filter) {
        if ($Filter -like 'SessionId=*') { [pscustomobject]@{ProcessId=17;ExecutablePath='one'} }
        if ($script:stillRunning -or $Filter -like 'SessionId=*') { [pscustomobject]@{ProcessId=19;ExecutablePath='extra'} }
    }
    function Invoke-CimMethod($InputObject) {
        if ($InputObject.ProcessId -eq 19) { throw 'Owner unknown' }
        [pscustomobject]@{ReturnValue=0;Sid='sid'}
    }
    Assert-StrictRunningApps sid @('one')
    $script:stillRunning = $true
    try { Assert-StrictRunningApps sid @('one'); throw 'Пропущен живой процесс' }
    catch { if ($_.Exception.Message -ne 'Owner unknown') { throw } }
}
'PASS: завершившийся процесс не мешает допуску, живой без владельца блокирует.'

& {
    $script:attempts=0
    function Assert-StrictGuest($Assignment,$Guest,[switch]$Apply) {
        $script:attempts++
        if (!$Apply -or $script:attempts -eq 1) {throw 'ACL'}
    }
    foreach ($i in 1,2) {
        try { Confirm-StrictObservation $assignment $targetGuest; throw 'Ложный допуск' }
        catch {if ($_.Exception.Message -ne 'ACL') {throw}}
    }
    if ($script:attempts -ne 1) {throw 'Повтор дорогого обхода без паузы'}
    $next=$targetGuest.PSObject.Copy()
    $next.GuestSessionId='new'
    Confirm-StrictObservation $assignment $next
    Confirm-StrictObservation $assignment $next
    if ($script:attempts -ne 3) {throw 'Перенос отказа или повторное использование допуска'}
}
'PASS: отложена только повторная проверка неготового входа.'

& {
    $path='C:\Program Files (x86)\ABBYY Lingvo x6\LvAgent.exe'
    $time=[datetime]::UtcNow
    $row=[pscustomobject]@{ProcessId=17;SessionId=4;ExecutablePath=$path;CreationDate=$time}
    $script:closed=0
    $proc=[pscustomobject]@{SafeHandle=1;HasExited=$false;SessionId=4;Path=$path;StartTime=$time}
    $proc|Add-Member ScriptMethod Dispose {}
    $proc|Add-Member ScriptMethod Kill {param($tree) if($tree){throw 'Дерево'}; $script:closed++}
    $proc|Add-Member ScriptMethod WaitForExit { $true }
    function Get-Process { $proc }
    function Invoke-CimMethod { [pscustomobject]@{ReturnValue=0;Sid=$sid} }
    function Assert-StrictAppsGuest($check) {if(!(& $check)){throw 'Смена входа'}}
    function Read-StrictPreparation { [pscustomobject]@{Phase=$phase} }
    function Test-PreparationBinding { $bound }
    $bound=$true
    $phase='Apps'
    function Assert-GuestOptionalPublisher($file) { if($file -ne $row.ExecutablePath){throw 'Путь'} }
    $sid='sid'
    $allow=@('C:\Windows\explorer.exe')
    function Expect-NoClose($check={ $true }) {
        $blocked=$false
        try { Close-StrictGuestApp $row $targetGuest $allow $check } catch { $blocked=$true }
        if (!$blocked -or $script:closed) {throw 'Задет посторонний процесс'}
    }
    $sid='other'; Expect-NoClose
    $sid='sid'; $proc.SessionId=12; Expect-NoClose
    $proc.SessionId=4; $proc.StartTime=$time.AddSeconds(1); Expect-NoClose
    $proc.StartTime=$time; $proc.Path=$allow[0]; Expect-NoClose
    $proc.Path=$path; Expect-NoClose {$false}
    $phase='Login'; Expect-NoClose
    $phase='Work'; Expect-NoClose
    $phase='Apps'; $bound=$false; Expect-NoClose
    $bound=$true
    $row.ExecutablePath='C:\Windows\System32\taskhostw.exe'; Expect-NoClose
    $row.ExecutablePath=$path
    $row|Add-Member Name 'LvAgent.exe'
    $safe=[pscustomobject]@{SessionId=4;ExecutablePath=$allow[0];Name='explorer.exe'}
    function Get-CimInstance($ClassName,$Filter) {
        if ($ClassName -eq 'Win32_Service') {
            if ($Filter -ne 'ProcessId=17') { throw 'Неверный фильтр службы' }
            if ($service) { $row }
            return
        }
        $safe; if (!$script:closed){ $row }
    }
    $service=$true
    Expect-NoClose
    $service=$false
    function Get-ExamLabControllerGuestBinding { $targetGuest }
    try { Assert-StrictRunningApps sid $allow; throw 'Пропущен лишний процесс' }
    catch { if ($_.Exception.Message -notmatch 'вне списка') {throw} }
    if ($script:closed) {throw 'Остановка во время работы'}
    Assert-StrictRunningApps sid $allow -CloseDuringSetup {$true}
    if ($script:closed -ne 1) {throw 'Не закрыто стороннее приложение'}
}
'PASS: проверены владелец, сеанс, путь, время создания, завершение и повторная сверка.'

# Ожидание штатного входа возможно только до выдачи допуска.
& {
    $script:scans=0
    $script:loginReads=0
    $script:neverLeaves=$false
    $script:spoof=$false
    function Get-ExamLabControllerGuestBinding { $targetGuest }
    function Assert-StrictTrustedFiles($Paths) { if($Paths[0] -ine 'C:\Windows\System32\userinit.exe'){throw 'Неверный образ'} }
    function Assert-StrictAppsGuest($check) {if(!(& $check)){throw 'Смена входа'}}
    function Invoke-CimMethod { [pscustomobject]@{ReturnValue=0;Sid='sid'} }
    function Get-CimInstance($ClassName,$Filter) {
        if ($Filter -like "*Name='userinit.exe'*") { $script:loginReads++; return }
        $script:scans++
        [pscustomobject]@{Name='explorer.exe';ExecutablePath='C:\Windows\explorer.exe'}
        if ($script:scans -eq 1 -or $script:neverLeaves) {
            $image=if($script:spoof){'C:\Temp\userinit.exe'}else{'C:\Windows\System32\userinit.exe'}
            [pscustomobject]@{Name='userinit.exe';ExecutablePath=$image}
        }
    }
    function Close-StrictGuestApp { throw 'Попытка остановки userinit' }
    $allow=@('C:\Windows\explorer.exe')
    Assert-StrictRunningApps sid $allow -CloseDuringSetup {$true}
    if ($script:scans -ne 2 -or $script:loginReads -ne 1) {throw 'Нет повторной проверки после входа'}
    $script:neverLeaves=$true
    try { Assert-StrictRunningApps sid $allow -CloseDuringSetup {$true}; throw 'Допуск при возврате userinit' }
    catch {if ($_.Exception.Message -notmatch 'вне списка'){throw}}
    try { Assert-StrictRunningApps sid $allow -CloseDuringSetup {$false}; throw 'Пропущена смена входа' }
    catch {if ($_.Exception.Message -ne 'Смена входа'){throw}}
    $before=$script:loginReads
    try { Assert-StrictRunningApps sid $allow; throw 'Ожидание после подготовки' }
    catch {if ($_.Exception.Message -notmatch 'вне списка'){throw}}
    $script:spoof=$true
    try { Assert-StrictRunningApps sid $allow -CloseDuringSetup {$true}; throw 'Допуск подмены' }
    catch {if ($_.Exception.Message -notmatch 'вне списка'){throw}}
    if ($script:loginReads -ne $before) {throw 'Ожидание вне подготовки или чужого приложения'}
}
'PASS: завершение userinit и обязательная повторная проверка в том же Guest.'
