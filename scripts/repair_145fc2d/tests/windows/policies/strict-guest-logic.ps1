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

& {
    $script:running='one'
    $script:files=$script:apps=$true
    $script:polls=$script:stages=0
    $script:binding=$targetGuest.PSObject.Copy()
    function Get-ExamLabControllerGuestBinding { $script:binding }
    function Set-PreparationProgress($Target,$Phase) {
        if ($Phase -eq 'Files') {
            if ($Target.GuestSessionId -cne 'session') { throw 'Чужой экран' }
            $script:stages++
        }
    }
    function Invoke-ExamLabFileProgress($Poll,$Guest) {
        if ($Poll.Client -cne 'fixture' -or $Guest.GuestSid -cne 'sid') { throw 'Потерян контекст опроса' }
        $script:polls++
        if ($fault -eq 'changed') { $script:binding.Revision++ }
        if ($fault -eq 'network') { throw 'controller-unreachable' }
    }
    function Enable-StrictGuestFiles([scriptblock]$ValidateGuest, [scriptblock]$Progress) {
        if (!$Progress -or !(& $ValidateGuest)) { throw 'Не передан обработчик' }
        if ($fault -eq 'session') { $script:binding.GuestSessionId='other' }
        foreach ($i in 1,2) { $null = & $Progress }
        if ($fault -eq 'acl') { throw 'Ошибка ACL' }
    }
    $context=@{Client='fixture'}
    $fault=''
    Assert-StrictGuest $assignment $targetGuest -Apply -FilePoll $context
    Assert-StrictGuest $assignment $targetGuest
    if ($script:polls -ne 2 -or $script:stages -ne 2) {throw 'Нет промежуточного опроса или он вызван вне установки'}
    foreach ($fault in 'acl','network','session','changed') {
        $script:binding=$targetGuest.PSObject.Copy()
        $script:polls=0
        try { Assert-StrictGuest $assignment $targetGuest -Apply -FilePoll $context; throw 'Ложный допуск' }
        catch {
            if ($fault -eq 'acl') {
                if ($_.Exception.Data['GuestIssue'] -cne 'files-unverified' -or $script:polls -ne 2) {throw}
            } elseif (!$_.Exception.Data['FilePollFailure'] -or $_.Exception.Data['GuestIssue'] -or
                $script:polls -ne [int]($fault -ne 'session')) { throw }
        }
    }
}
'PASS: опрос только при установке ACL, смена Guest, отказ контроллера и отдельный код ошибки ACL.'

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
    $allow=@('C:\Windows\explorer.exe')
    $login=[pscustomobject]@{Name='userinit.exe';ExecutablePath='C:\Windows\System32\userinit.exe';SessionId=4}
    $hostDll=[pscustomobject]@{Name='rundll32.exe';ExecutablePath='C:\Windows\System32\rundll32.exe';SessionId=4}
    $other=[pscustomobject]@{Name='extra.exe';ExecutablePath='C:\Temp\extra.exe';SessionId=4}
    $first=@($login)
    $during=$after=@()
    $trusted=$true
    $signatureStatus='Valid'
    $publisher='CN=Microsoft Windows Publisher, O=Microsoft Corporation, C=US'
    function Reset-TestLogon {
        $script:scans=$script:loginReads=$script:tick=0L
        $script:protected=@()
        $script:signed=@()
    }
    function Get-StrictLogonTick { $script:tick }
    function Start-Sleep([int]$Milliseconds) {
        $script:tick+=$Milliseconds
        if ($script:tick -gt 20000) {throw 'Превышен бюджет'}
    }
    function Get-ExamLabControllerGuestBinding { $targetGuest }
    function Assert-StrictTrustedFiles($Paths) {
        if (!$trusted) { throw 'Изменяемый файл' }
        $script:protected += $Paths
    }
    function Get-AuthenticodeSignature($LiteralPath) {
        $script:signed+=$LiteralPath
        @{Status=$signatureStatus;SignerCertificate=@{Subject=$publisher}}
    }
    function Assert-StrictAppsGuest($check) {if(!(& $check)){throw 'Смена входа'}}
    function Invoke-CimMethod { [pscustomobject]@{ReturnValue=0;Sid='sid'} }
    function Get-CimInstance($ClassName,$Filter) {
        if ($Filter -ceq "SessionId=4 AND (Name='userinit.exe' OR Name='rundll32.exe')") {
            $script:loginReads++
            if ($script:loginReads -eq 1) { $during } else { $after }
            return
        }
        if ($Filter -ne 'SessionId=4') { throw 'Неверный фильтр' }
        $script:scans++
        [pscustomobject]@{Name='explorer.exe';ExecutablePath='C:\Windows\explorer.exe'}
        if ($script:scans -eq 1) { $first } else { $after }
    }
    function Close-StrictGuestApp { throw 'Попытка остановки процесса входа' }
    function Expect-Refusal([string]$Reason, [scriptblock]$Validate={ $true }) {
        Reset-TestLogon
        try {
            Assert-StrictRunningApps sid $allow -CloseDuringSetup $Validate
            throw 'Получен ложный допуск'
        } catch {
            if ($_.Exception.Message -notmatch $Reason) { throw }
            if ($Reason -eq '20 секунд' -and $_.Exception.Data['GuestIssue'] -cne 'application-unverified') { throw }
        }
    }
    Reset-TestLogon
    Assert-StrictRunningApps sid $allow -CloseDuringSetup {$true}
    if ($script:scans -ne 2 -or $script:loginReads -ne 1) {throw 'Нет повторной проверки после входа'}
    $during=@($hostDll)
    foreach ($pair in @(@($login,$hostDll),@($hostDll,$login))) {
        $first=$pair
        Reset-TestLogon
        Assert-StrictRunningApps sid $allow -CloseDuringSetup {$true}
        if ($script:scans -ne 2 -or $script:loginReads -ne 2 -or
            ($script:protected -join '|') -ne ($first.ExecutablePath -join '|') -or
            ($script:signed -join '|') -ne ($first.ExecutablePath -join '|')) { throw 'Пропуск проверки образа' }
    }
    $after=@($hostDll)
    Expect-Refusal '20 секунд'
    if ($script:tick -ne 20000 -or $script:scans -ne 1) { throw 'Повтор ожидания либо пропуск таймаута' }
    $during=$after=@()
    foreach ($process in $login,$hostDll) {
        $first=@($process)
        $after=@($process)
        Expect-Refusal 'вне списка'
        $after=@($other)
        Expect-Refusal 'вне списка'
        $after=@()
        Expect-Refusal 'Смена входа' { $script:loginReads -eq 0 }
        Reset-TestLogon
        try { Assert-StrictRunningApps sid $allow; throw 'Ожидание после подготовки' }
        catch {if ($_.Exception.Message -notmatch 'вне списка'){throw}}
        if ($script:loginReads -or $script:tick) { throw 'Ожидание вне подготовки' }
        $first=@($process.PSObject.Copy())
        $first[0].ExecutablePath="C:\Temp\$($process.Name)"
        Expect-Refusal 'вне списка'
        if ($script:tick) { throw 'Ожидание подмены' }
    }
    $first=@($hostDll,$other)
    Expect-Refusal 'вне списка'
    if ($script:tick) { throw 'Ожидание при наличии постороннего процесса' }
    $first=@($hostDll)
    $trusted=$false
    Expect-Refusal 'Изменяемый файл'
    $trusted=$true
    $signatureStatus='HashMismatch'
    Expect-Refusal 'подпись'
    $signatureStatus='Valid'
    $publisher='CN=Microsoft Windows Publisher, O=Other'
    Expect-Refusal 'подпись'
    if ((Get-GuestAppDecision $hostDll.ExecutablePath @(Get-GuestExamExecutables)) -ne 'review') {
        throw 'Изменены разрешения rundll32'
    }
}
'PASS: защищённые процессы входа, общий таймаут и повторная проверка в том же Guest.'
