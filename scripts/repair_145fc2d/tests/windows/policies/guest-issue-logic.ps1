param([string]$Modules = "$PSScriptRoot/../../../windows/runtime/modules")
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. "$Modules/Observation.ps1"
$guest = [pscustomobject]@{GuestSessionId='guest-test'; BootUtc='boot'; Revision=2}
$r = [pscustomobject]@{machineReady=$false;guestSessionId=$null}
$o = [pscustomobject]@{Readiness=$r; GuestObservation='StrictGuestNotReady'}
$script:calls=0
$issue='application-unverified'
function Assert-StrictGuest {
    $script:calls++
    $failure = [InvalidOperationException]::new('sensitive local data')
    if ($issue -eq 'poll') { $failure.Data['FilePollFailure']=$true }
    else { $failure.Data['GuestIssue']=$issue }
    throw $failure
}
if ((Get-ExamLabGuestIssue $o 'guest-present') -cne 'strict-guest-not-ready') { throw 'Unknown application cause' }
foreach ($i in 1,2) {
    try {Confirm-StrictObservation @{} $guest; throw 'unexpected success'} catch {if ($_.Exception.Message -cne 'sensitive local data'){ throw }}
    if ((Get-ExamLabGuestIssue $o 'guest-present') -cne 'application-unverified') { throw 'Missing issue' }
}
if ($script:calls -ne 2) { throw 'Отказ приложения ошибочно сохранён на 90 секунд' }
$issue='poll'
foreach ($i in 1,2) {
    try {Confirm-StrictObservation @{} $guest; throw 'unexpected success'} catch {if ($_.Exception.Message -cne 'sensitive local data'){ throw }}
    if ((Get-ExamLabGuestIssue $o 'guest-present') -cne 'strict-guest-not-ready') { throw 'Сбой опроса ошибочно отнесён к ACL' }
}
if ($script:calls -ne 4) { throw 'Сбой связи ошибочно сохранён на 90 секунд' }
$issue='files-unverified'
foreach ($i in 1,2) {
    try {Confirm-StrictObservation @{} $guest; throw 'unexpected success'} catch {if ($_.Exception.Message -cne 'sensitive local data'){ throw }}
    if ((Get-ExamLabGuestIssue $o 'guest-present') -cne $issue) { throw 'Нет причины отказа файловой политики' }
}
if ($script:calls -ne 5) { throw 'Повторный обход тома после отказа ACL' }
if (Get-ExamLabGuestIssue $o 'guest-absent') {throw 'stale issue'}
$t=@{GuestBrowserNotReady='guest-browser-not-ready';WazuhNotRunning='wazuh-not-running'}
foreach ($value in $t.Keys) {
    $o.GuestObservation=$value
    if ((Get-ExamLabGuestIssue $o 'guest-present') -cne $t[$value]) {throw 'invalid code'}
}
$r.machineReady=$true
if (Get-ExamLabGuestIssue $o 'guest-present') {throw 'ready with issue'}
'PASS Диагностика Guest передаёт ограниченный код без текста ошибки.'

& {
    $oldComputer=$env:COMPUTERNAME
    $env:COMPUTERNAME='mock-pc'
    $script:AutoLogonLoaded=$false
    $script:DataRoot=$PSScriptRoot
    $script:ControllerStateFile='test-state'
    $script:clock='2026-12-22T11:00:15.000Z'
    $boot='2026-12-22T10:00:00.000Z'
    $active=[pscustomobject]@{mode='exam';revision=2;examId='exam-test'}
    $result=[pscustomobject]@{revision=2;observedUtc='2026-12-22T10:00:30.000Z'}
    $snapshot=[pscustomobject]@{Assignment=$active;Result=$result;LocalGeneration='one'}
    $poll=[pscustomobject]@{Client='existing';Configuration=@{deviceId='test';token='private'}
        Snapshot=$snapshot;BootUtc=$boot;PrimaryAdministrator=$null}
    $target=[pscustomobject]@{Revision=2;ExamId='exam-test';BootUtc=$boot;GuestSessionId='not-sent'}
    $script:requests=0
    $script:replyBoot=$boot
    $script:compare='repeat'
    function Get-ControllerUtc { $script:clock }
    function Get-ControllerGuestSessionPresence { 'guest-present' }
    function Test-ControllerNoInteractiveSessions { $false }
    function Test-ControllerActiveExam { $true }
    function Test-ExistingFile { $false }
    function Join-Path($Path,$ChildPath) { if ($ChildPath -ceq 'operation.lock') {return $lockFile}; 'mock' }
    function Compare-ControllerAssignment { $script:compare }
    function Invoke-ControllerRequest($Client,$Configuration,$Result,$Readiness,$ClientReport,[switch]$ResponseEnvelope) {
        $script:requests++
        if ($Client -cne 'existing' -or $Configuration.deviceId -cne 'test' -or !$ResponseEnvelope -or
            $Result.observedUtc -cne '2026-12-22T10:00:30.000Z' -or $Readiness.revision -ne 2 -or
            $Readiness.bootUtc -cne $boot -or $Readiness.observedUtc -cne $script:clock -or
            $Readiness.machineReady -ne $false -or $null -ne $Readiness.guestSessionId -or
            $null -ne $ClientReport.guestState -or $ClientReport.support.guestIssue -cne 'files-checking' -or
            ($ClientReport | ConvertTo-Json -Depth 5) -match 'private|not-sent|sensitive') {throw 'Неверный промежуточный отчёт'}
        @{Assignment=$active;AssignmentBootUtc=$script:replyBoot;AlertAcknowledgement='ignore';NetworkPhase='ignore'}
    }
    try {
        if ($null -ne (Invoke-ExamLabFileProgress $poll $target)) {throw 'Утечка ответа в конвейер обхода'}
        foreach ($fault in 'boot','assignment') {
            $script:replyBoot=if ($fault -eq 'boot') {'other'} else {$boot}
            $script:compare=if ($fault -eq 'assignment') {'new'} else {'repeat'}
            try { Invoke-ExamLabFileProgress $poll $target; throw 'Пропущена смена назначения' }
            catch {if ($_.Exception.Message -notmatch 'изменились назначение') {throw}}
        }
        if ($script:requests -ne 3) {throw 'Лишние запросы при отказе'}
        function Invoke-ControllerRequest { throw $fault }
        foreach ($fault in 'controller-unreachable','http-502','http-503','http-504') {
            Invoke-ExamLabFileProgress $poll $target @{stage='apply';done=4;total=5;seconds=66}
        }
        $fault='http-403'
        try { Invoke-ExamLabFileProgress $poll $target; throw 'Пропущен отказ' }
        catch { if ($_.Exception.Message -cne $fault) { throw } }

        # Отказ через шесть минут не наследует старую отметку готовности.
        function Assert-SafePath {}
        function Read-ControllerState { $snapshot }
        function Test-ExamLabControllerPolicyProbeEnabled { $true }
        function Get-ExamLabActiveGuest { @{Logon=@{Sid='guest';SessionId=4;AuthenticationId=72};Status='GuestCandidate'} }
        function Get-ControllerGuestSessionId { 'sample' }
        function Read-Context { @{Config=@{OrdinaryAccounts=@([pscustomobject]@{Sid='ordinary'})}} }
        function Confirm-ExamLabGuestProofOwner {}
        function Confirm-StrictObservation { $script:clock='2026-12-22T11:06:15.000Z'; throw 'ACL' }
        $lockFile=[IO.Path]::GetTempFileName()
        try {
            $WarningPreference='SilentlyContinue'
            $check=Get-ExamLabControllerObservation $poll.Configuration $snapshot ([datetime]$boot) $boot $poll
            if ($check.GuestObservation -cne 'StrictGuestNotReady' -or $check.Readiness.machineReady -or
                $check.Readiness.observedUtc -cne '2026-12-22T11:06:15.000Z' -or
                $check.Result.observedUtc -cne '2026-12-22T10:00:30.000Z') { throw 'Неверный итог долгой проверки' }
        } finally { [IO.File]::Delete($lockFile) }
    } finally { $env:COMPUTERNAME=$oldComputer }
}
'PASS Промежуточный опрос не подтверждает вход и проверяет назначение и загрузку.'

& {
    $ast=[Management.Automation.Language.Parser]::ParseFile("$Modules/Show-StrictPreparation.ps1",[ref]$null,[ref]$null)
    $display=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $n.Name -ceq 'Get-PreparationDisplayPhase'},$false)
    . ([scriptblock]::Create($display.Extent.Text))
    $script:lastFilesUtc=$null
    $now=[DateTimeOffset]::UtcNow
    $state=@{Phase='Files';StartedUtc=$now.AddMinutes(-12).ToString('o');UpdatedUtc=$now.ToString('o')}
    if ((Get-PreparationDisplayPhase $state) -ne 'Files') {throw 'Преждевременный таймаут'}
    $state.Phase='Moodle'
    if ((Get-PreparationDisplayPhase $state) -ne 'Moodle') {throw 'Преждевременный таймаут после ACL'}
    $script:lastFilesUtc=$now.AddMinutes(-6)
    if ((Get-PreparationDisplayPhase $state) -ne 'Error') {throw 'Нет таймаута Moodle'}
    $state.Phase='Files'; $state.UpdatedUtc=$now.AddMinutes(-4).ToString('o')
    if ((Get-PreparationDisplayPhase $state) -ne 'Error') {throw 'Нет таймаута при остановке обхода'}
}
'PASS Время экрана продлевается только при фактической проверке файлов.'

& {
    . "$Modules/StrictPreparation.ps1"
    $state = [pscustomobject]@{Phase='Error';GuestSid='a';GuestSessionId='s';Revision=1;BootUtc='b'}
    function Read-StrictPreparation { $state }
    function Write-StrictPreparation($s,$phase) { $s.Phase=$phase }
    Set-PreparationProgress $state Moodle
    if ($state.Phase -ne 'Error') { throw 'Нет проверки' }
    $other = $state.PSObject.Copy()
    $other.Revision=2
    Set-PreparationProgress $other Files
    if ($state.Phase -ne 'Error') { throw 'Чужой повтор' }
    Set-PreparationProgress $state Files
    if ($state.Phase -ne 'Files') { throw 'Зависшее сообщение об ошибке' }
}

& {
    $script:LtiClientLoaded=$true
    $script:DataRoot=$PSScriptRoot
    $script:cleaned=0
    function Clear-StrictGuest { $script:cleaned++; if ($fault -eq 'acl') { throw 'acl' } }
    function Clear-ExamLabGuestBrowserPolicies([switch]$All) { if (!$All) { throw 'partial' } }
    function Clear-ExamLabLtiProofsUnderLock([string]$BootUtc,[switch]$GuestAbsent) { if (!$GuestAbsent) { throw 'proof' } }
    function Get-ChildItem { if ($fault -eq 'proof') { 'proof' } }
    function Test-ControllerNoGuestSession { $fault -ne 'wts' }
    foreach ($fault in 'wts','acl','proof') {
        try { Clear-ExamLabExitedGuest 'boot'; throw 'Нет отказа' }
        catch { if ($_.Exception.Message -eq 'Нет отказа') { throw } }
    }
    $fault=''
    Clear-ExamLabExitedGuest 'boot'
    function Read-StrictFileState { @{GuestSid='a'} }
    function Read-StrictAppsState { @{GuestSid='a'} }
    Clear-PreviousStrictGuest @{Name='Guest';Logon=@{Sid='a'}}
    Clear-PreviousStrictGuest @{Name='Guest';Logon=@{Sid='b'}}
    function Clear-ExamLabLtiProofsUnderLock {}
    function Get-ChildItem { @{FullName='proof'} }
    function Read-ExamLabLtiProof { 'former' }
    function Test-ExamLabLtiProofOwner($Proof,$Guest) { $Proof -eq $Guest.GuestSessionId }
    Confirm-ExamLabGuestProofOwner @{BootUtc='b';GuestSessionId='former'}
    try { Confirm-ExamLabGuestProofOwner @{BootUtc='b';GuestSessionId='new'}; throw 'Пропущен сертификат' }
    catch { if ($_.Exception.Message -notlike 'Не подтверждена очистка*') { throw } }
    if ($script:cleaned -ne 4) { throw 'Неверное число очисток' }
}
'PASS Выход Guest, отказ WTS, незавершённая очистка и быстрый повторный вход.'
