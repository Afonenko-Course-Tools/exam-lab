# Подменяем только источники и запись EventLog. Не запускаем Wazuh или службы.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=Join-Path $PSScriptRoot '../../..'
. "$root/windows/alert/modules/FileReadCollector.ps1"
$agent=Get-Content "$root/setup/Install-ExamLabWazuh.ps1" -Raw
$config=[xml]([regex]::Match($agent,'(?s)<ossec_config>.*?</ossec_config>').Value)
$filter=$config.ossec_config.localfile
if ($filter.location -cne 'Application' -or $filter.'only-future-events' -ne 'yes' -or
    $filter.query -notlike '*ExamLab-Alert*' -or $filter.query -notmatch 'EventID=6101 and Level=3') { throw 'Изменён сбор тревог.' }
$rules=[xml](Get-Content "$root/vm/proxmox/exam-lab-startup-wazuh-rules.xml" -Raw)
if ($rules.group.rule.Count -ne 6) {throw 'Число правил'}
$writer=(Get-Command Write-ExamLabStartupSignal).Definition
if ($writer -match 'Message|UserName|SID\b|\.ToXml|Guest|Path|ServiceName|TaskName') {throw 'Посторонние данные в событии'}
foreach ($id in 6103..6108) {
    $expected=110612+$id-6103
    $rule=$rules.SelectSingleNode("//rule[@id='$expected']")
    if (!$rule -or $rule.if_sid -ne 60600 -or [int]$rule.level -lt 3 -or
        $rule.SelectSingleNode("field[@name='win.system.eventID']").InnerText -ne ('^'+$id+'$') -or
        $rule.SelectSingleNode("field[@name='win.system.channel']").InnerText -ne '^Application$' -or
        $rule.SelectSingleNode("field[@name='win.system.providerName']").InnerText -ne '^ExamLab-Alert$' -or
        $writer -notmatch "=$id\b") {throw "Нет привязки $id"}
    # Проверяем XPath на синтетических Application / System событиях.
    foreach ($level in 3,4) {
        $fixture=[xml]"<Events><Event><System><Provider Name='ExamLab-Alert'/><EventID>$id</EventID><Level>$level</Level></System></Event></Events>"
        if ([bool]$fixture.Events.SelectSingleNode($filter.query) -ne ($level -eq 4)) {throw "Фильтр $id"}
    }
}
$now=[DateTimeOffset]::UtcNow
$boot=$now.AddHours(-2).ToString('o')
$sample=[pscustomobject]@{Mode='normal';LocalGeneration='one';Result=[pscustomobject]@{revision=3;observedUtc=$now.AddMinutes(-1).ToString('o')}}
$script:rows=@()
$script:queries=0
$script:disabled=$false
function Test-ControllerActiveExam($State) { $State.Mode -eq 'exam' }
function Write-ExamLabStartupSignal($SourceId,$Count,$LastRecord) { $script:rows+="$SourceId/$Count/$LastRecord" }
function Get-WinEvent($ListLog,$LogName,$FilterXPath,[switch]$Oldest,$MaxEvents) {
    if ($ListLog) { return [pscustomobject]@{IsEnabled=!($script:disabled -and $ListLog -ne 'System')} }
    if (!$Oldest -or $MaxEvents -ne 64 -or $FilterXPath -notmatch 'TimeCreated' -or
        $FilterXPath -notmatch 'EventRecordID >' -or $FilterXPath -notmatch 'Provider') {throw 'Нет границы'}
    $script:queries++
    $provider=if ($LogName -eq 'System') {'Service Control Manager'} else {'Microsoft-Windows-TaskScheduler'}
    $ids=if ($LogName -eq 'System') {7045,7045,7040} else {106,140}
    $number=10
    foreach ($id in $ids) {
        [pscustomobject]@{ProviderName=$provider;LogName=$LogName;TimeCreated=$script:now;RecordId=($number++);Id=$id;Message='private'}
    }
    foreach ($bad in 'provider','time','event') {
        [pscustomobject]@{
            ProviderName=if ($bad -eq 'provider') {'Other'} else {$provider}
            LogName=$LogName;RecordId=($number++)
            Id=if ($bad -eq 'event') {12345} else {$ids[0]}
            TimeCreated=if ($bad -eq 'time') {$script:now.AddHours(-1)} else {$script:now}
        }
    }
}
Update-ExamLabStartupWatch $sample $boot
if ($queries -or $rows.Count) {throw 'Сбор в normal'}
$sample.Mode='exam'
Update-ExamLabStartupWatch $sample $boot
Update-ExamLabStartupWatch $sample $boot
if ($queries -ne 2 -or ($rows -join ',') -ne '7045/2/11,7040/1/12,106/1/10,140/1/11') {throw "Агрегация $queries $rows"}
foreach ($stream in $script:ExamLabStartupWatch.Streams) { $stream.Next=$now }
Update-ExamLabStartupWatch $sample $boot
if ($queries -ne 4 -or $rows.Count -ne 4) {throw 'Повтор записей'}
$sample.Result.revision=4
$script:disabled=$true
$script:taskEvents=@()
$script:inventory=@{A='1';B='2'}
function Write-ExamLabTaskChange($Id,$Count) { $script:taskEvents+="$Id/$Count" }
function Get-ExamLabTaskSnapshot {
    if (!$script:inventory) { throw 'Недоступен планировщик' }
    $script:inventory.Clone()
}
Update-ExamLabStartupWatch $sample $boot
if ($taskEvents.Count -or $rows.Count -ne 6) {throw 'Первый обход вызвал тревогу или пропущена служба'}
$watched=$script:ExamLabStartupWatch.Streams[1]
$script:inventory=@{A='3';C='2';D='1'}
$watched.Next=$now
Update-ExamLabStartupWatch $sample $boot
$watched.Next=$now
Update-ExamLabStartupWatch $sample $boot
if (($taskEvents -join ',') -cne '6105/2,6106/1') {throw 'Ошибка сравнения заданий'}
$script:inventory=$null
$watched.Next=$now
$warnings=@(Update-ExamLabStartupWatch $sample $boot 3>&1)
if ($warnings.Count -ne 1 -or $rows.Count -ne 6) {throw 'Недоступность расписания затронула службы'}
$watched.Next=$now
if (@(Update-ExamLabStartupWatch $sample $boot 3>&1).Count) {throw 'Циклические предупреждения'}
$script:inventory=@{E='3'}
$sample.LocalGeneration='two'
Update-ExamLabStartupWatch $sample $boot
if ($taskEvents.Count -ne 2) {throw 'Уведомление из предыдущего назначения'}
$script:disabled=$false
$script:ExamLabStartupWatch.Streams[1].Next=$now
Update-ExamLabStartupWatch $sample $boot
if ($script:ExamLabStartupWatch.Streams[1].ContainsKey('Tasks') -or $rows[-1] -ne '140/1/11') {throw 'Журнал не возобновлён'}
'PASS: резервное сравнение заданий, смена назначения и возврат журнала.'
'PASS: фильтр Wazuh, правила, диагностика в exam и отказ одного из источников.'

& {
    $script:DataRoot=$PSScriptRoot
    $guest=[pscustomobject]@{
        GuestSid='S-1-5-21-1-2-3-1111';GuestSessionId='guest-session';SessionId=4
        BootUtc=$boot;Revision=$sample.Result.revision;AuthenticationId=72
    }
    $script:binding=$guest
    $script:verified=$script:now.AddSeconds(-10)
    $script:policy=[pscustomobject]@{
        GuestSid=$guest.GuestSid; Verified=$true; RuleIds=@(1..8|ForEach-Object {[guid]::NewGuid().ToString()})
        Start=$script:now.AddSeconds(-30)
    }
    $script:liveSession=4
    function Read-StrictAppsState { $script:policy }
    function Get-Item { [pscustomobject]@{LastWriteTimeUtc=$script:verified.UtcDateTime} }
    function Get-ControllerConsoleLogon {
        [pscustomobject]@{Sid=$script:binding.GuestSid;SessionId=$script:liveSession;AuthenticationId=72}
    }
    function Read-ExamLabStartupEvents($Stream) {
        if ($Stream.Provider -ne 'Microsoft-Windows-AppLocker') { return }
        $id=$Stream.Ids[0]
        $number=20
        foreach ($kind in 'probe','other-sid','allow','audit','foreign','ok','msi') {
            $index=if ($kind -eq 'allow') {0} elseif ($kind -eq 'msi') {5} elseif ($id -eq 8004) {1} else {3}
            $entry=[pscustomobject]@{
                LogName=$Stream.Channel; ProviderName=$Stream.Provider; RecordId=($number++)
                Id=if ($kind -eq 'audit') {$id-1} else {$id}
                TimeCreated=if ($kind -eq 'probe') {$script:verified.AddSeconds(-1)} else {$script:now}
                Guid=if ($kind -eq 'foreign') {[guid]::NewGuid()} else {$script:policy.RuleIds[$index]}
                Sid=if ($kind -eq 'other-sid') {'other'} else {$script:binding.GuestSid}
            }
            $entry | Add-Member ScriptMethod ToXml {
                "<Event><Data><RuleId>$($this.Guid)</RuleId><TargetUser>$($this.Sid)</TargetUser><FilePath>private</FilePath></Data></Event>"
            }
            $entry
        }
    }
    $script:rows=@()
    Update-ExamLabStartupWatch $sample $boot $guest
    if (($script:rows -join ',') -ne '8004/1/25,8007/2/26') { throw "Нарушена привязка отказа AppLocker $script:rows" }
    $sample.Result.observedUtc=[DateTimeOffset]::UtcNow.ToString('o')
    foreach ($stream in $script:ExamLabAppWatch.Streams) { $stream.Next=$script:now }
    Update-ExamLabStartupWatch $sample $boot $guest
    if ($script:rows.Count -ne 2) {throw 'Новый observedUtc повторил сигналы'}
    $script:liveSession=8
    $guest.GuestSessionId='other'
    Update-ExamLabStartupWatch $sample $boot $guest
    if ($script:rows.Count -ne 2) {throw 'Сигнал после смены сеанса'}
    $script:liveSession=4
    $guest.GuestSessionId='last'
    $script:policy.Verified=$false
    Update-ExamLabStartupWatch $sample $boot $guest 3>$null
    if ($script:rows.Count -ne 2) {throw 'Неподтверждённая политика'}
}
'PASS: AppLocker проверяет фактические отказы, владельца и собственное правило, исключает диагностическую пробу.'
