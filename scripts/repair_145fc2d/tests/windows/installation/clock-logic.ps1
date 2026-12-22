param([string]$After = (Join-Path $PSScriptRoot '../../../..'))
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$seat = Join-Path $After 'bootstrap/setup/bootstrap/modules/Seat.ps1'
$verify = Join-Path $After 'bundle/setup/installer/modules/Verify.ps1'
foreach ($file in $seat, $verify, (Join-Path $After 'bundle/setup/Install-FromHttps.ps1'),
    (Join-Path $After 'bootstrap/setup/bootstrap/modules/Workflow.ps1'),
    (Join-Path $After 'bootstrap/setup/bootstrap/modules/Diagnostics.ps1')) {
    $errors = $null
    $null = [Management.Automation.Language.Parser]::ParseFile($file,[ref]$null,[ref]$errors)
    if ($errors) { throw ($errors -join "`n") }
}
. (Join-Path $After 'bundle/setup/maintenance/modules/Tasks.ps1')
. (Join-Path $After 'bundle/setup/installer/modules/Diagnostics.ps1')
. $seat
. $verify
function Require([bool]$Test,[string]$Label) { if (-not $Test) { throw $Label } }
function Reject([scriptblock]$Operation,[string]$Pattern) {
    try { & $Operation | Out-Null } catch { if ($_.Exception.Message -notmatch $Pattern) { throw }; return }
    throw "Accepted unexpected case $Pattern"
}
$baseUrl = 'https://vm103.example.invalid:21650/install'
$installer = @{Name=('exam-lab-' + ('a'*40) + '.ps1'); Bytes=12}
$report = $PSScriptRoot
$examLabStatePath = Join-Path $PSScriptRoot 'absent-clock-test'
$examLabPollTask = 'ExamLab-Controller-Poll'
$offline = $false
$action = 'Check'
$boot = 'before'
$active = $foreign = $stopFail = $setFail = $false
$queries = $changes = $stops = $starts = 0
$delay = 0
$reply = [pscustomobject]@{
    Headers=@{}; ContentLength=12; IsFromCache=$false; StatusCode=200; ResponseUri=[uri]"$baseUrl/$($installer.Name)"
}
$reply | Add-Member ScriptMethod Dispose {}
$request = [pscustomobject]@{Method=''; Timeout=0; ReadWriteTimeout=0; CachePolicy=$null; Headers=@{}}
$request | Add-Member ScriptMethod GetResponse {
    $script:queries++
    if ($script:delay) { Start-Sleep -Milliseconds $script:delay }
    $script:reply
}
$transport = [pscustomobject]@{}
$transport | Add-Member ScriptMethod Request { param($address)
    if ($address -cne "$script:baseUrl/$($script:installer.Name)") { throw 'Unexpected endpoint' }
    $script:request
}
function Get-BootstrapTransport { $transport }
function Set-Content($LiteralPath,$Encoding,[Parameter(ValueFromPipeline)]$Value) {
    if ($LiteralPath -ne (Join-Path $report 'clock.json')) { throw 'Unexpected write' }
    $script:record = $Value | ConvertFrom-Json
}
function Save-InstallReport($Name,$Value) { Require ($Name -eq 'clock.json') 'report name'; $script:record = $Value }
function Add-InstallPhase($Phase) {}
function Set-TestOffset([int]$Seconds) {
    $reply.Headers.Date = [datetime]::UtcNow.AddSeconds($Seconds).ToString('r',[cultureinfo]::InvariantCulture)
}
function Assert-ExamLabInactive { if ($active) { throw 'active exam' } }
function Get-ExamLabTask($Name,[switch]$RequireOwnership) {
    if ($Name -cne $examLabPollTask -or -not $RequireOwnership) { throw 'ownership checks skipped' }
    if ($foreign) { throw 'foreign poll' }
    [pscustomobject]@{TaskName=$Name; State=$pollState}
}
function Stop-ScheduledTask($InputObject) {
    if ($InputObject.TaskName -cne $examLabPollTask) { throw 'wrong task' }
    if ($stopFail) { throw 'stop failed' }
    $script:stops++
    $script:pollState = 'Ready'
}
function Start-ExamLabPolling { $script:starts++; $script:pollState = 'Running' }
function Set-Date([datetime]$Date) {
    if ($setFail) { throw 'change failed' }
    $script:delta = ($Date.ToUniversalTime() - [datetime]::UtcNow).TotalSeconds
    $script:changes++
    Set-TestOffset $afterSeconds
}
function Get-CimInstance($ClassName) {
    Require ($ClassName -eq 'Win32_OperatingSystem') 'wrong class'
    [pscustomobject]@{LastBootUpTime=[datetime]::new(2026,1,1,2,0,0,[DateTimeKind]::Utc)}
}
$pollState = 'Running'
$afterSeconds = 0
Set-TestOffset 114
foreach ($action in 'Check','Verify') {
    Write-ExamLabClockPreflight -WarningAction SilentlyContinue
    Require ($record.Status -eq 'NeedsCorrection' -and $record.Message -match 'отстают') 'read-only diagnosis'
    Invoke-ExamLabClockRepair ([ref]$boot)
}
Require ($changes -eq 0 -and $queries -eq 2) 'read-only action changed system'
Require ($request.Method -eq 'HEAD' -and $request.CachePolicy.Level -eq 'NoCacheNoStore' -and
    $request.Headers['Cache-Control'] -match 'no-store') 'HEAD cache policy'
$offline = $true
$action = 'Apply'
Write-ExamLabClockPreflight
Invoke-ExamLabClockRepair ([ref]$boot)
Require ($queries -eq 2 -and $changes -eq 0 -and $record.Status -eq 'SkippedOffline') 'offline'
$offline = $false
$baseUrl = 'http://vm103.example.invalid:21650/install'
Reject { Get-ExamLabClockSample } 'адрес'
$baseUrl = 'https://vm103.example.invalid:21650/install'
foreach ($name in 'Age','Via','X-Cache') {
    $reply.Headers[$name] = 'HIT'
    Reject { Get-ExamLabClockSample } 'кеша'
    $reply.Headers.Remove($name)
}
$reply.IsFromCache = $true
Reject { Get-ExamLabClockSample } 'кеша'
$reply.IsFromCache = $false
$reply.ContentLength = 21
Reject { Get-ExamLabClockSample } 'кеша'
$reply.ContentLength = 12
$reply.Headers.Date = 'invalid'
Reject { Write-ExamLabClockPreflight } 'Date'
$delay = 1550
Reject { Get-ExamLabClockSample } 'задержку'
$delay = 0
foreach ($seconds in 87000,-87000) {
    Set-TestOffset $seconds
    Reject { Invoke-ExamLabClockRepair ([ref]$boot) } '24 часа'
}
Set-TestOffset 114
$active = $true
Reject { Invoke-ExamLabClockRepair ([ref]$boot) -ReusePoll } 'active exam'
$active = $false
$foreign = $true
Reject { Invoke-ExamLabClockRepair ([ref]$boot) -ReusePoll } 'foreign poll'
$foreign = $false
$setFail = $true
Reject { Invoke-ExamLabClockRepair ([ref]$boot) -ReusePoll } 'change failed'
$setFail = $false
Require ($changes -eq 0 -and $stops -eq 0) 'unexpected mutation'
Invoke-ExamLabClockRepair ([ref]$boot) -ReusePoll
Require ($changes -eq 1 -and $stops -eq 1 -and $starts -eq 1 -and $record.PollRestarted -and
    $record.Status -eq 'Corrected' -and $boot -ceq '2026-01-01T02:00:00.0000000Z' -and
    [math]::Abs($delta-114) -lt 2) 'reuse correction'
Invoke-ExamLabClockRepair ([ref]$boot) -ReusePoll
Require ($changes -eq 1 -and $stops -eq 1 -and $record.Status -eq 'Ready') 'idempotence'
Set-TestOffset -114
Invoke-ExamLabClockRepair ([ref]$boot)
Require ($changes -eq 2 -and $stops -eq 1 -and $starts -eq 1 -and [math]::Abs($delta+114) -lt 2) 'full install'
Set-TestOffset 114
$afterSeconds = 60
Reject { Invoke-ExamLabClockRepair ([ref]$boot) -ReusePoll } 'После коррекции'
Require ($changes -eq 3 -and $starts -eq 2 -and $record.Changed -and $record.Status -eq 'Failed') 'postcheck failure'
$afterSeconds = 0
$stopFail = $true
Reject { Invoke-ExamLabClockRepair ([ref]$boot) -ReusePoll } 'Перезагрузите ПК'
Require ($record.Changed -and -not $record.PollRestarted -and $record.Status -eq 'Failed') 'poll failure'
$start = [datetime]::UtcNow.AddSeconds(-3)
$current = $start.AddSeconds(1)
$old = $start.AddSeconds(-60)
$future = $start.AddSeconds(114)
foreach ($scheduler in $true,$false) {
    $stamp = if ($scheduler) { $current.ToLocalTime() } else { $current }
    Require (Test-ExamLabCurrentTaskTime $stamp $future $start -Scheduler:$scheduler) 'backward correction'
    Require (Test-ExamLabCurrentTaskTime $stamp $old $start -Scheduler:$scheduler) 'forward correction'
    Require (-not (Test-ExamLabCurrentTaskTime $stamp $stamp $start -Scheduler:$scheduler)) 'unchanged task timestamp'
    Require (-not (Test-ExamLabCurrentTaskTime $old $future $start -Scheduler:$scheduler)) 'stale task timestamp'
    Require (-not (Test-ExamLabCurrentTaskTime $future $old $start -Scheduler:$scheduler)) 'future task timestamp'
}
Require (Test-ExamLabCurrentTaskTime ($start.AddMilliseconds(-500)) $old $start -Scheduler) 'scheduler precision'
Require (-not (Test-ExamLabCurrentTaskTime ($start.AddMilliseconds(-500)) $old $start)) 'report before launch'
'Clock tests passed'
