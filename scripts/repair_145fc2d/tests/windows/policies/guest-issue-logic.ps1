param([string]$Modules = "$PSScriptRoot/../../../windows/runtime/modules")
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. "$Modules/Observation.ps1"
$guest = [pscustomobject]@{GuestSessionId='guest-test'; BootUtc='boot'; Revision=2}
$r = [pscustomobject]@{machineReady=$false;guestSessionId=$null}
$o = [pscustomobject]@{Readiness=$r; GuestObservation='StrictGuestNotReady'}
function Assert-StrictGuest {
    $failure = [InvalidOperationException]::new('sensitive local data')
    $failure.Data['GuestIssue']='application-unverified'
    throw $failure
}
if ((Get-ExamLabGuestIssue $o 'guest-present') -cne 'strict-guest-not-ready') { throw 'Unknown application cause' }
foreach ($i in 1,2) {
    try {Confirm-StrictObservation @{} $guest; throw 'unexpected success'} catch {if ($_.Exception.Message -cne 'sensitive local data'){ throw }}
    if ((Get-ExamLabGuestIssue $o 'guest-present') -cne 'application-unverified') { throw 'Missing issue' }
}
if (Get-ExamLabGuestIssue $o 'guest-absent') {throw 'stale issue'}
$t=@{GuestBrowserNotReady='guest-browser-not-ready';WazuhNotRunning='wazuh-not-running'}
foreach ($value in $t.Keys) {
    $o.GuestObservation=$value
    if ((Get-ExamLabGuestIssue $o 'guest-present') -cne $t[$value]) {throw 'invalid code'}
}
$r.machineReady=$true
if (Get-ExamLabGuestIssue $o 'guest-present') {throw 'ready with issue'}
'PASS Диагностика Guest передаёт ограниченный код без текста ошибки.'
