$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/../../../windows/runtime/modules/Context.ps1"
. "$PSScriptRoot/../../../windows/runtime/modules/Preparation.ps1"
$script:DataRoot=[IO.Directory]::CreateTempSubdirectory().FullName
$accounts=@([pscustomobject]@{Name='Student';Sid='1'})
$ctx=@{Config=@{OrdinaryAccounts=$accounts}}
$status=@{OwnSourceNormal=$true;IdentityUnconfirmed=$false;Conflicts=@();OrdinaryAccounts=@(@{Exempt=$true});SharedPCTargetMatches=$true}
function Assert-SafePath {}
function Get-Status { $status }
function Get-SharedPCState { $shared }
function Get-ExamLabHiddenUsers { if ($script:hide) { 'Student' } }
function Get-ExamLabProfileEvidence {}
function Get-LocalUser { @{Name='Student';Enabled=$true} }
function Get-ExamLabBootKey { $script:boot }
function Test-ControllerNoGuestSession { $script:idle }
function Read-ExamLabSettingChanges { $ledger }
function Write-ExamLabMaintenanceJson($path,$value) { [IO.File]::WriteAllText($path,($value|ConvertTo-Json -Depth 10)) }
function Get-Service { $script:svc }
function Set-CimInstance($Property,$OperationTimeoutSec) {
    if ($Property.Count -ne 1 -or $false -ne $Property.EnableSharedPCMode) { throw 'посторонняя запись' }
    $script:writes++
    $shared.Instance.EnableSharedPCMode=$false
}
function MustFail([scriptblock]$block) {
    try { & $block } catch { return }
    throw "Не получен отказ $block"
}
try {
    foreach ($legacy in $true,$false) {
        $script:writes=0; $script:idle=$true; $script:hide=$false; $script:boot='first'
        $script:svc=[pscustomobject]@{StartType='Automatic';Status='StartPending'}
        $script:svc | Add-Member ScriptMethod WaitForStatus { $this.Status='Running' }
        $i=[pscustomobject]@{EnableSharedPCMode=$legacy;AccountModel=[uint32]2;DeletionPolicy=0;EnableAccountManager=$true
            SetEduPolicies=$false;SetPowerPolicies=$false;RestrictLocalStorage=$false}
        $shared=[pscustomobject]@{State='Observed';Count=1;Instance=$i}
        $ledger=[pscustomobject]@{Schema=1;Values=[pscustomobject]@{}}
        foreach ($prop in $i.PSObject.Properties) {
            $value=if ($prop.Name -eq 'EnableSharedPCMode') {$true} else {$prop.Value}
            $ledger.Values | Add-Member -NotePropertyName "SharedPC.$($prop.Name)" -NotePropertyValue @{
                Before=@{Present=$false};Applied=@{Present=$true;Value=$value}}
        }
        $script:idle=$false
        MustFail { Set-ExamLabAccountMode $ctx $shared $status }
        $script:idle=$true
        $ledger.Values.'SharedPC.AccountModel'.Before.Present=$true
        MustFail { Set-ExamLabAccountMode $ctx $shared $status }
        $ledger.Values.'SharedPC.AccountModel'.Before.Present=$false
        $i.DeletionPolicy=$null
        MustFail { Set-ExamLabAccountMode $ctx $shared $status }
        $i.DeletionPolicy=0
        Set-ExamLabAccountMode $ctx $shared $status
        Set-ExamLabAccountMode $ctx $shared $status
        if ($script:writes -ne [int]$legacy -or !(Test-SharedPCTarget $shared)) { throw 'повтор CSP' }
        if ($legacy -and (Get-ExamLabAccountReadiness $accounts) -ne 'Restart') { throw 'до reboot' }
        $script:boot='new'
        if ((Get-ExamLabAccountReadiness $accounts) -ne 'Running') { throw 'после reboot' }
        $script:svc.StartType='Disabled'
        if ((Get-ExamLabAccountReadiness $accounts -Start) -ne 'Disabled') { throw 'отключена' }
        $script:hide=$true
        if ((Get-ExamLabAccountReadiness $accounts) -ne 'Unknown') { throw 'скрытая запись' }
    }
    'PASS: сверка 7 полей, переход, повтор, служба и перезагрузка (имитация Windows).'
} finally { [IO.Directory]::Delete($script:DataRoot,$true) }
