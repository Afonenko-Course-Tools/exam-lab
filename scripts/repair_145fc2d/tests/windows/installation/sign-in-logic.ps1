# Проверка выбора политики и точных изменений LGPO без записи в реестр.
param([string]$Setup = "$PSScriptRoot/../../../setup")
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. "$Setup/ExamLabSignInPolicy.ps1"
. "$Setup/installer/modules/Policies.ps1"
. "$Setup/maintenance/modules/Settings.ps1"
$accounts = @([pscustomobject]@{Name='Lab'; Sid='X'},[pscustomobject]@{Name='Operator'; Sid='Y'},[pscustomobject]@{Name='Hidden'; Sid='Z'})
$local = @($accounts | ForEach-Object { [pscustomobject]@{Name=$_.Name; SID=@{Value=$_.Sid}; Enabled=$true} })
$before = [pscustomobject]@{AutoLogon='NotConfigured'; LocalUsers='NotConfigured'; LastUser='Shown'}
$first = Get-OrdinarySignInPlan $accounts $local @('Hidden') $before $false
if (($first.LocalSids -join ',') -cne 'X,Y' -or -not $first.ShowLocalUsers) { throw 'Потерян список обычных учётных записей.' }
$before.AutoLogon='Enabled'
$local[1].Enabled=$false
$plan = Get-OrdinarySignInPlan $accounts $local @('Hidden') $before $false
if (($plan.LocalSids -join ',') -cne 'X' -or $plan.Original.AutoLogon -ne 'Enabled') { throw 'Автовход и обычные пользователи независимы.' }
$before.LocalUsers = 'Hidden'
if ((Get-OrdinarySignInPlan $accounts $local @() $before $false).ShowLocalUsers) { throw 'Переопределена исходная политика.' }
$legacy = Get-OrdinarySignInPlan $accounts $local @('Hidden') $before $true
if ($legacy.ShowLocalUsers) { throw 'Изменена чужая политика при обновлении.' }
$script:settings=[pscustomobject]@{OrdinarySignIn=$first}
function Read-ExamLabSettingChanges { $script:settings }
function Get-ExamLabSignInSummary { $before }
function Save-InstallReport($Name,$Data) { $script:result=$Data }
Confirm-PilotSignInPolicy
if ($script:result.Status -cne 'NeedsReview') { throw 'Скрыты выбранные пользователи' }
$before.LocalUsers='Shown'
Confirm-PilotSignInPolicy
if ($script:result.Status -cne 'Preserved' -or $script:result.ScreenProbed) { throw 'Не подтверждено сохранение политики' }
'PASS Сохранены скрытые пользователи и исходная политика входа.'
