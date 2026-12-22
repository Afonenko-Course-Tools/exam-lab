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
if (-not $legacy.ShowLocalUsers -or $legacy.Source -ne 'PreparedRoster') { throw 'Нет маршрута обновления старой подготовки.' }
$script:settings=[pscustomobject]@{OrdinarySignIn=$legacy; Values=[pscustomobject]@{'SharedPC.EnableSharedPCMode'=@{Before=@{Present=$false};Applied=@{Value=$true}}}}
$stage=$diagnosticReport=[IO.Directory]::CreateTempSubdirectory().FullName
$examLabStatePath=$stage
$script:result=$null
$script:enum=0
$script:changes=0
function Read-ExamLabSettingChanges { $script:settings }
function Write-ExamLabMaintenanceJson($Path,$Value) { $script:settings=$Value }
function Assert-ExamLabProtectedPath($Path,[switch]$Readable) {}
function Get-FileHash { @{Hash='0C97F29543418B30340C4FF5D930D31E6196DD59C2CC74B6B890FA7B90C910C7'} }
function Get-AuthenticodeSignature { @{Status='Valid';SignerCertificate=@{Subject='O=Microsoft Corporation'}} }
function Get-ExamLabSignInSummary { $before }
function Save-InstallReport($Name,$Data) { $script:result=$Data }
function Add-ExamLabInstallResidual {}
function Get-ExamLabSignInPolicy($Name) {
    $status = if ($Name -eq 'EnumerateLocalUsers' -and -not $script:enum) { 'Hidden' } else { 'Shown' }
    [pscustomobject]@{Name=$Name;Status=$status;Value=0}
}
function Test-Lgpo {
    $global:LASTEXITCODE=0
    if ($args[0] -eq '/parse') {
        "Computer`nSOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`ndontdisplaylastusername`nDWORD:0"
        "Computer`nSOFTWARE\Policies\Microsoft\Windows\System`nEnumerateLocalUsers`nDWORD:$script:enum"
        return
    }
    $lines=[IO.File]::ReadAllLines($args[1],[Text.Encoding]::Unicode)
    if (($lines -join '|') -cne 'Computer|Software\Policies\Microsoft\Windows\System|EnumerateLocalUsers|DWORD:1|') { throw 'Изменены посторонние параметры.' }
    $script:changes++
    $script:enum=1
}
try {
    $pol=Join-Path $stage 'Registry.pol'
    [IO.File]::WriteAllText($pol,'test')
    Set-PilotSignInPolicy Test-Lgpo $pol unused
    if ($script:result.Status -ne 'Applied' -or $script:result.ScreenProbed -or $script:changes -ne 1) { throw 'Применение не подтверждено.' }
    if ($script:settings.Values.'SignIn.EnumerationPolicy'.Before.Value -ne 0 -or
        $script:settings.Values.'SignIn.EnumerateLocalUsers'.Applied.Value -ne 1) { throw 'Нет адресного журнала.' }
    Set-PilotSignInPolicy Test-Lgpo $pol unused
    if ($script:changes -ne 1 -or $script:result.Status -ne 'Unchanged') { throw 'Повторный Apply перезаписывает настройки.' }
    $script:settings.OrdinarySignIn.ShowLocalUsers=$false
    $script:enum=0
    Set-PilotSignInPolicy Test-Lgpo $pol unused
    if ($script:changes -ne 1 -or $script:result.Status -ne 'Preserved') { throw 'Нарушена исходная политика.' }
    'PASS Обычный вход, скрытые записи, обновление и повторный Apply.'
} finally { [IO.Directory]::Delete($stage,$true) }
