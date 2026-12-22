# Проверяем решение normal и старта Poll без настоящих SAM, WTS и реестра.
param([string]$Modules = "$PSScriptRoot/../../../windows/runtime/modules")
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
foreach ($name in 'Accounts','Context','Mode','Loop') { . (Join-Path $Modules "$name.ps1") }

$script:CodeRoot = $script:RuntimeRoot = $script:DataRoot = $Modules
$script:LoadedSourceHash = 'test'
$script:RuntimeSourceHashes = @{}
$script:SharedPcGuestName = '\Ashpctac[0-9a-f]{5}\z'
$script:ModeFile = 'mode.json'
$script:ConfigFile = [IO.Path]::GetTempFileName()
$student = [pscustomobject]@{Name='Student'; SID=@{Value='S-1-5-21-1-2-3-1001'}}
$guest = [pscustomobject]@{Name='shpctac123ab'; SID=@{Value='S-1-5-21-1-2-3-1002'}; Enabled=$false}
$script:users = @($student,$guest)
function Assert-Host {}
function Assert-SafePath {}
function Import-Module {}
function Get-FileHash([string]$LiteralPath) {
    if ($LiteralPath -like '*LGPO.exe') { return @{Hash='0C97F29543418B30340C4FF5D930D31E6196DD59C2CC74B6B890FA7B90C910C7'} }
    @{Hash='test'}
}
function Get-AuthenticodeSignature { @{Status='Valid'; SignerCertificate=@{Subject='O=Microsoft Corporation'}} }
function Test-ExistingFile { $false }
function Get-LocalUser { $script:users }
function Get-ExamLabOwnedRecoverySid {}
function Get-ExamLabOwnedSshServiceSid {}
function Get-SharedPCState { throw 'MDM недоступен' }
function Write-ControllerJson($Path,$Value) { $script:completed = $Value.Completed }
function Set-ExamLabMode($Mode) {
    if ($Mode -ne 'normal') { throw 'Ожидался normal' }
    $context = Read-Context -AllowRosterDriftOnlyForNormal
    @{
        IdentityUnconfirmed=$context.IdentityUnconfirmed
        Prepared=$true; Conflicts=@(); EffectiveMode='Unconfirmed'; OwnSourceNormal=$true
        Components=@{Usb=@{EffectiveReadbackPending=$true; EffectiveEntries=@(); SourceNormal=$true; OwnSourceEntries=0}
                     Network=@{SourceNormal=$true}}
        Normal=@{SourceCleanupCompleted=$true; Collection=@{Errors=@()}; AutoLogon='NotPending'}
    }
}
function Assert-BootDecision([bool]$Expected) {
    $script:completed = $false
    $normal = Set-ExamLabMode normal
    if ((Test-ExamLabNormalSourcesConfirmed $normal) -ne $Expected) { throw 'Неверное подтверждение normal' }
    try { Invoke-ExamLabBootNormal 'boot' }
    catch { if ($_.Exception.Message -ne 'Восстановление normal при загрузке не подтверждено.') { throw } }
    if ($script:completed -ne $Expected) { throw 'Неверный результат старта Poll' }
}
try {
    [IO.File]::WriteAllText($script:ConfigFile,'{"OrdinaryAccounts":[{"Sid":"S-1-5-21-1-2-3-1001","Name":"Student"}]}')
    # Штатный сбор при недоступном MDM оставляет расхождение, но не мешает снятию ограничений.
    Assert-BootDecision $false
    # Подменяем только результат сбора доказательств, сохраняя проверку остальных учётных записей.
    function Get-ExamLabGuestRosterEvidence {
        [pscustomobject]@{Sid=$guest.SID.Value; VerifiedInactive=$true}
    }
    Assert-BootDecision $true
    if ((Read-Context).IdentityUnconfirmed) { throw 'Строгая проверка и normal разошлись' }
    $script:users += [pscustomobject]@{Name='Other'; SID=@{Value='S-1-5-21-1-2-3-1003'}}
    Assert-BootDecision $false
} finally { [IO.File]::Delete($script:ConfigFile) }
'PASS: подтверждённый остаток Guest, недоступный MDM и посторонняя учётная запись.'
