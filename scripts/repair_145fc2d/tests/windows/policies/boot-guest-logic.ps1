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

& {
    $script:ControllerConfigurationFile='config'
    $script:ControllerHealthFile='health'
    $script:completed=$false
    $script:attempts=0
    $script:healthLog=@()
    $env:COMPUTERNAME='mock-pc'
    function Get-ControllerUtc { '2026-12-23T12:01:00.000Z' }
    function Read-ControllerConfiguration { @{deviceId='pc';token='test'} }
    function New-ExamLabHttpClient { [IO.MemoryStream]::new() }
    function Write-ControllerJson($Path,$Value) {
        if ($Path -cne 'health') { throw 'Записан маркер успешной загрузки' }
        $script:healthLog+=$Value
    }
    function Invoke-ControllerRequest($Client,$Configuration,$Result,$Readiness,$ClientReport,[switch]$ResponseEnvelope) {
        if ($Result -or $Readiness -or $ClientReport.guestState -or $ClientReport.installation -or
            $Configuration.deviceId -cne 'pc' -or $ClientReport.support.recovery.reason -cne 'previous-guest') { throw 'Данные' }
        $script:attempts++
        if ($script:attempts -eq 1) { throw 'controller-unreachable' }
        @{Assignment=@{mode='exam'}}
    }
    $errorRecord=[InvalidOperationException]::new('test')
    $errorRecord.Data['PreviousGuest']=$true
    1..2 | ForEach-Object { Send-ExamLabRecoveryStatus '2026-12-23T12:00:00.000Z' $errorRecord }
    if ($script:attempts -ne 2 -or $script:healthLog[0].Status -cne 'Unavailable' -or
        !$script:healthLog[1].LastValidContactUtc -or $script:healthLog[1].Readiness -or $script:completed) {
        throw 'Некорректное восстановление опроса'
    }
}
'PASS Восстановление связи после недоступности сети без применения ответа.'

& {
    . (Join-Path $Modules 'Accounts.ps1')
    function Test-SharedPCGuestRosterReady { $true }
    function Get-SharedPCState { 'ready' }
    function Test-ControllerNoGuestSession { $fault -ne 'session' }
    function Get-ExamLabAdministratorSids { if ($fault -eq 'admin') { $guest.SID.Value } }
    function Get-CimInstance {
        if ($fault -eq 'cim') { throw 'cim' }
        if ($fault -eq 'loaded') { [pscustomobject]@{SID=$guest.SID.Value;Loaded=$true;Special=$false} }
    }
    function Get-ExamLabGuestCreationEvent { if ($fault -ne 'creation') { @{RecordId=25} } }
    function Get-WinEvent($FilterXPath) {
        if ($fault -eq 'audit') { throw 'audit' }
        if (!$FilterXPath.Contains($guest.SID.Value) -or !$FilterXPath.Contains($guest.Name) -or
            !$FilterXPath.Contains('4725') -or !$FilterXPath.Contains('S-1-5-18')) { throw 'Неверный фильтр' }
        @{RecordId=if ($fault -eq 'order') { 20 } else { 42 }}
    }
    function Test-ExamLabProfileRegistryEmpty { $fault -ne 'registry' }
    function Get-LocalGroup { @{SID=@{Value='other'}} }
    function Get-LocalGroupMember { if ($fault -eq 'group') { $guest } }
    function Get-LocalUser { if ($fault -eq 'sam') { $student } else { $guest } }
    foreach ($fault in 'audit','order','sam','registry','group','') {
        $allowed=$false
        try { $allowed=Test-ExamLabProfileRemoved $guest @{RecordId=25} }
        catch { if ($fault -ne 'audit') { throw } }
        if ($allowed -ne (!$fault)) { throw "Неправильная проверка очистки $fault" }
    }
    # Отказы до обращения к реестру. Настоящие SAM, WTS и реестр не используются.
    foreach ($fault in 'cim','session','admin') {
        $proof=Get-ExamLabGuestRosterEvidence @($guest) @()
        if ($proof.VerifiedInactive) { throw "Пропущен отказ $fault" }
    }
}
'PASS Отключение точного SID после создания, недоступная история, CIM, WTS и чужие группы.'
