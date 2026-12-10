#requires -Version 7.6
Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Import-Module (Join-Path $PSScriptRoot '../../../windows/controller/ExamLab.Controller.psm1') -Force
$script:DataRoot = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($script:DataRoot)
$script:SharedPcGuestName = '\Ashpctac[0-9a-f]{5}\z'
. ([ScriptBlock]::Create((Read-ExamLabTestSource (Join-Path $PSScriptRoot '../../../windows/accounts/ExamLab.AutoLogon.ps1'))))

$script:registry = [pscustomobject]@{
    Values=@{}; Writes=[Collections.Generic.List[string]]::new(); FailNextWrite=$false
}
$script:registry | Add-Member ScriptMethod GetValue {
    param($name, $missing, $options)
    if ($name -cnotin 'AutoAdminLogon','DefaultUserName','DefaultDomainName','ForceAutoLogon','AutoLogonCount') {
        throw 'Автовход попытался прочитать параметр вне разрешённого списка.'
    }
    $this.Values[$name]
}
$script:registry | Add-Member ScriptMethod GetValueKind { 'String' }
$script:registry | Add-Member ScriptMethod SetValue {
    param($name, $value, $kind)
    if ($name -cnotin 'AutoAdminLogon','DefaultUserName') { throw 'Запись вне двух разрешённых параметров.' }
    $intent = Read-ExamLabAutoLogonRecord
    if ($intent.Schema -ne 2 -or -not $intent.Values.$name.Applied.Present -or
        $intent.Values.$name.Applied.Kind -cne $kind -or $intent.Values.$name.Applied.Value -cne $value) {
        throw 'Явный intent не сохранён до записи Winlogon.'
    }
    if ($this.FailNextWrite) { $this.FailNextWrite=$false; throw 'Подставной отказ записи Windows.' }
    $this.Writes.Add("$name=$value/$kind")
    if ($kind -cne 'String') { throw 'Изменён тип Winlogon.' }
    $this.Values[$name]=$value
}
$script:registry | Add-Member ScriptMethod Dispose { }
$script:noGuest = $true
$script:blockingPolicy = $false
$script:ordinary = [pscustomobject]@{ Sid='S-1-5-21-1-2-3-1001'; Name='PC-13' }

function Test-ExistingFile([string]$Path) { [IO.File]::Exists($Path) }
function Assert-SafePath([string]$Path) {
    if (-not [IO.File]::Exists($Path)) { throw 'Нет защищённой записи.' }
}
function Open-ExamLabAutoLogonKey([switch]$Writable) { $script:registry }
function Assert-ExamLabAutoLogonAccount($Record) {
    if ($Record.Sid -cne $script:ordinary.Sid -or $Record.UserName -ine $script:ordinary.Name) {
        throw 'Подставная проверка не подтвердила исходную учётную запись.'
    }
}
function Assert-ExamLabAutoLogonPolicy {
    if ($script:blockingPolicy) { throw 'Подставная политика не допускает автовход.' }
}
function Test-ControllerNoGuestSession { $script:noGuest }

function Assert-Throws([scriptblock]$Action) {
    try { & $Action | Out-Null }
    catch { return }
    throw 'Ожидался безопасный отказ.'
}

try {
    foreach ($flag in $null,'0') {
        $script:registry.Values=@{}
        if ($null -ne $flag) { $script:registry.Values.AutoAdminLogon=$flag }
        Initialize-ExamLabAutoLogonBaseline @($script:ordinary)
        Suspend-ExamLabAutoLogon 'Exam'
        if ((Restore-ExamLabAutoLogon) -cne 'NotPending' -or $script:registry.Writes.Count -or
            [IO.File]::Exists($script:AutoLogonRecord)) { throw 'Нет автовхода, но появилась запись или изменился Winlogon.' }
        $expectedState = if ($null -eq $flag) { 'not-configured' } else { 'disabled' }
        if ((Get-ExamLabAutoLogonState) -cne $expectedState) { throw 'Неверное диагностическое состояние автовхода.' }
    }

    $script:registry.Values=@{AutoAdminLogon='1'; DefaultUserName='PC-13'; DefaultDomainName='.'}
    Assert-Throws { Suspend-ExamLabAutoLogon 'Exam' }
    Assert-Throws { Initialize-ExamLabAutoLogonBaseline @() }
    $script:registry.Values.AutoLogonCount=1
    Assert-Throws { Initialize-ExamLabAutoLogonBaseline @($script:ordinary) }
    $script:registry.Values.Remove('AutoLogonCount')
    $script:blockingPolicy = $true
    Assert-Throws { Initialize-ExamLabAutoLogonBaseline @($script:ordinary) }
    $script:blockingPolicy = $false
    if ($script:registry.Writes.Count -or [IO.File]::Exists($script:AutoLogonRecord)) {
        throw 'Неизвестный владелец, счётчик или чужая политика вызвали изменение.'
    }

    $script:registry.Values.DefaultPassword=''
    Initialize-ExamLabAutoLogonBaseline @($script:ordinary)
    if (-not (Read-ExamLabAutoLogonRecord) -or (Get-ExamLabAutoLogonState) -cne 'enabled') {
        throw 'Не записан исходный автовход без изменения Windows.'
    }
    $baseline=Read-ExamLabAutoLogonRecord
    if ($baseline.Schema -ne 2 -or $baseline.Values.AutoAdminLogon.Original.Value -cne '1' -or
        $baseline.Values.DefaultUserName.Original.Value -cne 'PC-13') { throw 'Явный baseline не сохранён.' }
    # Strictly known seven-field legacy records are readable without writing Windows.
    $legacy = $baseline | Select-Object Schema,Sid,UserName,DomainName,Force,Pause,GuestName
    $legacy.Schema=1
    Write-ControllerJson $script:AutoLogonRecord $legacy
    if ((Read-ExamLabAutoLogonRecord).Schema -ne 2) { throw 'Known legacy state was not exposed explicitly.' }
    $bad = Read-ExamLabAutoLogonRecord
    $bad.Values.AutoAdminLogon.Original.Present=$false
    Write-ControllerJson $script:AutoLogonRecord $bad
    Assert-Throws { Read-ExamLabAutoLogonRecord }
    Write-ControllerJson $script:AutoLogonRecord $legacy
    $script:registry.FailNextWrite=$true
    Assert-Throws { Suspend-ExamLabAutoLogon 'Prepare' }
    if ((Read-ExamLabAutoLogonRecord).Pause -cne 'Prepare' -or $script:registry.Values.AutoAdminLogon -cne '1' -or
        (Restore-ExamLabAutoLogon -ForPreparation) -cne 'Restored' -or $script:registry.Writes.Count) {
        throw 'Небезопасный повтор после прерывания между журналом и реестром.'
    }

    Suspend-ExamLabAutoLogon 'Exam'
    Suspend-ExamLabAutoLogon 'Exam'
    if ($script:registry.Writes.Count -ne 1 -or $script:registry.Writes[0] -cne 'AutoAdminLogon=0/String' -or
        (Restore-ExamLabAutoLogon -ForPreparation) -cne 'NotPending') { throw 'Приостановка выхода из exam неидемпотентна.' }

    $script:registry.Values.DefaultUserName='other-user'
    Save-ExamLabAutoLogonObservedGuest 'shpctac12345'
    Assert-Throws { Restore-ExamLabAutoLogon }
    if ($script:registry.Writes.Count -ne 1) { throw 'Исходный автовход перекрыл чужую запись.' }

    $script:registry.Values.DefaultUserName='shpctac12345'
    Save-ExamLabAutoLogonObservedGuest 'shpctac12345'
    $script:noGuest = $false
    Assert-Throws { Restore-ExamLabAutoLogon }
    $script:noGuest = $true
    $script:blockingPolicy = $true
    Assert-Throws { Restore-ExamLabAutoLogon }
    $script:blockingPolicy = $false
    # Fail the ordinary-name restore after its intent, retain observed Windows Guest provenance.
    $script:registry.FailNextWrite=$true
    Assert-Throws { Restore-ExamLabAutoLogon }
    $pending=Read-ExamLabAutoLogonRecord
    if ($pending.GuestName -cne 'shpctac12345' -or $pending.Values.DefaultUserName.Applied.Value -cne 'PC-13' -or
        $script:registry.Values.DefaultUserName -cne 'shpctac12345') { throw 'Observed Guest was incorrectly recorded as our applied value.' }
    if ($script:registry.Writes.Count -ne 1 -or (Restore-ExamLabAutoLogon) -cne 'Restored' -or
        ($script:registry.Writes -join '|') -cne 'AutoAdminLogon=0/String|DefaultUserName=PC-13/String|AutoAdminLogon=1/String' -or
        $script:registry.Values.DefaultDomainName -cne '.' -or (Restore-ExamLabAutoLogon) -cne 'NotPending') {
        throw 'Восстановление не сохранило исходный домен, режим и точную учётную запись.'
    }
    # Failure after username restore but before flag restore is resumable using known pause guards.
    Suspend-ExamLabAutoLogon 'Exam'
    $script:registry.FailNextWrite=$true
    Assert-Throws { Restore-ExamLabAutoLogon }
    if ((Read-ExamLabAutoLogonRecord).Values.AutoAdminLogon.Applied.Value -cne '1' -or
        $script:registry.Values.AutoAdminLogon -cne '0' -or (Restore-ExamLabAutoLogon) -cne 'Restored') {
        throw 'Flag restore intent interruption was not resumed.'
    }
    if ($script:registry.Values.DefaultPassword -cne '' -or
        [IO.File]::ReadAllText($script:AutoLogonRecord) -match 'DefaultPassword|Password|LSA') {
        throw 'Password was accessed, changed or journaled.'
    }
} finally { [IO.Directory]::Delete($script:DataRoot, $true) }

'PASS: защищённое владение, отказ от чужого автовхода, подготовка, Guest, восстановление и повтор без изменения политик.'
