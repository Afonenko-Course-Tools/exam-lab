#requires -Version 7.6
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Import-Module (Join-Path $PSScriptRoot '../windows/ExamLab.Controller.psm1') -Force
$script:DataRoot = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($script:DataRoot)
$script:SharedPcGuestName = '\Ashpctac[0-9a-f]{5}\z'
. (Join-Path $PSScriptRoot '../windows/ExamLab.AutoLogon.ps1')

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

    Initialize-ExamLabAutoLogonBaseline @($script:ordinary)
    if (-not (Read-ExamLabAutoLogonRecord) -or (Get-ExamLabAutoLogonState) -cne 'enabled') {
        throw 'Не записан исходный автовход без изменения Windows.'
    }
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
    if ($script:registry.Writes.Count -ne 1 -or (Restore-ExamLabAutoLogon) -cne 'Restored' -or
        ($script:registry.Writes -join '|') -cne 'AutoAdminLogon=0/String|DefaultUserName=PC-13/String|AutoAdminLogon=1/String' -or
        $script:registry.Values.DefaultDomainName -cne '.' -or (Restore-ExamLabAutoLogon) -cne 'NotPending') {
        throw 'Восстановление не сохранило исходный домен, режим и точную учётную запись.'
    }
} finally { [IO.Directory]::Delete($script:DataRoot, $true) }

'PASS: защищённое владение, отказ от чужого автовхода, подготовка, Guest, восстановление и повтор без изменения политик.'
