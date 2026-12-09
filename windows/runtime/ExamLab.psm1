#requires -Version 7.6
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$localAccountsSource = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '../accounts/ExamLab.LocalAccounts.ps1')).Replace("`r`n", "`n")
$localAccountsHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($localAccountsSource)))
if ($localAccountsHash -cne '@LOCAL_ACCOUNTS_SHA256@') { throw 'ExamLab.LocalAccounts.ps1 failed SHA-256 verification.' }
. (Join-Path $PSScriptRoot '../accounts/ExamLab.LocalAccounts.ps1')
$script:CodeRoot = Join-Path $env:ProgramFiles 'ExamLab'
$script:DataRoot = Join-Path $env:ProgramData 'ExamLab'
$script:ConfigFile = Join-Path $script:DataRoot 'pc.json'
$script:ModeFile = Join-Path $script:DataRoot 'mode.json'
$script:ControllerConfigurationFile = Join-Path $script:DataRoot 'controller-registration.json'
$script:ControllerStateFile = Join-Path $script:DataRoot 'controller-state.json'
$script:ControllerHealthFile = Join-Path $script:DataRoot 'controller-health.json'
$script:ControllerProbeOptIn = Join-Path $script:DataRoot 'controller-policy-probe.enabled'
$script:ControllerProbeStatusFile = Join-Path $script:DataRoot 'controller-policy-probe.json'
$script:SharedPcGuestName = '\Ashpctac[0-9a-f]{5}\z'
Import-Module (Join-Path $PSScriptRoot '../controller/ExamLab.Controller.psm1')
$script:Namespace = 'root\cimv2\mdm\dmmap'
$script:LoadedSourceHash = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash

function Test-ExistingFile {
    param([string]$Path)
    try { $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] { return $false }
    if ($item -isnot [IO.FileInfo]) { throw "Ожидался файл: $Path" }
    return $true
}

function Assert-NativeAMD64 {
    # Тот же native API, что в Prepare-ExamLab; x64-эмуляция на ARM64 не подходит.
    $build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
    $product = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions'
    if ($build -lt 19041 -or $product.ProductType -ne 'WinNT') { throw 'Нужен Windows client build19041 или новее.' }
    if (-not ('ExamLabNativePlatform' -as [type])) {
        Add-Type -TypeDefinition ([IO.File]::ReadAllText((Join-Path $PSScriptRoot '../shared/native/ExamLabNativePlatform.cs')))
    }
    [UInt16]$processMachine = 0; [UInt16]$nativeMachine = 0
    $currentProcess = [Diagnostics.Process]::GetCurrentProcess()
    try {
        try { $detected = [ExamLabNativePlatform]::IsWow64Process2($currentProcess.Handle,[ref]$processMachine,[ref]$nativeMachine) }
        catch { throw 'Не удалось определить native architecture Windows через IsWow64Process2.' }
        if (-not $detected) { throw ('IsWow64Process2 не определил native architecture; Win32 error ' + [Runtime.InteropServices.Marshal]::GetLastWin32Error()) }
        if ($nativeMachine -ne 0x8664) { throw ('Нужна native AMD64 Windows; NativeMachine=0x{0:X4}' -f $nativeMachine) }
    } finally { $currentProcess.Dispose() }
}

function Assert-Host {
    if ($env:OS -ne 'Windows_NT' -or $PSVersionTable.PSEdition -ne 'Core' -or
        -not [Environment]::Is64BitProcess -or $PSVersionTable.PSVersion -lt [version]'7.6') {
        throw 'Нужна Windows x64 и штатный PowerShell 7 x64.'
    }
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') {
        throw 'Запустите фиксированное задание ExamLab из повышенного административного сеанса.'
    }
    if ((Test-ExistingFile (Join-Path $script:DataRoot 'state.json'))) {
        throw 'Обнаружен state.json прежнего прототипа. Миграция и старый finish не выполняются.'
    }
    Assert-NativeAMD64
    $machine=Get-CimInstance Win32_ComputerSystem
    $os=Get-CimInstance Win32_OperatingSystem
    if ([int]$os.BuildNumber -lt 19041 -or [int]$os.ProductType -ne 1) { throw 'Нужна Windows client build19041 или новее.' }
    if ($machine.PartOfDomain) { throw 'Доменная политика пока не поддерживается.' }
}

function Assert-SafePath {
    param([string]$Path, [switch]$Readable, [switch]$AlertPayload)
    $item=Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point: $Path" }
    $trusted = @(Get-ExamLabAdministratorSids -IncludeBuiltIn)
    $acl=Get-Acl -LiteralPath $Path
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { throw "Чужой владелец: $Path" }
    $mutation=[Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor
        [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [Security.AccessControl.FileSystemRights]::TakeOwnership
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -in $trusted) { continue }
        # Штатное наследование Program Files для установленного экрана тревоги.
        if ($Readable -and $AlertPayload -and $rule.IsInherited -and
            $rule.IdentityReference.Value -ceq 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') { continue }
        # CREATOR OWNER заменяется доверенным создателем дочернего объекта.
        # Остальные InheritOnly ACE проверяем: они дадут доступ новым mode/tmp.
        if ($rule.IdentityReference.Value -eq 'S-1-3-0' -and
            ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
        if (-not $Readable -or ($rule.FileSystemRights -band $mutation)) { throw "Небезопасный доступ: $Path" }
    }
}

$script:RuntimeRoot = $PSScriptRoot
$script:RuntimeSourceHashes = @{}
foreach ($path in @(
    (Join-Path $PSScriptRoot 'modules/Accounts.ps1'),
    (Join-Path $PSScriptRoot 'modules/Context.ps1'),
    (Join-Path $PSScriptRoot 'modules/Preparation.ps1'),
    (Join-Path $PSScriptRoot 'modules/Mode.ps1'),
    (Join-Path $PSScriptRoot 'modules/Observation.ps1'),
    (Join-Path $PSScriptRoot 'modules/Loop.ps1'),
    (Join-Path $PSScriptRoot '../shared/native/ExamLabNativePlatform.cs')
)) { $script:RuntimeSourceHashes[$path] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash }
. (Join-Path $PSScriptRoot 'modules/Accounts.ps1')
. (Join-Path $PSScriptRoot 'modules/Context.ps1')
. (Join-Path $PSScriptRoot 'modules/Preparation.ps1')
. (Join-Path $PSScriptRoot 'modules/Mode.ps1')
. (Join-Path $PSScriptRoot 'modules/Observation.ps1')
. (Join-Path $PSScriptRoot 'modules/Loop.ps1')

$script:FileTraceLoaded = $false
if ($PSScriptRoot -eq $script:CodeRoot) {
    $fileTrace = Join-Path $script:CodeRoot 'ExamLab.FileTrace.ps1'
    try {
        if (Test-ExistingFile $fileTrace) {
            Assert-SafePath $script:CodeRoot -Readable
            Assert-SafePath $fileTrace -Readable
            . $fileTrace
            $script:FileTraceLoaded = $true
        }
    } catch { Write-Warning 'Установленный обработчик FileIO.light недоступен.' }
} else {
    . (Join-Path $PSScriptRoot '../trace/ExamLab.FileTrace.ps1')
    $script:FileTraceLoaded = $true
}

$script:LtiClientLoaded = $false
if ($PSScriptRoot -eq $script:CodeRoot) {
    $ltiCertificate = Join-Path $script:CodeRoot 'ExamLab.LtiCertificate.ps1'
    $ltiClient = Join-Path $script:CodeRoot 'ExamLab.LtiClient.ps1'
    try {
        if ((Test-ExistingFile $ltiCertificate) -or (Test-ExistingFile $ltiClient)) {
            Assert-SafePath $script:CodeRoot -Readable
            Assert-SafePath $ltiCertificate -Readable
            Assert-SafePath $ltiClient -Readable
            . $ltiCertificate
            . $ltiClient
            $script:LtiClientLoaded = $true
        }
    } catch { Write-Warning 'Установленный обработчик сертификата Guest недоступен.' }
}

$script:AutoLogonLoaded = $false
try {
    $autoLogonHelper = Join-Path $PSScriptRoot '../accounts/ExamLab.AutoLogon.ps1'
    if ($PSScriptRoot -eq $script:CodeRoot) {
        Assert-SafePath $script:CodeRoot -Readable
        Assert-SafePath $autoLogonHelper -Readable
    }
    . $autoLogonHelper
    $script:AutoLogonLoaded = $true
} catch { Write-Warning 'Установленная проверка автовхода Windows недоступна.' }

Export-ModuleMember -Function Get-ExamLabStatus,Initialize-ExamLab,Set-ExamLabMode,Invoke-ExamLabControllerLoop,Get-ExamLabControllerGuestBinding,Invoke-ExamLabFileTraceProbe,Test-ExamLabFileTraceNormal,Get-ExamLabSetupAccountIssue,Get-ExamLabGuestRosterEvidence
