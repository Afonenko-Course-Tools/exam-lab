#requires -Version 7.6
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$localAccountsSource = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'ExamLab.LocalAccounts.ps1')).Replace("`r`n", "`n")
$localAccountsHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($localAccountsSource)))
if ($localAccountsHash -cne 'BD74DFF813DBED8A293713E89908EDAAEA31DC5FA6A9120FC9FB7888AFAADD2A') { throw 'ExamLab.LocalAccounts.ps1 failed SHA-256 verification.' }
. ([ScriptBlock]::Create($localAccountsSource))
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
Import-Module (Join-Path $PSScriptRoot 'ExamLab.Controller.psm1')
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
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class ExamLabNativePlatform {
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool IsWow64Process2(IntPtr process, out ushort processMachine, out ushort nativeMachine);
}
'@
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

function Test-DeclaredConfig {
    param($Config)
    if ($Config -isnot [pscustomobject] -or @($Config.PSObject.Properties.Name | Where-Object {$_ -notin @('OrdinaryAccounts','Network')}).Count -or
        $Config.PSObject.Properties.Name -notcontains 'OrdinaryAccounts' -or $Config.OrdinaryAccounts -isnot [Array] -or @($Config.OrdinaryAccounts).Count -eq 0) {
        throw 'pc.json: непустой OrdinaryAccounts и необязательный Network.'
    }
    $sids=@{}; $names=@{}
    foreach ($account in @($Config.OrdinaryAccounts)) {
        if (@($account.PSObject.Properties.Name).Count -ne 2 -or
            $account.PSObject.Properties.Name -notcontains 'Sid' -or $account.PSObject.Properties.Name -notcontains 'Name' -or
            $account.Sid -isnot [string] -or $account.Name -isnot [string] -or
            $account.Sid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$' -or
            [string]::IsNullOrWhiteSpace($account.Name) -or $account.Name.Trim() -cne $account.Name -or $account.Name -match '[\\/\x00-\x1f]' -or
            $sids.ContainsKey($account.Sid) -or $names.ContainsKey($account.Name)) { throw 'Неверный или повторный Sid/Name в OrdinaryAccounts.' }
        $sids[$account.Sid]=$true; $names[$account.Name]=$true
    }
    if ($Config.PSObject.Properties.Name -contains 'Network') {
        if ($null -eq $Config.Network) { throw 'Явный Network:null недопустим; удалите необязательный раздел.' }
        Test-ExamNetworkConfig $Config.Network
    }
    return $Config
}

function Test-LiveRoster {
    param($Config, [object[]]$LocalAccounts, [switch]$AllowDrift, [string]$ObservedGuestSid, [string[]]$InactiveGuestSids,
        [string]$RecoverySid)
    $missing=@(); $renamed=@()
    foreach ($account in @($Config.OrdinaryAccounts)) {
        $actual=@($LocalAccounts | Where-Object {$_.SID.Value -ceq $account.Sid})
        if ($actual.Count -eq 0) {
            $missing += [pscustomobject]@{Sid=$account.Sid; DeclaredName=$account.Name}
        } elseif ($actual[0].Name -cne $account.Name) {
            $renamed += [pscustomobject]@{Sid=$account.Sid; DeclaredName=$account.Name; ActualName=$actual[0].Name}
        }
    }
    # Исключения действуют только для наблюдённого Guest и доказанных неактивных остатков.
    $declared=@($Config.OrdinaryAccounts | ForEach-Object {$_.Sid})
    $unlisted=@($LocalAccounts | Where-Object { [int]($_.SID.Value.Split('-')[-1]) -ge 1000 -and
        $_.SID.Value -notin $declared -and $_.SID.Value -cne $ObservedGuestSid -and $_.SID.Value -cnotin $InactiveGuestSids -and
        $_.SID.Value -cne $RecoverySid } |
        ForEach-Object {[pscustomobject]@{Sid=$_.SID.Value; Name=$_.Name}})
    $unconfirmed=($missing.Count -gt 0 -or $renamed.Count -gt 0 -or $unlisted.Count -gt 0)
    if ($unconfirmed -and -not $AllowDrift) { throw 'Локальный roster изменён: отсутствует SID, изменено имя или есть неописанный SID. Нужна отдельная административная проверка; список не расширяется автоматически.' }
    [pscustomobject]@{IdentityUnconfirmed=$unconfirmed; MissingAccounts=$missing; RenamedAccounts=$renamed; UnlistedAccounts=$unlisted}
}

function Test-ExamLabSetupAccount($Account) {
    $sid = [regex]::Match($Account.SID.Value, '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-(?<Rid>[0-9]+)\z')
    [uint32]$rid = 0
    return ($Account.Name -ceq 'defaultuser0' -and $Account.Enabled -is [bool] -and -not $Account.Enabled -and
        $sid.Success -and [uint32]::TryParse($sid.Groups['Rid'].Value, [ref]$rid) -and $rid -ge 1000)
}

function Get-ExamLabSetupCompletionIssue($RegistryImageState, [string]$StateIni, $Setup, [object[]]$Profiles) {
    $sections = @($StateIni -split '(?m)(?=^[ \t]*\[)' | Where-Object { $_ -match '\A[ \t]*\[State\][ \t]*\r?(?=\n|\z)' })
    $fields = @(if ($sections.Count -eq 1) {
        [regex]::Matches($sections[0], '(?im)^[ \t]*ImageState[ \t]*=[ \t]*(?<Value>[^\r\n]*)')
    })
    if ($RegistryImageState -isnot [string] -or $RegistryImageState -cne 'IMAGE_STATE_COMPLETE' -or $fields.Count -ne 1 -or
        $fields[0].Groups['Value'].Value.Trim() -cnotin @('IMAGE_STATE_COMPLETE','"IMAGE_STATE_COMPLETE"')) {
        return 'Завершение установки Windows при наличии defaultuser0 не подтверждено реестром и State.ini.'
    }
    foreach ($name in 'OOBEInProgress','SystemSetupInProgress','SetupType') {
        $property = $Setup.PSObject.Properties[$name]
        if (-not $property -or $property.Value -isnot [int] -or $property.Value -ne 0) {
            return "При наличии defaultuser0 флаг установки Windows $name должен иметь значение DWORD 0."
        }
    }
    $loaded = if ($Profiles.Count -eq 1) { $Profiles[0].PSObject.Properties['Loaded'] }
    if ($Profiles.Count -gt 1 -or ($Profiles.Count -eq 1 -and
        (-not $loaded -or $loaded.Value -isnot [bool] -or $loaded.Value))) {
        return 'При наличии defaultuser0 его профиль загружен или состояние загрузки неизвестно.'
    }
}

function Get-ExamLabSetupAccountIssue([object[]]$LocalAccounts) {
    try {
        $accounts = @($LocalAccounts | Where-Object Name -eq 'defaultuser0')
        if ($accounts.Count -eq 0) { return }
        if ($accounts.Count -ne 1 -or -not (Test-ExamLabSetupAccount $accounts[0])) {
            return 'Учётная запись Windows defaultuser0 включена или её имя, SID либо состояние не подтверждены.'
        }

        $imageState = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State' -Name ImageState -ErrorAction Stop
        $stateIni = [IO.File]::ReadAllText((Join-Path ([Environment]::GetFolderPath('Windows')) 'Setup\State\State.ini'))
        $setup = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\Setup' -ErrorAction Stop
        $sid = $accounts[0].SID.Value
        $profiles = @(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" -ErrorAction Stop)
        Get-ExamLabSetupCompletionIssue $imageState $stateIni $setup $profiles
    } catch { return 'Состояние установки Windows или профиля defaultuser0 недоступно для чтения.' }
}

function Get-ExamLabGuestCreationEvent([string]$Sid, [string]$Name, [int]$MaxEvents = 1) {
    if ($Sid -cnotmatch '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\z' -or
        $Name -cnotmatch $script:SharedPcGuestName) { return }
    $filter = "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4720] and " +
        "EventData[Data[@Name='TargetSid']='$Sid' and Data[@Name='TargetUserName']='$Name' and Data[@Name='SubjectUserSid']='S-1-5-18']]"
    $readError = if ($MaxEvents -gt 1) { 'Stop' } else { 'SilentlyContinue' }
    Get-WinEvent -LogName Security -FilterXPath $filter -MaxEvents $MaxEvents -ErrorAction $readError
}

function Test-ExamLabInactiveGuestAccount($Account) {
    $sid = [regex]::Match($Account.SID.Value, '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-(?<Rid>[0-9]+)\z')
    [uint32]$rid = 0
    return ($Account.Name -cmatch $script:SharedPcGuestName -and $Account.Enabled -is [bool] -and -not $Account.Enabled -and
        $sid.Success -and [uint32]::TryParse($sid.Groups['Rid'].Value, [ref]$rid) -and $rid -ge 1000)
}

function Test-ExamLabInactiveGuestEvidence($Account, [object[]]$Profiles, [int]$CreationCount) {
    if ($CreationCount -ne 1 -or $Profiles.Count -ne 1) { return $false }
    $profile = $Profiles[0]
    $loaded = $profile.PSObject.Properties['Loaded']
    $special = $profile.PSObject.Properties['Special']
    return ($profile.SID -ceq $Account.SID.Value -and $loaded -and $loaded.Value -is [bool] -and -not $loaded.Value -and
        $special -and $special.Value -is [bool] -and -not $special.Value)
}

function Test-ExamLabElevatedNonSystemAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        return (-not $identity.IsSystem -and [Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator))
    } finally { $identity.Dispose() }
}

function Get-ExamLabGuestRosterEvidence([object[]]$LocalAccounts, [object[]]$OrdinaryAccounts, [switch]$IdentifyOnly, [switch]$PreviouslyPrepared, $ObservedGuest) {
    $declared = @(foreach ($account in $OrdinaryAccounts) { $account.Sid })
    $observedSid = if ($ObservedGuest) { $ObservedGuest.Sid }
    $candidates = @($LocalAccounts | Where-Object {
        $_.Name -match $script:SharedPcGuestName -and $_.SID.Value -cnotin $declared -and $_.SID.Value -cne $observedSid
    })
    if (-not $candidates.Count) { return }

    $verified = @()
    if (-not $IdentifyOnly) {
        # При недоступном WTS, MDM или SAM все кандидаты остаются расхождениями.
        try {
            $eligible = @($candidates | Where-Object { Test-ExamLabInactiveGuestAccount $_ })
            $observedName = if ($ObservedGuest) {
                $observed = @($LocalAccounts | Where-Object { $_.SID.Value -ceq $observedSid })
                if ($observed.Count -eq 1 -and $observed[0].Name -cmatch $script:SharedPcGuestName) { $observed[0].Name }
            }
            $allowRecordedPreparation = $PreviouslyPrepared -and -not $ObservedGuest -and (Test-ExamLabElevatedNonSystemAdministrator)
            if ($eligible.Count -and (-not $ObservedGuest -or $observedName) -and
                (Test-SharedPCGuestRosterReady (Get-SharedPCState) -AllowRecordedPreparation:$allowRecordedPreparation) -and
                (Test-ControllerNoGuestSession $ObservedGuest $observedName)) {
                $admins = @(Get-ExamLabAdministratorSids)
                # Для WQL ниже используются только SID, проверенные Test-ExamLabInactiveGuestAccount.
                $profileFilter = ($eligible | ForEach-Object { "SID='$($_.SID.Value)'" }) -join ' OR '
                $profileSnapshot = @(Get-CimInstance Win32_UserProfile -Filter $profileFilter -ErrorAction Stop)
                $verified = @(foreach ($account in $eligible) {
                    $sid = $account.SID.Value
                    if ($sid -cin $admins) { continue }
                    $exemption = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\SharedPC\Exemptions\'+$sid)
                    if ($exemption) { $exemption.Dispose(); continue }
                    $profiles = @($profileSnapshot | Where-Object SID -ceq $sid)
                    $creations = @(Get-ExamLabGuestCreationEvent $sid $account.Name 2)
                    if (Test-ExamLabInactiveGuestEvidence $account $profiles $creations.Count) { $sid }
                })
            }
        } catch { $verified = @() }
    }
    foreach ($candidate in $candidates) {
        [pscustomobject]@{ Sid=$candidate.SID.Value; VerifiedInactive=($candidate.SID.Value -cin $verified) }
    }
}

function Read-Context {
    param([switch]$AllowRosterDriftOnlyForNormal, $ObservedGuest, [scriptblock]$Trace = {})
    & $Trace 'validating system identity and access to installed files'
    Assert-Host
    if ($PSScriptRoot -ne $script:CodeRoot -or
        (Get-FileHash -LiteralPath (Join-Path $script:CodeRoot 'ExamLab.psm1') -Algorithm SHA256).Hash -cne $script:LoadedSourceHash) {
        throw 'Код не установлен либо изменился после загрузки; запустите новое задание.'
    }
    Assert-SafePath $script:CodeRoot -Readable
    Assert-SafePath $script:DataRoot
    foreach ($file in 'ExamLab.psm1', 'exam-lab.ps1', 'ExamLab.LocalAccounts.ps1', 'ExamLab.Usb.psm1',
        'ExamNetwork.psm1', 'ExamLab.Controller.psm1', 'LGPO.exe') {
        Assert-SafePath (Join-Path $script:CodeRoot $file) -Readable
    }
    Import-Module (Join-Path $script:CodeRoot 'ExamLab.Usb.psm1') -Force
    Import-Module (Join-Path $script:CodeRoot 'ExamNetwork.psm1') -Force
    Assert-SafePath $script:ConfigFile
    $config=Test-DeclaredConfig ([IO.File]::ReadAllText($script:ConfigFile) | ConvertFrom-Json -DateKind String)
    $revision=(Get-FileHash -LiteralPath $script:ConfigFile -Algorithm SHA256).Hash
    $metadata=$null
    if ((Test-ExistingFile $script:ModeFile)) {
        Assert-SafePath $script:ModeFile
        $metadata=[IO.File]::ReadAllText($script:ModeFile) | ConvertFrom-Json -DateKind String
        if (@($metadata.PSObject.Properties.Name).Count -ne 3 -or
            $metadata.PSObject.Properties.Name -notcontains 'Prepared' -or $metadata.Prepared -isnot [bool] -or
            $metadata.PSObject.Properties.Name -notcontains 'Revision' -or $metadata.Revision -cne $revision -or
            $metadata.PSObject.Properties.Name -notcontains 'LastCompletedMode' -or
            $metadata.LastCompletedMode -notin @($null,'normal','exam')) { throw 'Конфигурация/metadata изменена. Нужна отдельная административная подготовка, не runtime roster update.' }
    }
    & $Trace 'reading local account roster and profile evidence'
    # Ошибка чтения SAM остаётся отказом; только успешная enumeration даёт drift.
    $localAccounts=@(Get-LocalUser -ErrorAction Stop)
    $recoverySid = $null
    try { $recoverySid = Get-ExamLabOwnedRecoverySid $script:DataRoot $localAccounts { param($Path) Assert-SafePath $Path } }
    catch {
        if (-not $AllowRosterDriftOnlyForNormal) { throw }
        Write-Warning 'Запись аварийной учётной записи требует проверки. Снятие собственных ограничений продолжается.'
    }
    $observedSid = if ($ObservedGuest) { $ObservedGuest.Sid }
    $inactiveGuestSids = @()
    if (-not $AllowRosterDriftOnlyForNormal) {
        $setupAccountIssue = Get-ExamLabSetupAccountIssue -LocalAccounts $localAccounts
        if ($setupAccountIssue) { throw $setupAccountIssue }
        $inactiveGuestSids = @(Get-ExamLabGuestRosterEvidence -LocalAccounts $localAccounts `
            -OrdinaryAccounts $config.OrdinaryAccounts -ObservedGuest $ObservedGuest | Where-Object VerifiedInactive | ForEach-Object Sid)
    }
    $roster=Test-LiveRoster $config $localAccounts -AllowDrift:$AllowRosterDriftOnlyForNormal `
        -ObservedGuestSid $observedSid -InactiveGuestSids $inactiveGuestSids -RecoverySid $recoverySid
    & $Trace 'checking LGPO hash and Authenticode signature'
    $lgpo=Join-Path $script:CodeRoot 'LGPO.exe'
    if ((Get-FileHash -LiteralPath $lgpo -Algorithm SHA256).Hash -ne '0C97F29543418B30340C4FF5D930D31E6196DD59C2CC74B6B890FA7B90C910C7') { throw 'Неизвестный LGPO.exe.' }
    $signature=Get-AuthenticodeSignature -LiteralPath $lgpo
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw 'Подпись Microsoft LGPO не подтверждена.' }
    [pscustomobject]@{
        Config=$config; Revision=$revision; Metadata=$metadata; LGPO=$lgpo
        IdentityUnconfirmed=$roster.IdentityUnconfirmed
        MissingAccounts=$roster.MissingAccounts; RenamedAccounts=$roster.RenamedAccounts; UnlistedAccounts=$roster.UnlistedAccounts
    }
}

function Get-SharedPCState {
    try {
        $instances=@(Get-CimInstance -Namespace $script:Namespace -ClassName MDM_SharedPC -OperationTimeoutSec 60)
        if ($instances.Count -ne 1) { return [pscustomobject]@{ State='Unknown'; Count=$instances.Count; Instance=$null; Reason="MDM_SharedPC instances=$($instances.Count)"; AccessDenied=$false } }
        [pscustomobject]@{ State='Observed'; Count=1; Instance=$instances[0]; Reason=$null; AccessDenied=$false }
    } catch {
        $accessDenied = $_.Exception -is [Microsoft.Management.Infrastructure.CimException] -and
            ($_.Exception.NativeErrorCode -eq [Microsoft.Management.Infrastructure.NativeErrorCode]::AccessDenied -or
                $_.CategoryInfo.Category -eq [Management.Automation.ErrorCategory]::PermissionDenied)
        [pscustomobject]@{ State='Unknown'; Count=$null; Instance=$null; Reason=$_.Exception.Message; AccessDenied=$accessDenied }
    }
}

function Get-ComponentStatus {
    param($Context)
    $network=$null
    if ($Context.Config.PSObject.Properties.Name -contains 'Network') { $network=$Context.Config.Network }
    [pscustomobject]@{
        Usb=(Get-ExamLabUsbStatus -ConfigRevision $Context.Revision)
        Network=(Get-ExamNetworkStatus -Config $network -ConfigRevision $Context.Revision)
    }
}

function Test-SharedPCTarget {
    param($Shared)
    if ($Shared.State -ne 'Observed') { return $false }
    $i=$Shared.Instance
    return ($i.EnableSharedPCMode -eq $true -and $i.EnableAccountManager -eq $true -and
        [int]$i.AccountModel -eq 2 -and $null -ne $i.DeletionPolicy -and [int]$i.DeletionPolicy -eq 0 -and
        $i.SetEduPolicies -eq $false -and $i.SetPowerPolicies -eq $false -and $i.RestrictLocalStorage -eq $false)
}

function Test-SharedPCGuestRosterReady($Shared, [switch]$AllowRecordedPreparation) {
    if (Test-SharedPCTarget $Shared) { return $true }
    # Закрытый SYSTEM-раздел WMI Bridge отвечает повышенному администратору
    # отказом доступа или пустым успешным результатом.
    return ($AllowRecordedPreparation -and $Shared.State -ceq 'Unknown' -and
        (($null -eq $Shared.Count -and $Shared.AccessDenied) -or
            ($Shared.Count -is [int] -and $Shared.Count -eq 0 -and -not $Shared.AccessDenied)))
}

function Test-SharedPCUnset {
    param($Settings)
    foreach ($name in @('EnableSharedPCMode','EnableAccountManager','AccountModel','DeletionPolicy',
        'SetEduPolicies','SetPowerPolicies','RestrictLocalStorage')) {
        if ($null -ne $Settings.$name) { return $false }
    }
    return $true
}

function Get-Status {
    param($Context, [scriptblock]$Trace = {}, $Shared)
    if (-not $PSBoundParameters.ContainsKey('Shared')) {
        & $Trace 'reading current Shared PC values'
        $Shared=Get-SharedPCState
    }
    $settings=$null
    if ($shared.State -eq 'Observed' -and $shared.Count -eq 1) {
        # Текущее наблюдение для check; null не заменяется CSP default/false.
        $settings=[ordered]@{}
        foreach ($name in @('EnableSharedPCMode','EnableAccountManager','AccountModel','DeletionPolicy',
            'SetEduPolicies','SetPowerPolicies','RestrictLocalStorage')) {
            $settings[$name]=$shared.Instance.$name
        }
        $settings=[pscustomobject]$settings
    }
    & $Trace 'checking local USB and network policy ownership'
    $components=Get-ComponentStatus $Context
    # Единственный USB scanner принадлежит компоненту: он различает own и foreign.
    $conflicts=@($components.Usb.Conflicts)+@($components.Network.Blockers)
    $sourceNormal=($components.Usb.State -in @('NotConfigured','Normal') -and $components.Network.SourceNormal -and
        $components.Usb.NormalAllowed -and $components.Network.NormalAllowed -and $conflicts.Count -eq 0)
    $exemptions=@(foreach ($account in @($Context.Config.OrdinaryAccounts)) {
        $key=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\SharedPC\Exemptions\'+$account.Sid)
        $exists=$null -ne $key; if ($key) { $key.Dispose() }
        [pscustomobject]@{ Sid=$account.Sid; Name=$account.Name; Exempt=$exists }
    })
    $configured=(Test-SharedPCTarget $shared) -and @($exemptions | Where-Object {-not $_.Exempt}).Count -eq 0
    [pscustomobject]@{
        Prepared=($null -ne $Context.Metadata -and $Context.Metadata.Prepared -and $configured)
        LastCompletedMode=if ($Context.Metadata) { $Context.Metadata.LastCompletedMode } else { $null }
        EffectiveMode=if ($Context.Metadata -and $Context.Metadata.Prepared -and $configured -and $conflicts.Count -eq 0 -and $sourceNormal -and -not $components.Usb.EffectiveReadbackPending -and -not $Context.IdentityUnconfirmed) { 'normal' } else { 'Unconfirmed' }
        IdentityUnconfirmed=$Context.IdentityUnconfirmed
        MissingAccounts=$Context.MissingAccounts; RenamedAccounts=$Context.RenamedAccounts; UnlistedAccounts=$Context.UnlistedAccounts
        IdentityWarning=if ($Context.IdentityUnconfirmed) { 'Локальный roster изменён: проверьте MissingAccounts, RenamedAccounts и UnlistedAccounts. Ordinary roster не изменён; normal снимает только собственные ограничения.' } else { $null }
        Components=$components; OwnSourceNormal=$sourceNormal; Conflicts=$conflicts
        SourceMode=if ($sourceNormal) {'normal'} else {'Unconfirmed'}
        SharedPCState=$shared.State; SharedPCReason=$shared.Reason; SharedPCSettings=$settings; SharedPCTargetMatches=$configured
        OrdinaryAccounts=$exemptions; Revision=$Context.Revision
        FullReady=$false; FilesystemSupported=$false; NetworkSupported=$false; GuestLifecycleValidated=$false; OrdinaryScenariosVerified=$false
        Blockers=@('Структурное ограничение файлового доступа Guest ещё не испытано; абсолютная home-only гарантия не заявляется.','Guest network isolation не принята.','Immediate Guest cleanup и обычные занятия после permanent SharedPC не приняты.')
    }
}

function Write-Metadata {
    param($Context, [bool]$Prepared, $LastCompletedMode)
    # Только собственная metadata, никаких прежних настроек Windows.
    $temporary=Join-Path $script:DataRoot ('mode-'+[Guid]::NewGuid().ToString('N')+'.tmp')
    try {
        @{Prepared=$Prepared; Revision=$Context.Revision; LastCompletedMode=$LastCompletedMode} |
            ConvertTo-Json -Compress | Set-Content -LiteralPath $temporary -Encoding UTF8
        Move-Item -LiteralPath $temporary -Destination $script:ModeFile -Force
    } finally { if ([IO.File]::Exists($temporary)) { Remove-Item -LiteralPath $temporary } }
}

function Get-ExamLabStatus { Get-Status (Read-Context) }

function Assert-InitialMachinePolicy([string]$Path) {
    if (-not (Test-ExistingFile $Path)) { return }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Length -le 8) { return }
    # Проверенная политика ПК 124-201 скрывает только страницы Cortana.
    # Файл остаётся на месте, остальные шаблоны требуют отдельного разбора.
    if ($item.Length -eq 338 -and (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -eq
        '4FA583D1C18B958C3A24C9DD046DD31B2EFE195FEC87893831D1BDD816405870') { return }
    throw 'Существующая machine Registry.pol требует адресного разбора до SharedPC prepare.'
}

function Get-PreparationContext([scriptblock]$Trace) {
    & $Trace 'reading local configuration and permissions'
    $context=Read-Context -Trace $Trace
    & $Trace 'reading the MDM Shared PC instance'
    $shared=Get-SharedPCState
    if ($shared.State -ne 'Observed' -or $shared.Count -ne 1) { throw "SharedPC Unknown: нужен существующий SYSTEM MDM instance; $($shared.Reason)" }
    & $Trace 'reading effective Shared PC and policy status'
    $status=Get-Status $context -Trace $Trace -Shared $shared
    if ($status.Conflicts.Count) { throw ($status.Conflicts -join '; ') }
    if ($context.Metadata -and $context.Metadata.Prepared) {
        if (-not $status.Prepared) { throw 'Permanent SharedPC/exemptions изменены; чужие настройки не исправляются.' }
        return [pscustomobject]@{Context=$context; Status=$status; Shared=$null; AlreadyPrepared=$true}
    }
    & $Trace 'checking local Administrators and loaded profiles'
    $admins = @(Get-ExamLabAdministratorSids)
    $loaded = @(Get-CimInstance Win32_UserProfile -OperationTimeoutSec 60 |
        Where-Object { $_.Loaded -and -not $_.Special -and $_.SID -notin $admins })
    if ($loaded.Count) {
        $names = foreach ($profile in $loaded) {
            $account = $context.Config.OrdinaryAccounts | Where-Object Sid -eq $profile.SID
            if ($account) { $account.Name }
            elseif ($profile.LocalPath) { [IO.Path]::GetFileName($profile.LocalPath) }
            else { $profile.SID }
        }
        throw "Выйдите из обычных профилей Windows перед prepare. Загружены: $($names -join ', ')."
    }
    if (-not $context.Metadata) {
        # Нельзя перекрывать чужую machine GPO даже во время однократной подготовки.
        $machinePol=Join-Path $env:windir 'System32\GroupPolicy\Machine\Registry.pol'
        Assert-InitialMachinePolicy $machinePol
        foreach ($node in @('SOFTWARE\Microsoft\Windows\CurrentVersion\SharedPC\NodeValues',
            'SOFTWARE\Microsoft\PolicyManager\current\device\SharedPC')) {
            $key=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($node)
            if ($key) {
                try { if ($key.ValueCount -or $key.SubKeyCount) { throw "SharedPC уже управляется другим источником: $node" } }
                finally { $key.Dispose() }
            }
        }
        if (-not (Test-SharedPCUnset $shared.Instance)) {
            throw 'До первой подготовки все семь SharedPC полей должны быть unset/null; configured values требуют отдельного разбора.'
        }
        foreach ($account in @($context.Config.OrdinaryAccounts)) {
            $key=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\SharedPC\Exemptions\'+$account.Sid)
            if ($key) { $key.Dispose(); throw "Exemption уже существует без нашего владения: $($account.Sid)" }
        }
    }
    foreach ($parentPath in @('SOFTWARE\Microsoft\Windows\CurrentVersion\SharedPC',
        'SOFTWARE\Microsoft\Windows\CurrentVersion\SharedPC\Exemptions')) {
    $parent=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($parentPath)
    if ($parent) {
        try {
            $acl=[Microsoft.Win32.RegistryAclExtensions]::GetAccessControl($parent)
            $trusted=@('S-1-5-18','S-1-5-32-544')+$admins
            if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { throw 'Чужой owner SharedPC parent.' }
            $writes=[Security.AccessControl.RegistryRights]::SetValue -bor [Security.AccessControl.RegistryRights]::CreateSubKey -bor [Security.AccessControl.RegistryRights]::Delete -bor
                [Security.AccessControl.RegistryRights]::ChangePermissions -bor [Security.AccessControl.RegistryRights]::TakeOwnership
            foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
                # Новый Exemption SID создаётся SYSTEM; literal foreign InheritOnly
                # write всё равно запрещён, поскольку станет действующим на child.
                if ($rule.IdentityReference.Value -eq 'S-1-3-0' -and
                    ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
                if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted -and ($rule.RegistryRights -band $writes)) {
                    throw 'SharedPC parent доступен для чужой записи; ACL не исправляется.'
                }
            }
        } finally { $parent.Dispose() }
    }
    }
    if ($context.Metadata -and $shared.State -eq 'Observed' -and
        ($shared.Instance.SetEduPolicies -or $shared.Instance.SetPowerPolicies -or $shared.Instance.RestrictLocalStorage -or
         [int]$shared.Instance.AccountModel -notin @(0,2) -or [int]$shared.Instance.DeletionPolicy -notin @(0,1))) {
        throw 'Partial prepare конфликтует с выбранной декларацией; чужие значения не исправляются.'
    }
    return [pscustomobject]@{Context=$context; Status=$status; Shared=$shared; AlreadyPrepared=$false}
}

function Initialize-ExamLab([scriptblock]$Trace = {}) {
    $preflight=Get-PreparationContext $Trace
    # Первая проверка не считается актуальной после ожидания общего installer lock.
    & $Trace 'acquiring the local operation lock'
    $lockPath=Join-Path $script:DataRoot 'operation.lock'
    if ((Test-ExistingFile $lockPath)) { Assert-SafePath $lockPath }
    $lock=[IO.File]::Open($lockPath,'OpenOrCreate','ReadWrite','None')
    $autoLogonMayBePaused = $false
    try {
        & $Trace 'rechecking preconditions under the operation lock'
        $preflight=Get-PreparationContext $Trace
        $context=$preflight.Context; $shared=$preflight.Shared
        if ($preflight.AlreadyPrepared) {
            if ($script:AutoLogonLoaded -and $preflight.Status.OwnSourceNormal -and (Test-ControllerNoGuestSession)) {
                Initialize-ExamLabAutoLogonBaseline $context.Config.OrdinaryAccounts
            }
            return $preflight.Status
        }
        if (-not $script:AutoLogonLoaded) { throw 'Проверка исходного автовхода Windows недоступна.' }
        & $Trace 'checking existing Windows automatic logon'
        Initialize-ExamLabAutoLogonBaseline $context.Config.OrdinaryAccounts
        $autoLogonMayBePaused = $true
        Suspend-ExamLabAutoLogon 'Prepare'
        & $Trace 'recording preparation and local account exemptions'
        Write-Metadata $context $false $null
        $settingsCore = Join-Path $script:CodeRoot 'ExamLabMaintenance.Core.ps1'
        Assert-SafePath $settingsCore -Readable
        . $settingsCore
        foreach ($account in @($context.Config.OrdinaryAccounts)) {
            $exemptionPath = 'SOFTWARE\Microsoft\Windows\CurrentVersion\SharedPC\Exemptions\'+$account.Sid
            $existingExemption = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($exemptionPath)
            try { Save-ExamLabSharedPCExemption -Sid $account.Sid -Present ($null -ne $existingExemption) }
            finally { if ($existingExemption) { $existingExemption.Dispose() } }
            $key=[Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($exemptionPath)
            $key.Dispose()
        }
        $instance=$shared.Instance
        $appliedSharedPC = [ordered]@{
            AccountModel=2; DeletionPolicy=0; EnableAccountManager=$true
            SetEduPolicies=$false; SetPowerPolicies=$false; RestrictLocalStorage=$false; EnableSharedPCMode=$true
        }
        foreach ($name in $appliedSharedPC.Keys) {
            Save-ExamLabSettingChange -Id ('SharedPC.' + $name) `
                -Before ([pscustomobject]@{ Present=($null -ne $instance.$name); Value=$instance.$name }) `
                -Applied ([pscustomobject]@{ Present=$true; Value=$appliedSharedPC[$name] })
        }
        # Только выбранная подготовка; эти настройки не переключаются normal/exam.
        & $Trace 'applying Shared PC account management'
        $instance | Set-CimInstance -OperationTimeoutSec 60 -Property @{
            AccountModel=2; DeletionPolicy=0; EnableAccountManager=$true
            SetEduPolicies=$false; SetPowerPolicies=$false; RestrictLocalStorage=$false
        } | Out-Null
        & $Trace 'reading Shared PC after account management'
        $instance=Get-CimInstance -Namespace $script:Namespace -ClassName MDM_SharedPC -OperationTimeoutSec 60
        if (@($instance).Count -ne 1) { throw 'SharedPC instance после настройки Unknown; partial prepare сохранён.' }
        & $Trace 'enabling Shared PC'
        $instance | Set-CimInstance -OperationTimeoutSec 60 -Property @{EnableSharedPCMode=$true} | Out-Null
        & $Trace 'verifying effective Shared PC configuration'
        $readback=Get-Status $context
        if (-not $readback.SharedPCTargetMatches -or $readback.Conflicts.Count) { throw 'SharedPC/exemptions readback не подтверждён; partial prepare без rollback.' }
        $null = Restore-ExamLabAutoLogon -ForPreparation
        $autoLogonMayBePaused = $false
        Write-Metadata $context $true 'normal'
        & $Trace 'saving prepared state and producing final status'
        return Get-ExamLabStatus
    } finally {
        if ($autoLogonMayBePaused) {
            try { $null = Restore-ExamLabAutoLogon -ForPreparation }
            catch { Write-Warning 'Исходный автовход Windows требует проверки при восстановлении normal.' }
        }
        $lock.Dispose()
    }
}

function Assert-ExamLabExamReady {
    throw 'Экзамен заблокирован до native-проверки структурного файлового ограничения и сети. Windows не изменена.'
}

function Get-ExamLabWazuhRunner([switch]$ForStop) {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\ExamLabWazuhPilot')
    if (-not $key) { return }
    try {
        $installState = $key.GetValue('InstallState')
        $expectedHash = $key.GetValue('SourceSha256')
    } finally { $key.Dispose() }
    $validState = $installState -ceq 'Installed' -or ($ForStop -and $installState -ceq 'Uninstalling')
    if (-not $validState -or $expectedHash -isnot [string] -or $expectedHash -cnotmatch '\A[A-F0-9]{64}\z') {
        throw 'Подготовка собственного агента Wazuh не завершена.'
    }
    $root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ExamLabWazuh'
    $runner = Join-Path $root 'Install-ExamLabWazuh.ps1'
    Assert-SafePath $root -Readable
    Assert-SafePath $runner -Readable
    if ((Get-FileHash -LiteralPath $runner -Algorithm SHA256).Hash -cne $expectedHash) {
        throw 'Хеш установленного сценария Wazuh не совпадает с регистрацией.'
    }
    return $runner
}

function Get-ExamLabAlertRunner {
    $root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ExamLabAlert'
    $runner = Join-Path $root 'ExamLabAlert.ps1'
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\ExamLabAlertPilot')
    $initialized = $null -ne $key
    if ($key) { $key.Dispose() }
    $installed = Test-ExistingFile $runner
    if ($initialized -ne $installed) { throw 'Обнаружена неполная установка окна тревоги.' }
    if ($installed) {
        Assert-SafePath $root -Readable -AlertPayload
        Assert-SafePath $runner -Readable -AlertPayload
        return $runner
    }
}

function Invoke-ExamLabAlertProcess([string]$Path, [string[]]$Arguments) {
    # Отдельный процесс сохраняет область установленного модуля при вызове live Guest binding.
    $pwsh = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PowerShell\7\pwsh.exe'
    $PSNativeCommandUseErrorActionPreference = $false
    $output = & $pwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Path @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Сценарий тревоги завершился с кодом $LASTEXITCODE." }
    return $output
}

function Test-ExamLabWazuhRunning {
    if (-not (Get-ExamLabWazuhRunner)) { return $false }
    $service = Get-Service -Name 'WazuhSvc'
    return ($service.Status -eq 'Running' -and $service.StartType -eq 'Manual')
}

function Stop-ExamLabExtendedCollection {
    $result = [pscustomobject]@{Alert='NotInstalled'; Wazuh='NotInstalled'; Errors=@()}
    try {
        $alertScript = Get-ExamLabAlertRunner
        if ($alertScript) {
            & $alertScript -Action Disarm | Out-Null
            $result.Alert='Disarmed'
        }
    } catch {
        $result.Alert='Error'
        $result.Errors += "Экран тревоги: $($_.Exception.Message)"
    }

    try {
        $wazuhSetup = Get-ExamLabWazuhRunner -ForStop
        if ($wazuhSetup) {
            & $wazuhSetup -Action StopCollection | Out-Null
            $result.Wazuh='Stopped'
        }
    } catch {
        $result.Wazuh='Error'
        $result.Errors += "Wazuh: $($_.Exception.Message)"
    }
    return $result
}

function Invoke-ExamLabNormalUnderLock {
    param($Context,[IO.FileStream]$Lock)
    $components=Get-ComponentStatus $context
    $blockers=@($components.Usb.NormalBlockers)+@($components.Network.Blockers)
    if (-not $components.Usb.NormalAllowed -or -not $components.Network.NormalAllowed) {
        throw ('normal не применён: component preflight: '+($blockers -join '; '))
    }
    $network=$null
    if ($context.Config.PSObject.Properties.Name -contains 'Network') { $network=$context.Config.Network }
    # Все preflight завершены; фиксированные setters повторяют свои проверки.
    # При последующем отказе нет общего успеха/rollback; own intent сохраняется.
    $usb=$null; $net=$null; $phase='Usb'
    try {
        $usb=Invoke-ExamLabUsbModeUnderLock -Mode normal -ConfigRevision $context.Revision -OperationLock $lock
        $phase='Network'
        $net=Invoke-ExamNetworkUnderLock -Action Normal -Config $network -ConfigRevision $context.Revision -OperationLock $lock
    } catch {
        $partial=[pscustomobject]@{Completed=$false;FailedComponent=$phase;Usb=$usb;Network=$net;Error=$_.Exception.Message}
        throw ('normal не завершён; частичный результат без rollback: '+($partial | ConvertTo-Json -Depth 6 -Compress))
    }
    $status=Get-Status $context
    if (-not $status.OwnSourceNormal) {
        $incomplete=[pscustomobject]@{Completed=$false;Usb=$usb;Network=$net;FinalComponents=$status.Components;Conflicts=$status.Conflicts}
        throw ('normal source readback не подтверждён; без rollback: '+($incomplete | ConvertTo-Json -Depth 6 -Compress))
    }
    $status | Add-Member -NotePropertyName Normal -NotePropertyValue ([pscustomobject]@{
        SourceCleanupCompleted=$status.OwnSourceNormal
        Usb=$usb; Network=$net
        EffectiveReadbackPending=$true
        Reason='Сняты только собственные source entries; USB effective readback требует входа пользователя. SharedPC не выключается.'
    })
    return $status
}

function Test-ExamLabControllerPolicyProbeEnabled {
    if (-not (Test-ExistingFile $script:ControllerProbeOptIn)) { return $false }
    Assert-SafePath $script:ControllerProbeOptIn
    return [IO.File]::ReadAllText($script:ControllerProbeOptIn) -ceq 'true'
}

function Invoke-ExamLabControllerPolicyProbe {
    param($Assignment,[IO.FileStream]$Lock)
    $probe = [pscustomobject]@{
        Revision=$Assignment.revision; ExamId=$Assignment.examId; FullReady=$false
        PreflightStartedUtc=(Get-ControllerUtc); MachineApplyStartedUtc=$null
        UsbSourceReadbackUtc=$null; NetworkReadbackUtc=$null; MachinePoliciesReadyUtc=$null
        FailedPhase=$null; Error=$null
    }
    $phase = 'Preflight'
    try {
        if (-not (Test-ExamLabControllerPolicyProbeEnabled)) { throw 'Стендовая проба не включена административным установщиком.' }
        $context = Read-Context
        $status = Get-Status $context
        $network = $context.Config.PSObject.Properties['Network']
        $endpoint = if ($network) { $network.Value.PSObject.Properties['ControllerEndpoint'] } else { $null }
        $registration = Read-ControllerConfiguration $script:ControllerConfigurationFile
        $url = [Uri]$registration.url
        if (-not $status.Prepared -or -not $endpoint -or -not $endpoint.Value -or
            $endpoint.Value.IP -cne $url.Host -or $endpoint.Value.Port -ne $url.Port) {
            throw 'Проба требует подтверждённой Shared PC и одинакового сетевого и регистрационного адреса контроллера.'
        }
        $networkConfig = if ($network) { $network.Value } else { $null }
        $netBefore = Invoke-ExamNetworkUnderLock -Action Normal -Config $networkConfig -ConfigRevision $context.Revision -OperationLock $Lock
        if (-not $netBefore.SourceNormal) { throw 'Снятие прежних собственных сетевых ограничений не подтверждено.' }
        $usbBefore = $status.Components.Usb
        if ($usbBefore.State -in @('Applying','Removing')) { throw 'Сначала завершите normal после частичного изменения USB.' }
        if (-not $usbBefore.ExamAllowed -or $netBefore.NormalBlockers.Count -or -not $netBefore.SourceNormal) {
            throw ('Предварительные проверки USB/сети: ' + ((@($usbBefore.ExamBlockers) + @($netBefore.NormalBlockers)) -join ' | '))
        }
        $probe.MachineApplyStartedUtc = Get-ControllerUtc
        Write-ControllerJson $script:ControllerProbeStatusFile $probe
        $phase = 'AutoLogon'
        if (-not $script:AutoLogonLoaded) { throw 'Проверка исходного автовхода Windows недоступна.' }
        Suspend-ExamLabAutoLogon 'Exam'
        $phase = 'Usb'
        $usb = Invoke-ExamLabUsbModeUnderLock -Mode exam -ConfigRevision $context.Revision -OperationLock $Lock
        if ($usb.State -cne 'Applied' -or $usb.OwnSourceEntries -ne 1 -or $usb.Conflicts.Count) { throw 'USB source readback не подтверждён.' }
        $probe.UsbSourceReadbackUtc = Get-ControllerUtc
        $phase = 'Network'
        $net = Invoke-ExamNetworkUnderLock -Action Normal -Config $networkConfig -ConfigRevision $context.Revision -OperationLock $Lock
        if (-not $net.SourceNormal) { throw 'Снятие собственных сетевых ограничений не подтверждено.' }
        $probe.NetworkReadbackUtc = Get-ControllerUtc
        $probe.MachinePoliciesReadyUtc = $probe.NetworkReadbackUtc
    } catch {
        $probe.FailedPhase = $phase
        $probe.Error = $_.Exception.Message
    }
    Write-ControllerJson $script:ControllerProbeStatusFile $probe
    return $probe
}

function Open-ExamLabModeLock([string]$Path, [switch]$WaitForNormal) {
    $wait = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        try { return [IO.File]::Open($Path,'OpenOrCreate','ReadWrite','None') }
        catch {
            $failure = $_.Exception.GetBaseException()
            if (-not $WaitForNormal -or $failure -isnot [IO.IOException] -or
                ($failure.HResult -band 0xffff) -notin @(32,33) -or $wait.Elapsed.TotalSeconds -ge 180) { throw }
            Start-Sleep -Milliseconds 250
        }
    }
}

function Set-ExamLabMode {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('exam','normal')][string]$Mode,
        $ControllerAssignment,
        $LocalGeneration
    )
    $remote = $null -ne $ControllerAssignment
    # Локальный exam отказывает до config, lock и любых изменений Windows.
    if (-not $remote -and $Mode -eq 'exam') { Assert-ExamLabExamReady }
    if (-not $remote) { $null=Read-Context -AllowRosterDriftOnlyForNormal }
    else { Assert-Host }
    $lockPath = Join-Path $script:DataRoot 'operation.lock'
    if ((Test-ExistingFile $lockPath)) { Assert-SafePath $lockPath }
    $lock = Open-ExamLabModeLock $lockPath -WaitForNormal:(-not $remote)
    try {
        $controller = $null
        if ($remote) {
            $controller = Read-ControllerState $script:ControllerStateFile $ControllerAssignment.deviceId
            if ($controller.LocalGeneration -cne $LocalGeneration) { return }
            $change = Compare-ControllerAssignment $ControllerAssignment $controller.Assignment
            $autoLogonPending = $false
            if ($Mode -ceq 'normal' -and $script:AutoLogonLoaded) {
                try {
                    $autoLogonRecord = Read-ExamLabAutoLogonRecord
                    $autoLogonPending = $autoLogonRecord -and [bool]$autoLogonRecord.Pause
                } catch { $autoLogonPending = $true }
            }
            if ($change -ceq 'repeat' -and $controller.Result -and -not $autoLogonPending -and
                $controller.Result.reason -cnotin @('machine-preflight-failed','local-action-failed','local-normal-incomplete',
                    'collection-stop-failed','guest-still-present','ordinary-session-present','autologon-restore-pending')) {
                Restore-ExamLabControllerCollection $controller
                return
            }
            if ($change -ceq 'new') {
                # Только новая ревизия после завершённого локального normal может
                # снять запрет старого назначения; повтор прежней ревизии не снимает его.
                if (-not $controller.AwaitingBaseline -and $controller.LocalNormal -and
                    $controller.LocalNormal.SourceCleanupCompleted -and
                    $controller.LocalNormal.EffectiveMode -ceq 'normal') {
                    $controller.StoppedExamId = $null
                }
                $controller.Assignment = $ControllerAssignment
                $controller.Result = $null
                if ($controller.AwaitingBaseline) {
                    if ($Mode -ceq 'exam') { $controller.StoppedExamId = $ControllerAssignment.examId }
                    $controller.AwaitingBaseline = $false
                }
                # Записываем принятое назначение до возможного изменения Windows.
                Write-ControllerJson $script:ControllerStateFile $controller
            }
            if ($Mode -ceq 'exam') {
                if ($controller.StoppedExamId -ceq $ControllerAssignment.examId) {
                    if ($controller.LocalNormal -and $controller.LocalNormal.SourceCleanupCompleted) {
                        $reason = if ($controller.LocalNormal.BaselineUnknown) { 'local-normal-baseline-unknown' } else { 'local-normal' }
                        Set-ControllerResult $controller 'overridden' $reason $false
                    } else {
                        Set-ControllerResult $controller 'error' 'local-normal-incomplete' $false
                    }
                } elseif (($admissionBlock = Get-ControllerExamAdmissionBlockReason)) {
                    Set-ControllerResult $controller 'blocked' $admissionBlock $false
                } elseif (Test-ExistingFile $script:ControllerProbeOptIn) {
                    $probe = Invoke-ExamLabControllerPolicyProbe $ControllerAssignment $lock
                    if ($probe.MachinePoliciesReadyUtc) {
                        Set-ControllerResult $controller 'source-applied' 'machine-policies-only' $false
                    } elseif ($probe.FailedPhase -ceq 'Preflight') {
                        Set-ControllerResult $controller 'blocked' 'machine-preflight-failed' $false
                    } else {
                        Set-ControllerResult $controller 'error' 'machine-apply-failed' $false
                    }
                } else {
                    Set-ControllerResult $controller 'blocked' 'full-not-ready' $false
                }
                Write-ControllerJson $script:ControllerStateFile $controller
                Restore-ExamLabControllerCollection $controller
                return
            }
            if (-not (Test-ControllerNoGuestSession)) {
                Set-ControllerResult $controller 'blocked' 'guest-still-present' $false
                Write-ControllerJson $script:ControllerStateFile $controller
                return
            }
        } else {
            # Ошибка чтения состояния останавливает опрос, но оставляет доступным
            # локальное восстановление Windows.
            try {
                if ((Test-ExistingFile $script:ControllerStateFile) -or (Test-ExistingFile $script:ControllerConfigurationFile)) {
                    $controller = Read-ControllerState $script:ControllerStateFile
                }
            } catch { Write-Warning 'Состояние контроллера недоступно. Локальный normal продолжает восстановление.' }
            if ($controller) {
                $controller.LocalGeneration = [Guid]::NewGuid().ToString('N')
                if (-not $controller.Assignment) { $controller.AwaitingBaseline = $true }
                elseif ($controller.Assignment.mode -ceq 'exam') {
                    $controller.StoppedExamId = $controller.Assignment.examId
                    Set-ControllerResult $controller 'error' 'local-normal-incomplete' $false
                }
                $controller.LocalNormal = [pscustomobject]@{
                    SourceCleanupCompleted=$false; EffectiveMode='Unconfirmed'; ObservedUtc=(Get-ControllerUtc)
                    BaselineUnknown=$controller.AwaitingBaseline
                }
                Write-ControllerJson $script:ControllerStateFile $controller
            }
        }

        $normalFailure = $null
        try {
            $context=Read-Context -AllowRosterDriftOnlyForNormal
            $status = Invoke-ExamLabNormalUnderLock $context $lock
        } catch { $normalFailure = $_ }

        $collection = Stop-ExamLabExtendedCollection
        if ($collection.Errors.Count) { Write-Warning ($collection.Errors -join ' | ') }
        if ($normalFailure) {
            if ($remote) {
                Set-ControllerResult $controller 'error' 'local-action-failed' $false
                Write-ControllerJson $script:ControllerStateFile $controller
            }
            throw $normalFailure
        }
        $status.Normal | Add-Member -NotePropertyName Collection -NotePropertyValue $collection
        $autoLogon = 'NotPending'
        if ($script:AutoLogonLoaded) {
            try { $autoLogon = Restore-ExamLabAutoLogon }
            catch {
                $autoLogon = 'NeedsReview'
                Write-Warning 'Ограничения normal сняты. Исходный автовход Windows требует проверки.'
            }
        }
        $status.Normal | Add-Member -NotePropertyName AutoLogon -NotePropertyValue $autoLogon
        if ($remote) {
            if ($collection.Errors.Count) {
                Set-ControllerResult $controller 'error' 'collection-stop-failed' $false
            } elseif ($autoLogon -ceq 'NeedsReview') {
                Set-ControllerResult $controller 'source-applied' 'autologon-restore-pending' $false
            } elseif ($status.EffectiveMode -ceq 'normal') {
                Set-ControllerResult $controller 'applied' '' $status.FullReady
            } else {
                Set-ControllerResult $controller 'source-applied' 'effective-readback-pending' $status.FullReady
            }
        } elseif ($controller) {
            $controller.LocalNormal = [pscustomobject]@{
                SourceCleanupCompleted=$status.Normal.SourceCleanupCompleted
                EffectiveMode=$status.EffectiveMode
                ObservedUtc=(Get-ControllerUtc)
                BaselineUnknown=$controller.AwaitingBaseline
            }
            if ($controller.StoppedExamId -and $controller.Assignment.mode -ceq 'exam') {
                $reason = if ($collection.Errors.Count) { 'local-normal-collection-stop-failed' }
                    elseif ($status.Normal.SourceCleanupCompleted -and -not $controller.AwaitingBaseline) { 'local-normal-source-confirmed' }
                    else { 'local-normal' }
                Set-ControllerResult $controller 'overridden' $reason $status.FullReady
            }
        }
        if ($controller) { Write-ControllerJson $script:ControllerStateFile $controller }
        if ($script:FileTraceLoaded) {
            try { Complete-ExamLabFileTraceNormal $controller }
            catch { Write-Warning 'Не удалось закрыть или экспортировать локальную пробу FileIO.light.' }
        }
        if ($script:LtiClientLoaded) {
            try { Clear-ExamLabLtiProofsUnderLock -All }
            catch { Write-Warning 'Локальный normal выполнен. Очистка сертификата Guest будет повторена.' }
        }
        return $status
    } finally { $lock.Dispose() }
}

function Get-ExamLabActiveGuest([DateTime]$Boot) {
    $logon = Get-ControllerConsoleLogon
    if (-not $logon -or $logon.Sid -cnotmatch '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\z') {
        return [pscustomobject]@{Logon=$null; Status='ConsoleLogonUnconfirmed'}
    }
    $account = Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($logon.Sid))
    # Префикс наблюдался у временных учётных записей на эталонной Windows.
    # Запись аудита дополнительно связывает имя и SID с созданием от SYSTEM.
    if (-not $account.Enabled -or $account.Name -cnotmatch $script:SharedPcGuestName -or
        $logon.Sid -cin @(Get-ExamLabAdministratorSids)) {
        return [pscustomobject]@{Logon=$null; Status='GuestAccountUnconfirmed'}
    }
    $created = Get-ExamLabGuestCreationEvent $logon.Sid $account.Name
    if (-not $created -or $created.TimeCreated.ToUniversalTime() -lt $Boot) {
        return [pscustomobject]@{Logon=$null; Status='GuestCreationUnconfirmed'}
    }
    return [pscustomobject]@{Logon=$logon; Status='GuestCandidate'; Name=$account.Name}
}

function Get-ExamLabControllerPolicyReadback($Guest) {
    if (-not $script:AutoLogonLoaded -or (Get-ExamLabAutoLogonState) -cnotin 'disabled','not-configured') { return }
    $context = Read-Context -ObservedGuest $Guest
    $status = Get-Status $context
    $usb = $status.Components.Usb
    if ($status.Prepared -and $usb.State -ceq 'Applied' -and $usb.OwnSourceEntries -eq 1 -and
        $usb.MetadataRevisionMatches -and -not $status.Conflicts.Count -and $status.Components.Network.SourceNormal) {
        return $context
    }
}

function Restore-ExamLabControllerCollection($State) {
    # Вызывается под operation.lock с состоянием после проверки свежего ответа сервера.
    if (-not (Test-ControllerActiveExam $State) -or -not (Test-ExamLabControllerPolicyProbeEnabled) -or
        (Test-ExamLabWazuhRunning)) { return }
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
    $guest = (Get-ExamLabActiveGuest $boot).Logon
    $context = Get-ExamLabControllerPolicyReadback $guest
    if (-not $context -or -not $context.Config.Network.PSObject.Properties['WazuhEndpoint']) { return }
    $runner = Get-ExamLabWazuhRunner
    if (-not $runner) { throw 'Для экзамена не подтверждён выделенный агент Wazuh.' }
    & $runner -Action StartCollection | Out-Null
}

function Get-ExamLabControllerGuestBinding {
    Assert-Host
    if ($PSScriptRoot -cne $script:CodeRoot) { throw 'Нужен установленный модуль ExamLab.' }
    Assert-SafePath $script:DataRoot
    Assert-SafePath $script:ControllerConfigurationFile
    Assert-SafePath $script:ControllerStateFile
    $configuration = Read-ControllerConfiguration $script:ControllerConfigurationFile
    $state = Read-ControllerState $script:ControllerStateFile $configuration.deviceId
    if (-not (Test-ControllerActiveExam $state)) { return }
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
    $guest = (Get-ExamLabActiveGuest $boot).Logon
    if (-not $guest) { return }
    $bootUtc = $boot.ToString("yyyy-MM-ddTHH:mm:ss.fff'Z'", [Globalization.CultureInfo]::InvariantCulture)
    [pscustomobject]@{
        Revision=$state.Result.revision; BootUtc=$bootUtc
        GuestSessionId=(Get-ControllerGuestSessionId $configuration.token $bootUtc $guest)
        GuestSid=$guest.Sid; SessionId=$guest.SessionId; AuthenticationId=$guest.AuthenticationId
    }
}

function Get-ExamLabControllerObservation($Configuration, $Snapshot, [DateTime]$Boot, [string]$BootUtc) {
    $observation = [pscustomobject]@{Result=$Snapshot.Result; Readiness=$null; GuestObservation=$null}
    if (-not $Snapshot.Result) { return $observation }
    $readiness = [pscustomobject]@{
        revision=$Snapshot.Result.revision; bootUtc=$BootUtc; observedUtc=(Get-ControllerUtc)
        machineReady=$false; guestSessionId=$null
    }
    if ([StringComparer]::Ordinal.Compare($readiness.observedUtc, $BootUtc) -lt 0) { return $observation }
    $observation.Readiness = $readiness
    if (-not (Test-ControllerActiveExam $Snapshot)) { return $observation }

    $lock = $null
    try {
        $lockPath = Join-Path $script:DataRoot 'operation.lock'
        Assert-SafePath $lockPath
        $lock = [IO.File]::Open($lockPath, 'Open', 'Read', 'None')
        $state = Read-ControllerState $script:ControllerStateFile $Configuration.deviceId
        if ($state.LocalGeneration -cne $Snapshot.LocalGeneration -or -not (Test-ControllerActiveExam $state) -or
            $state.Result.revision -ne $Snapshot.Result.revision -or
            $state.Result.observedUtc -cne $Snapshot.Result.observedUtc) {
            return $observation
        }

        if (-not (Test-ExamLabControllerPolicyProbeEnabled)) { return $observation }
        $guest = $null
        try {
            $guestCandidate = Get-ExamLabActiveGuest $Boot
            $guest = $guestCandidate.Logon
            $observation.GuestObservation = $guestCandidate.Status
        } catch { $observation.GuestObservation = 'GuestObservationUnavailable' }
        $context = Get-ExamLabControllerPolicyReadback $guest
        if (-not $context) { return $observation }
        if (-not $context.Config.Network.PSObject.Properties['WazuhEndpoint']) {
            $observation.GuestObservation = 'WazuhNotConfigured'
            return $observation
        }
        try {
            if (-not (Test-ExamLabWazuhRunning)) {
                $observation.GuestObservation = 'WazuhNotRunning'
                return $observation
            }
        } catch {
            $observation.GuestObservation = 'WazuhObservationUnavailable'
            return $observation
        }

        $guestSessionId = $null
        if ($guest) {
            if ($guest.Sid -cin @($context.Config.OrdinaryAccounts.Sid)) {
                $observation.GuestObservation = 'GuestListedAsOrdinary'
            } else {
                try {
                    $current = Get-ControllerConsoleLogon
                    if ($current -and $current.Sid -ceq $guest.Sid -and $current.SessionId -eq $guest.SessionId -and
                        $current.AuthenticationId -eq $guest.AuthenticationId) {
                        $guestSessionId = Get-ControllerGuestSessionId $Configuration.token $BootUtc $current
                        $observation.GuestObservation = 'GuestObserved'
                        if ($script:AutoLogonLoaded) {
                            try { Save-ExamLabAutoLogonObservedGuest $guestCandidate.Name }
                            catch { Write-Warning 'Параметры автовхода Windows при входе Guest не подтверждены.' }
                        }
                    } else { $observation.GuestObservation = 'ConsoleLogonChanged' }
                } catch { $observation.GuestObservation = 'GuestObservationUnavailable' }
            }
        }
        $observed = Get-ControllerUtc
        if ([StringComparer]::Ordinal.Compare($observed, $BootUtc) -lt 0) { return $observation }
        $observation.Result = $Snapshot.Result.PSObject.Copy()
        $observation.Result.observedUtc = $observed
        $readiness.observedUtc = $observed
        $readiness.machineReady = $true
        $readiness.guestSessionId = $guestSessionId
    } catch {
        # Недоступность наблюдения не останавливает обмен и локальное восстановление.
    } finally { if ($lock) { $lock.Dispose() } }
    return $observation
}

function Get-ExamLabPrimaryAdministratorName {
    $administratorSids = @(Get-ExamLabAdministratorSids)
    $accounts = @(Get-LocalUser -ErrorAction Stop | Where-Object {
        $_.Enabled -and $_.SID.Value -in $administratorSids -and
        $_.Name -ine 'ExamLab-Recovery' -and $_.Name -ine 'defaultuser0' -and $_.Name -inotmatch '\Ashpctac'
    })
    $baseline = if ($script:AutoLogonLoaded) { Read-ExamLabAutoLogonRecord }
    if ($baseline) {
        $original = @($accounts | Where-Object { $_.SID.Value -ceq $baseline.Sid -and $_.Name -ieq $baseline.UserName })
        if ($original.Count -eq 1) { return $original[0].Name }
    }
    $ordinary = @($accounts | Where-Object { $_.SID.Value -notmatch '-500$' })
    if ($ordinary.Count -eq 1) { return $ordinary[0].Name }
    if ($accounts.Count -eq 1) { return $accounts[0].Name }
}

function Get-ExamLabControllerClientReport($Observation, [switch]$SupportSnapshot, [string]$PrimaryAdministrator) {
    $installation = $null
    try {
        $reportsRoot = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ExamLabSetupReports'
        $reportFile = Join-Path $reportsRoot 'install-final.json'
        if (Test-ExistingFile $reportFile) {
            Assert-SafePath $reportsRoot
            Assert-SafePath $reportFile
            $installation = Get-ControllerInstallReport
        }
    } catch { Write-Warning 'Защищённый итоговый отчёт установки недоступен.' }
    $report = [pscustomobject]@{
        installation=$installation
        guestState=$null; alert=$null
    }
    $readiness = $Observation.Readiness
    if ($readiness -and $readiness.machineReady) {
        $report.guestState = if ($readiness.guestSessionId) { 'present' }
            elseif (Test-ControllerNoGuestSession) { 'absent' } else { 'unknown' }
    }
    if ($SupportSnapshot -and $env:COMPUTERNAME -cmatch '\A[A-Za-z0-9][A-Za-z0-9-]{0,62}\z') {
        $autoLogonState = if ($script:AutoLogonLoaded) { Get-ExamLabAutoLogonState } else { 'unknown' }
        $consoleState = if ($report.guestState -ceq 'present') { 'guest-present' }
            elseif ($report.guestState -ceq 'absent') { 'guest-absent' }
            else { Get-ControllerGuestSessionPresence }
        $support = [ordered]@{
            computerName=$env:COMPUTERNAME; autoLogon=$autoLogonState; console=$consoleState
            usersSignedOut=[bool](Test-ControllerNoInteractiveSessions)
        }
        if ($PrimaryAdministrator) { $support.adminName = $PrimaryAdministrator }
        $sshPath = Join-Path $script:DataRoot 'recovery-ssh.json'
        try {
            if (Test-ExistingFile $sshPath) {
                Assert-SafePath $sshPath
                $endpoint = [IO.File]::ReadAllText($sshPath) | ConvertFrom-Json
                if ($endpoint.port -eq 22 -and $endpoint.fingerprint -cmatch '\ASHA256:[A-Za-z0-9+/]{43}\z') {
                    $support.sshFingerprint = $endpoint.fingerprint
                }
            }
        } catch { Write-Warning 'Отпечаток аварийного SSH не подтверждён.' }
        $report | Add-Member -NotePropertyName support -NotePropertyValue ([pscustomobject]$support)
    }
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\ExamLabAlertPilot')
        $hasState = $false
        if ($key) {
            try { $hasState = [bool]$key.GetValue('Status') } finally { $key.Dispose() }
        }
        if ($hasState) {
            $runner = Get-ExamLabAlertRunner
            $json = Invoke-ExamLabAlertProcess $runner @('-Action', 'GetControllerAlert', '-AsJson')
            $alert = if ($json) { ConvertFrom-Json -DateKind String -InputObject $json }
            if ($alert -and (($alert.phase -ceq 'acknowledged' -and $alert.acknowledgementId) -or
                ($report.guestState -ceq 'present' -and $alert.revision -eq $readiness.revision -and
                $alert.bootUtc -ceq $readiness.bootUtc -and $alert.guestSessionId -ceq $readiness.guestSessionId))) {
                $report.alert = $alert
            }
        }
    } catch { Write-Warning 'Состояние локальной тревоги не прочитано.' }
    return $report
}

function Invoke-ExamLabControllerAlertAcknowledgement($Command, $Assignment, $Snapshot) {
    if ($Assignment.mode -cne 'exam' -or $Assignment.revision -ne $Command.revision) { return }
    $lockPath = Join-Path $script:DataRoot 'operation.lock'
    Assert-SafePath $lockPath
    $lock = Open-ExamLabModeLock $lockPath
    try {
        $state = Read-ControllerState $script:ControllerStateFile $Assignment.deviceId
        if ($state.LocalGeneration -cne $Snapshot.LocalGeneration -or -not (Test-ControllerActiveExam $state) -or
            (Compare-ControllerAssignment $Assignment $state.Assignment) -cne 'repeat') { return }
        $runner = Get-ExamLabAlertRunner
        if ($runner) {
            Invoke-ExamLabAlertProcess $runner @('-Action', 'AcknowledgeRemote', '-RunId', $Command.alertId,
                '-AcknowledgementId', $Command.acknowledgementId, '-Owner', $Command.owner,
                '-Revision', $Command.revision, '-BootUtc', $Command.bootUtc,
                '-OpaqueGuestSessionId', $Command.guestSessionId, '-ExpiresUtc', $Command.expiresUtc) | Out-Null
        }
    } finally { $lock.Dispose() }
}

function Get-ControllerPollDelayMilliseconds([long]$ElapsedMilliseconds, [string]$Status) {
    if ($Status -cne 'Connected') { return 15000 }
    return [int][Math]::Max(1000L, 15000L - $ElapsedMilliseconds)
}

function Invoke-ExamLabBootNormal([string]$BootUtc) {
    $path = Join-Path $script:DataRoot 'controller-boot-normal.json'
    if (Test-ExistingFile $path) {
        Assert-SafePath $path
        $previousBoot = [IO.File]::ReadAllText($path) | ConvertFrom-Json -DateKind String
        if ($previousBoot.BootUtc -ceq $BootUtc -and $previousBoot.Completed -eq $true) { return }
    }
    # До первого HTTP новой загрузки: отменить старое назначение и восстановить
    # собственные ограничения и настройку входа даже без контроллера.
    $normal = Set-ExamLabMode -Mode normal
    if ($normal.EffectiveMode -cne 'normal' -or -not $normal.Normal.SourceCleanupCompleted -or
        $normal.Normal.Collection.Errors.Count -or $normal.Normal.AutoLogon -cnotin @('NotPending','Restored')) {
        throw 'Восстановление normal при загрузке не подтверждено.'
    }
    Write-ControllerJson $path ([ordered]@{ BootUtc=$BootUtc; Completed=$true })
}

function Invoke-ExamLabControllerLoop {
    Assert-Host
    if ($PSScriptRoot -ne $script:CodeRoot) { throw 'Запустите установленную задачу опроса.' }
    Assert-SafePath $script:CodeRoot -Readable
    Assert-SafePath (Join-Path $script:CodeRoot 'ExamLab.Controller.psm1') -Readable
    Assert-SafePath $script:DataRoot
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
    $bootUtc = $boot.ToString("yyyy-MM-ddTHH:mm:ss.fff'Z'",[Globalization.CultureInfo]::InvariantCulture)
    # Локальное восстановление не зависит от чтения регистрации и HTTP-init.
    # Маркер загрузки сохраняет текущий сеанс при рестарте в той же загрузке.
    while ($true) {
        try { Invoke-ExamLabBootNormal $bootUtc; break }
        catch {
            Write-Warning ('Локальный normal при загрузке будет повторён: ' + $_.Exception.Message)
            Start-Sleep -Milliseconds 15000
        }
    }
    if ($script:LtiClientLoaded) {
        try { Clear-ExamLabLtiIdleProofs $bootUtc }
        catch { Write-Warning 'Не завершена очистка локального сертификата Guest при запуске.' }
    }
    Assert-SafePath $script:ControllerConfigurationFile
    $configuration = Read-ControllerConfiguration $script:ControllerConfigurationFile
    if (Test-ExistingFile $script:ControllerStateFile) { Assert-SafePath $script:ControllerStateFile }
    $health = [pscustomobject]@{
        BootUtc=$bootUtc; FirstAttemptUtc=$null; LastAttemptUtc=$null
        FirstValidContactUtc=$null; LastValidContactUtc=$null; Status='Starting'; Reason=$null; ActionDetail=$null
        Readiness=$null; GuestObservation=$null; LtiStatus=$null
    }
    if (Test-ExistingFile $script:ControllerHealthFile) {
        Assert-SafePath $script:ControllerHealthFile
        $previous = [IO.File]::ReadAllText($script:ControllerHealthFile) | ConvertFrom-Json -DateKind String
        if ([DateTime]$previous.BootUtc -eq [DateTime]$bootUtc) {
            $health.FirstAttemptUtc = $previous.FirstAttemptUtc
            $health.FirstValidContactUtc = $previous.FirstValidContactUtc
            $health.LastValidContactUtc = $previous.LastValidContactUtc
        }
    }
    $client = New-ExamLabHttpClient
    $supportSnapshot = $false
    $adminLabel = $false
    $adminLabelRead = $false
    $primaryAdministrator = $null
    try {
        while ($true) {
            $cycle = [Diagnostics.Stopwatch]::StartNew()
            $health.LastAttemptUtc = Get-ControllerUtc
            $health.ActionDetail = $null
            $health.Readiness = $null
            $health.GuestObservation = $null
            try { Invoke-ExamLabBootNormal $bootUtc }
            catch {
                $health.Status='LocalError'; $health.Reason='boot-normal-pending'
                $health.ActionDetail=$_.Exception.Message
                Write-ControllerJson $script:ControllerHealthFile $health
                Start-Sleep -Milliseconds 15000
                continue
            }
            if ($script:LtiClientLoaded) {
                try { Clear-ExamLabLtiIdleProofs $bootUtc }
                catch { $health.LtiStatus='lti-local-cleanup-pending' }
            }
            if (-not $health.FirstAttemptUtc) { $health.FirstAttemptUtc = $health.LastAttemptUtc }
            Write-ControllerJson $script:ControllerHealthFile $health
            try {
                $snapshot = Read-ControllerState $script:ControllerStateFile $configuration.deviceId
            } catch {
                $health.Status='LocalError'
                $health.Reason='controller-state-unreadable'
                Write-ControllerJson $script:ControllerHealthFile $health
                Start-Sleep -Milliseconds (Get-ControllerPollDelayMilliseconds $cycle.ElapsedMilliseconds $health.Status)
                continue
            }
            try {
                $observation = Get-ExamLabControllerObservation $configuration $snapshot $boot $bootUtc
                $clientReport = Get-ExamLabControllerClientReport $observation -SupportSnapshot:$supportSnapshot `
                    -PrimaryAdministrator $(if ($adminLabel) { $primaryAdministrator })
                $response = Invoke-ControllerRequest $client $configuration $observation.Result $observation.Readiness `
                    -ClientReport $clientReport -ResponseEnvelope
                $assignment = $response.Assignment
                $null = Compare-ControllerAssignment $assignment $snapshot.Assignment
                $supportSnapshot = $response.PSObject.Properties['SupportSnapshot'] -and $response.SupportSnapshot -eq $true
                $adminLabel = $response.AdminLabel
                if ($adminLabel -and -not $adminLabelRead) {
                    try {
                        $primaryAdministrator = Get-ExamLabPrimaryAdministratorName
                        if (-not [string]::IsNullOrWhiteSpace($primaryAdministrator)) { $adminLabelRead = $true }
                    }
                    catch { Write-Warning 'Основная учётная запись администратора не подтверждена.' }
                }
                $health.LastValidContactUtc = Get-ControllerUtc
                if (-not $health.FirstValidContactUtc) { $health.FirstValidContactUtc = $health.LastValidContactUtc }
                $health.Status='Connected'
                $health.Reason=$null
                if ($observation.Readiness -and $observation.Readiness.revision -eq $assignment.revision) {
                    $health.Readiness = $observation.Readiness
                    $health.GuestObservation = $observation.GuestObservation
                }
                Write-ControllerJson $script:ControllerHealthFile $health
                try {
                    if ($assignment.mode -ceq 'exam' -and $response.AssignmentBootUtc -cne $bootUtc) {
                        throw 'Назначение не подтверждено для текущей загрузки Windows.'
                    }
                    $null = Set-ExamLabMode -Mode $assignment.mode -ControllerAssignment $assignment -LocalGeneration $snapshot.LocalGeneration
                    if ($assignment.mode -ceq 'exam' -and $assignment.examId -clike 'file-trace-*') {
                        if (-not $script:FileTraceLoaded) { throw 'Установленный обработчик FileIO.light недоступен.' }
                        Invoke-ExamLabFileTraceAssignment -Assignment $assignment -Configuration $configuration `
                            -Snapshot $snapshot -Observation $observation
                    }
                    if ($response.AlertAcknowledgement) {
                        Invoke-ExamLabControllerAlertAcknowledgement $response.AlertAcknowledgement $assignment $snapshot
                    }
                } catch {
                    $health.Status='LocalError'
                    $health.Reason='controller-action-delayed-or-failed'
                    $health.ActionDetail=$_.Exception.Message
                    Write-ControllerJson $script:ControllerHealthFile $health
                }
                if ($script:LtiClientLoaded -and $health.Status -ceq 'Connected') {
                    $previousLtiStatus = $health.LtiStatus
                    try {
                        $ltiStatus = Invoke-ExamLabLtiClient $client $configuration $assignment $observation $snapshot.LocalGeneration $bootUtc
                        if ($ltiStatus) { $health.LtiStatus=$ltiStatus }
                        elseif ($assignment.mode -ceq 'normal') { $health.LtiStatus=$null }
                    } catch {
                        $health.LtiStatus = if ($_.Exception.Message -cmatch '\Alti-[a-z0-9-]+\z') { $_.Exception.Message }
                            else { 'lti-local-proof-error' }
                    }
                    if ($health.LtiStatus -cne $previousLtiStatus) {
                        Write-ControllerJson $script:ControllerHealthFile $health
                    }
                }
            } catch {
                $supportSnapshot = $false
                $adminLabel = $false
                $health.Status = if ($_.Exception.Message -ceq 'controller-unreachable') { 'Unavailable' } else { 'Rejected' }
                $health.Reason = $_.Exception.Message
                if ($health.Status -ceq 'Unavailable' -and (Test-ControllerNormalPending $snapshot) -and
                    (Test-ControllerNoGuestSession)) {
                    try {
                        # The accepted assignment survives a user-scoped Wi-Fi disconnect at Guest sign-out.
                        $null = Set-ExamLabMode -Mode normal -ControllerAssignment $snapshot.Assignment -LocalGeneration $snapshot.LocalGeneration
                    } catch {
                        $health.ActionDetail = $_.Exception.Message
                    }
                }
                Write-ControllerJson $script:ControllerHealthFile $health
            }
            Start-Sleep -Milliseconds (Get-ControllerPollDelayMilliseconds $cycle.ElapsedMilliseconds $health.Status)
        }
    } finally { $client.Dispose() }
}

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
    . (Join-Path $PSScriptRoot 'trace/ExamLab.FileTrace.ps1')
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
    $autoLogonHelper = Join-Path $PSScriptRoot 'ExamLab.AutoLogon.ps1'
    if ($PSScriptRoot -eq $script:CodeRoot) {
        Assert-SafePath $script:CodeRoot -Readable
        Assert-SafePath $autoLogonHelper -Readable
    }
    . $autoLogonHelper
    $script:AutoLogonLoaded = $true
} catch { Write-Warning 'Установленная проверка автовхода Windows недоступна.' }

Export-ModuleMember -Function Get-ExamLabStatus,Initialize-ExamLab,Set-ExamLabMode,Invoke-ExamLabControllerLoop,Get-ExamLabControllerGuestBinding,Invoke-ExamLabFileTraceProbe,Test-ExamLabFileTraceNormal,Get-ExamLabSetupAccountIssue,Get-ExamLabGuestRosterEvidence
