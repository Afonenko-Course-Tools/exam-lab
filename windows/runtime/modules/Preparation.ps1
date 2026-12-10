# Однократная подготовка Shared PC с проверками до изменений.
# Загружается в области видимости основной точки входа.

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
