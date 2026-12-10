# Защищённый контекст, состояние компонентов и Shared PC.
# Загружается в области видимости основной точки входа.

function Assert-ExamLabRuntimeSourcesUnchanged {
    foreach ($entry in $script:RuntimeSourceHashes.GetEnumerator()) {
        if ((Get-FileHash -LiteralPath $entry.Key -Algorithm SHA256).Hash -cne $entry.Value) {
            throw 'Код не установлен либо изменился после загрузки; запустите новое задание.'
        }
    }
}

function Read-Context {
    param([switch]$AllowRosterDriftOnlyForNormal, $ObservedGuest, [scriptblock]$Trace = {})
    & $Trace 'validating system identity and access to installed files'
    Assert-Host
    if ($script:RuntimeRoot -ne $script:CodeRoot -or
        (Get-FileHash -LiteralPath (Join-Path $script:CodeRoot 'ExamLab.psm1') -Algorithm SHA256).Hash -cne $script:LoadedSourceHash) {
        throw 'Код не установлен либо изменился после загрузки; запустите новое задание.'
    }
    Assert-ExamLabRuntimeSourcesUnchanged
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
    $sshDirectory = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ssh'
    $sshSid = $null
    try { $sshSid = Get-ExamLabOwnedSshServiceSid $sshDirectory $localAccounts { param($Path) Assert-SafePath $Path } }
    catch {
        if (-not $AllowRosterDriftOnlyForNormal) { throw }
        Write-Warning 'Запись служебной учётной записи OpenSSH требует проверки. Снятие собственных ограничений продолжается.'
    }
    $inactiveGuestSids = @()
    if (-not $AllowRosterDriftOnlyForNormal) {
        $setupAccountIssue = Get-ExamLabSetupAccountIssue -LocalAccounts $localAccounts
        if ($setupAccountIssue) { throw $setupAccountIssue }
        $inactiveGuestSids = @(Get-ExamLabGuestRosterEvidence -LocalAccounts $localAccounts `
            -OrdinaryAccounts $config.OrdinaryAccounts -ObservedGuest $ObservedGuest | Where-Object VerifiedInactive | ForEach-Object Sid)
    }
    $roster=Test-LiveRoster $config $localAccounts -AllowDrift:$AllowRosterDriftOnlyForNormal `
        -ObservedGuestSid $observedSid -InactiveGuestSids $inactiveGuestSids -RecoverySid $recoverySid -SshServiceSid $sshSid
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
