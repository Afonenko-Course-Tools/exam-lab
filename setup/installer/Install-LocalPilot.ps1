#requires -Version 7.6
<#
.SYNOPSIS
Устанавливает защищённые файлы и фиксированные SYSTEM-задачи локального пилота.
.DESCRIPTION
Устанавливается на существующую standalone Windows x64. Действия модуля не запускаются.
LGPO.exe передаётся отдельно из официального Microsoft Security Compliance Toolkit.
.PARAMETER UsePublishedInstallers
Внутренний режим локального пилота для пакетов из защищённой HTTPS-поставки.
.PARAMETER HumanOutput
Показывает в консоли путь к полному JSON-отчёту. Требует ReportPath.
#>
[CmdletBinding()]
param(
    [string]$SourceDirectory,
    [Parameter(Mandatory)][string]$LGPOPath,
    [Parameter(Mandatory)][string]$ConfigurationPath,
    [Parameter(Mandatory)][string]$PolicyFileEditorPath,
    [string]$ControllerConfigurationPath,
    [string[]]$TrustedRootCertificatePath = @(),
    [string[]]$TrustedRootSha256 = @(),
    [switch]$EnableLabControllerPolicyProbe,
    [switch]$UsePublishedInstallers,
    [switch]$DeferPolling,
    [ValidatePattern('\A[0-9a-f]{32}\z')][string]$InstallAttemptId,
    [string]$ReportPath,
    [switch]$HumanOutput
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
if ($HumanOutput -and -not $ReportPath) { throw 'HumanOutput requires ReportPath.' }
$setupSourceRoot = $PSScriptRoot
$lock = $null
. (Join-Path $PSScriptRoot 'modules/Validation.ps1')
. (Join-Path $PSScriptRoot 'modules/Files.ps1')

$maintenance = $null
$worker = $null
$ownsAttempt = $false
$pollWasEnabled = $false
$code = $null
$state = $null
. (Join-Path $PSScriptRoot '../maintenance/ExamLabMaintenance.Core.ps1')
$sources = [Collections.Generic.List[object]]::new()
$actions = @($examLabTaskNames | Where-Object { $_ -cne $examLabPollTask } | ForEach-Object { $_.Substring('ExamLab-Local-'.Length) })
$codeFiles = @('ExamLab.LocalAccounts.ps1','ExamLab.AutoLogon.ps1','ExamLab.Usb.psm1','ExamNetwork.psm1','ExamLab.Controller.psm1','ExamLab.psm1','exam-lab.ps1')
$maintenanceFiles = @('ExamLabMaintenance.ps1', 'ExamLabMaintenance.Core.ps1', 'ExamLabRootTrust.ps1', 'Prepare-ExamLabOpenSSH.ps1')
$pollTask = $examLabPollTask
$roots = @()
$lgpoSha256 = '0c97f29543418b30340c4ff5d930d31e6196dd59c2cc74b6b890fa7b90c910c7'
$pfeFiles = [ordered]@{
    'Commands.ps1'='ca04433f2aaf20d8d7f3962337f075a3de599fafeb7d66b5a0af1bfaf80d44b9'
    'Common.ps1'='31e69ad6f0c70883829fa376d9041026757e3819a426453fef14b5dac48d3d44'
    'DscResources/PshOrg_AccountAdminTemplateSetting/PshOrg_AccountAdminTemplateSetting.psm1'='6a51eee6e948755acc0bf177d1ef7078b4af4733fa0189927793679e7befad12'
    'DscResources/PshOrg_AccountAdminTemplateSetting/PshOrg_AccountAdminTemplateSetting.schema.mof'='f2a085be91bbcf58fa732d43310cbaa08094671abe119f01d1d53f67b02a2331'
    'DscResources/PshOrg_AdminTemplateSetting/PshOrg_AdminTemplateSetting.psm1'='8ee42454f5cdd23e64100611a05be0ac9cccba263a575eba497ba7fa5afe7070'
    'DscResources/PshOrg_AdminTemplateSetting/PshOrg_AdminTemplateSetting.schema.mof'='5e8c0bf82ba7376732aeb16eb0b08648168938faee9ff06ba28a4bcb4f733246'
    'LICENSE'='a8ad31b1c3f40dca5a84119351b8fa8ddc868edd77fad8a8ebf6d8f2d16fa4ae'
    'PolFileEditor.dll'='f4a33deebc499ae70e479ba75b6161cae9e1626d852af7a40b96c7d69207e607'
    'PolicyFileEditor.nuspec'='3e7e48b99238e2b977d4f3238ca99ba7bc497c53fb6e9296f2030720e24cb44d'
    'PolicyFileEditor.psd1'='e26456e3775665423051038358c25934dbe907b2ddce99cf558c5d708c4a3ce1'
    'PolicyFileEditor.psm1'='2bfd389a380d40500d76a9e9c0f8238e093727a748a6702297de4520767aa732'
    '[Content_Types].xml'='11b90ba057800c489a70a86167d7608f87b0b5d14a92343ba4f4c34781f73b96'
    '_rels/.rels'='f612e870f6795ba005e45f93dc77d03013911dfb64d3ce47b3fc0733e6d2587c'
    'en-US/about_RegistryValuesForAdminTemplates.Help.txt'='06f286bfa5d2dd9b16ad24c8dee8245948dd3f0b3033b65a5dcfacd851a83b5b'
    'package/services/metadata/core-properties/445e8411c5804e3690b6e21eed01e358.psmdcp'='ad5ce893115e275622393531920d6e484d7ae3f2fa53af92765c9246a21e1d00'
}
$result = [ordered]@{ Installed=$false; ActionsExecuted=$false; PolicyActivationRequested=$false; Files=@(); Tasks=@(); TaskChecks=@(); Rollback=@(); TrustedRoots=@(); LabControllerPolicyProbe=$false }

try {
    if (-not $SourceDirectory) { $SourceDirectory = Join-Path $PSScriptRoot '..\windows' }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Нужен повышенный административный UAC token'
    }
    if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Core' -or $PSVersionTable.PSVersion -lt [version]'7.6') { throw 'Нужен native64 PowerShell 7' }
    . (Join-Path $SourceDirectory 'ExamLab.LocalAccounts.ps1')
    Assert-NativeAMD64
    $machine = Get-CimInstance Win32_ComputerSystem
    $os = Get-CimInstance Win32_OperatingSystem
    if ($machine.PartOfDomain -or [int]$os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 19041) {
        throw 'Нужна standalone Windows client build19041 или новее.'
    }
    $code = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ExamLab'
    $state = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ExamLab'
    if ($DeferPolling) {
        $worker = Open-ExamLabInstallWorkerLock
        $journal = Read-ExamLabInstallChanges
        if (-not $journal -or $journal.Committed -or -not $InstallAttemptId -or $journal.Id -cne $InstallAttemptId) {
            throw 'DeferPolling requires the current parent installation attempt.'
        }
        $ownsAttempt = $true
    } else {
        $maintenance = Open-ExamLabMaintenanceLock
        $result.Recovery = @(Invoke-ExamLabInstallRecovery)
    }
    Assert-ExamLabInactive
    $ownership = Read-ExamLabOwnership
    $result.TaskChecks = @(Get-ExamLabTaskCheck)
    foreach ($check in $result.TaskChecks) { Assert-ExamLabTaskCheck $check -RequireOwnership }
    # Старый активный цикл отказывается до создания каталогов/lock и изменения задач.
    Assert-NoLegacyState $state
    $powershell = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PowerShell\7\pwsh.exe'
    foreach ($name in $codeFiles) {
        $bytes = [IO.File]::ReadAllBytes((Join-Path $SourceDirectory $name))
        if ($bytes.Length -lt 3 -or $bytes[0] -ne 239 -or $bytes[1] -ne 187 -or $bytes[2] -ne 191) { throw "$name должен иметь UTF-8 BOM для PS5.1" }
    }
    # Только pure schema validation из доверенного source payload; Apply не вызывается.
    Import-Module (Join-Path $SourceDirectory 'ExamNetwork.psm1') -Force
    Import-Module (Join-Path $SourceDirectory 'ExamLab.Controller.psm1') -Force
    $configurationHash = Get-ConfigurationHash $ConfigurationPath
    if ($TrustedRootCertificatePath.Count -ne $TrustedRootSha256.Count) { throw 'Передайте путь и проверенный SHA-256 для каждого сертификата.' }
    if ($TrustedRootCertificatePath.Count) {
        . (Join-Path $PSScriptRoot '../shared/ExamLabRootTrust.ps1')
    }
    for ($index = 0; $index -lt $TrustedRootCertificatePath.Count; $index++) {
        $roots += Read-PinnedRoot $TrustedRootCertificatePath[$index] $TrustedRootSha256[$index]
    }
    $registration = $null
    if ($ControllerConfigurationPath) { $registration = Read-ControllerConfiguration $ControllerConfigurationPath }
    $fileTraceExam = ''
    if ($UsePublishedInstallers) {
        $fileTraceConfig = Get-Item -LiteralPath (Join-Path $SourceDirectory 'file-trace-exam.txt') -Force
        if ($fileTraceConfig -isnot [IO.FileInfo] -or $fileTraceConfig.Length -gt 64 -or
            ($fileTraceConfig.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Некорректная настройка файлового экзамена в HTTPS-поставке.'
        }
        $fileTraceExam = [IO.File]::ReadAllText($fileTraceConfig.FullName)
        if ($fileTraceExam -and $fileTraceExam -cnotmatch '\Afile-trace-[A-Za-z0-9._-]{1,53}\z') {
            throw 'В HTTPS-поставке ожидался точный идентификатор файлового экзамена.'
        }
    }
    # Готовый offline PFE3.0.1: фиксированные исходные 15 файлов и LICENSE.
    # Держим source handles до завершения доставки; runtime ничего не скачивает.
    if ($UsePublishedInstallers) {
        $pfeManifest = Import-PowerShellDataFile -LiteralPath (Join-Path $PolicyFileEditorPath 'PolicyFileEditor.psd1')
        if ($pfeManifest.ModuleVersion -ne '3.0.1' -or $pfeManifest.GUID -ne '110a2398-3053-4ffc-89d1-1b6a38a2dc86') {
            throw 'В поставке ожидается PolicyFileEditor 3.0.1.'
        }
    }
    foreach ($name in $pfeFiles.Keys) {
        $source=Join-Path $PolicyFileEditorPath $name
        $handle=[IO.File]::Open($source,'Open','Read','Read')
        $sources.Add($handle)
        if (-not $UsePublishedInstallers -and (Get-FileHash -InputStream $handle -Algorithm SHA256).Hash -ne $pfeFiles[$name]) {
            throw "Не совпадает PolicyFileEditor3.0.1: $name"
        }
    }
    $lgpoLock = [IO.File]::Open($LGPOPath,'Open','Read','Read')
    $sources.Add($lgpoLock)
    if (-not $UsePublishedInstallers -and (Get-FileHash -InputStream $lgpoLock -Algorithm SHA256).Hash -ne $lgpoSha256) { throw 'Не совпадает SHA256 LGPO3.0 из проверенного SCT' }
    $signature = Get-AuthenticodeSignature -LiteralPath $LGPOPath
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw 'LGPO.exe должен иметь действительную подпись Microsoft' }
    if (-not $DeferPolling) {
        Start-ExamLabInstallChanges
        $ownsAttempt = $true
        $pollWasEnabled = Suspend-ExamLabPolling
    }
    Register-ExamLabResource $ownership $state (Test-Path -LiteralPath $state)
    Assert-SafeDirectory $state
    $operationPath = Join-Path $state 'operation.lock'
    if (Test-Path -LiteralPath $operationPath) { Assert-ExamLabProtectedPath $operationPath }
    $lock = [IO.File]::Open($operationPath,'OpenOrCreate','ReadWrite','None')
    Assert-NoLegacyState $state
    Assert-ExamLabInactive
    Assert-ConfigurationRevision $state $configurationHash
    $registrationFile = Join-Path $state 'controller-registration.json'
    if (Test-Path -LiteralPath $registrationFile) {
        Assert-ExamLabProtectedPath $registrationFile
        $installedRegistration = Read-ControllerConfiguration $registrationFile
        if ($registration -and ($registration.url -cne $installedRegistration.url -or $registration.deviceId -cne $installedRegistration.deviceId -or
            $registration.token -cne $installedRegistration.token)) {
            throw 'Данные зарегистрированного ПК изменились. Переезд выполняется отдельной административной операцией.'
        }
        $registration = $installedRegistration
    }
    $probeFile = Join-Path $state 'controller-policy-probe.enabled'
    if ($EnableLabControllerPolicyProbe -and -not $registration) { throw 'Стендовая проба требует регистрации контроллера.' }
    if ($fileTraceExam -and (-not $EnableLabControllerPolicyProbe -or -not $registration)) {
        throw 'Файловая проба требует включённой пилотной политики и регистрации контроллера.'
    }
    if ($registration) {
        $pc = [IO.File]::ReadAllText($ConfigurationPath) | ConvertFrom-Json -DateKind String
        $network = $pc.PSObject.Properties['Network']
        $endpoint = if ($network) { $network.Value.PSObject.Properties['ControllerEndpoint'] } else { $null }
        $url = [Uri]$registration.url
        if (($endpoint -and ($url.Host -cne $endpoint.Value.IP -or $url.Port -ne $endpoint.Value.Port)) -or
            ($EnableLabControllerPolicyProbe -and -not $endpoint)) {
            throw 'Для сетевой политики адрес и порт Windows ControllerEndpoint должны совпадать с HTTPS URL контроллера.'
        }
    }

    $result.TaskChecks = @(Get-ExamLabTaskCheck)
    foreach ($check in $result.TaskChecks) {
        Assert-ExamLabTaskCheck $check -RequireOwnership
        if ($check.Exists -and $check.State -in @(2, 4)) {
            throw "Дождитесь завершения $($check.Name), затем повторите установку."
        }
    }
    Register-ExamLabResource $ownership $code (Test-Path -LiteralPath $code)
    foreach ($path in @((Join-Path $state 'pc.json'), (Join-Path $state 'autologon-owned.json'), $registrationFile, $probeFile)) {
        Register-ExamLabResource $ownership $path (Test-Path -LiteralPath $path)
    }
    Assert-SafeDirectory $code -Readable -TrackCreation
    $files = @()
    foreach ($name in 'windows-fileio-light.ps1', 'Export-ExamLabFileTrace.ps1', 'ExamLab.FileTrace.ps1') {
        $files += Copy-Source (Join-Path $SourceDirectory $name) (Join-Path $code $name)
    }
    foreach ($name in $codeFiles) { $files += Copy-Source (Join-Path $SourceDirectory $name) (Join-Path $code $name) }
    $ltiConfiguration = Join-Path $SourceDirectory 'lti-client.json'
    $ltiConfigurationTarget = Join-Path $code 'lti-client.json'
    foreach ($name in 'ExamLab.LtiCertificate.ps1', 'ExamLab.LtiClient.ps1') {
        $files += Copy-Source (Join-Path $SourceDirectory $name) (Join-Path $code $name)
    }
    if (Test-Path -LiteralPath $ltiConfiguration -PathType Leaf) {
        $files += Copy-Source $ltiConfiguration $ltiConfigurationTarget
        if (Read-ExamLabProtectedJson $ltiConfiguration) {
            $name = 'Wait-ExamLabLtiCertificate.ps1'
            $files += Copy-Source (Join-Path $SourceDirectory $name) (Join-Path $code $name)
            $files += Copy-Source (Join-Path $SourceDirectory 'lti-client-ca.cer') (Join-Path $code 'lti-client-ca.cer')
        }
    } else { $files += Copy-GeneratedSource 'null' $ltiConfigurationTarget }
    $files += Copy-GeneratedSource $fileTraceExam (Join-Path $code 'file-trace-exam.txt')
    $fileTraceLauncher = ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'templates/Show-FileTrace.cmd.in')))
    $launcherBytes = $fileTraceLauncher.Replace("`r`n", "`n").Replace("`n", "`r`n") + "`r`n"
    $files += Copy-GeneratedSource $launcherBytes (Join-Path $code 'Show-ExamLabFileTrace.cmd')
    foreach ($name in $maintenanceFiles) { $files += Copy-Source (Join-Path $PSScriptRoot $name) (Join-Path $code $name) }
    if ($UsePublishedInstallers) { $lgpoSha256 = $null }
    $files += Copy-Source $LGPOPath (Join-Path $code 'LGPO.exe') $lgpoSha256
    $files += Copy-Source $ConfigurationPath (Join-Path $state 'pc.json') $configurationHash
    $pfeTarget=Join-Path $code 'PolicyFileEditor\3.0.1'
    Assert-SafeDirectory (Join-Path $code 'PolicyFileEditor') -Readable -TrackCreation
    Assert-SafeDirectory $pfeTarget -Readable -TrackCreation
    foreach ($name in $pfeFiles.Keys) {
        $target=Join-Path $pfeTarget $name
        # Все уровни — фиксированные пути готового dependency package.
        $relative=Split-Path -Parent $name
        $current=$pfeTarget
        foreach ($segment in @($relative -split '[\\/]' | Where-Object {$_})) {
            $current=Join-Path $current $segment
            Assert-SafeDirectory $current -Readable -TrackCreation
        }
        $expectedHash = if (-not $UsePublishedInstallers) { $pfeFiles[$name] }
        $files += Copy-Source (Join-Path $PolicyFileEditorPath $name) $target $expectedHash
    }
    $files += @(Copy-ReleaseDependencies (Join-Path $PSScriptRoot 'installed-dependencies.txt'))
    $result.Files=$files
    if ($roots.Count) { $result.TrustedRoots = @(Set-ExamLabRootTrust $ownership $roots -PassThru) }
    if ($registration -and -not (Test-Path -LiteralPath $registrationFile)) {
        Write-ExamLabMaintenanceJson $registrationFile $registration -InstallChange
    }
    if ($EnableLabControllerPolicyProbe) {
        if (Test-Path -LiteralPath $probeFile) {
            if ((Read-ExamLabProtectedJson $probeFile) -cne $true) { throw 'Существующий маркер стендовой пробы отличается.' }
        } else { Write-ExamLabMaintenanceJson $probeFile $true -InstallChange }
        $result.LabControllerPolicyProbe=$true
    } elseif (Test-Path -LiteralPath $probeFile) {
        $proof = $ownership.Trees.PSObject.Properties[$probeFile]
        if (-not (Test-ExamLabOwnedResource $ownership $probeFile) -or -not $proof -or
            (Get-ExamLabProtectedFileHash $probeFile $false) -cne $proof.Value) {
            throw 'Владение существующим маркером стендовой пробы не подтверждено.'
        }
        Remove-ExamLabInstallFile $probeFile
    }
    foreach ($action in $actions) {
        $wrapper = Join-Path $code ('task-'+$action+'.ps1')
        $log = Join-Path $state ($action+'.log')
        $body = ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'templates/LocalTask.ps1.in')))
        $body = $body.Replace('__ENTRY__',(Join-Path $code 'exam-lab.ps1').Replace("'","''")).Replace('__ACTION__',$action).Replace('__LOG__',$log.Replace("'","''"))
        $files += Copy-GeneratedSource $body $wrapper -Bom
    }
    $taskNames = @($result.TaskChecks | Where-Object { $_.Name -cne $pollTask -or $registration } | ForEach-Object Name)
    foreach ($name in $taskNames) {
        $check = $result.TaskChecks | Where-Object Name -ceq $name
        if (-not $check.Exists) {
            $source = Add-ExamLabInstallTask $name
            Register-ExamLabResource $ownership $name $false
            $check = Get-ExamLabTaskCheck $name
            $result.TaskChecks = @($result.TaskChecks | Where-Object Name -cne $name) + @($check)
            Assert-ExamLabTaskCheck $check
            if ($check.Source -cne $source -or $check.Enabled) { throw "Не подтверждена новая отключённая задача $name." }
            Add-Member -InputObject $ownership.TasksVerified -NotePropertyName $name -NotePropertyValue $source -Force
            Save-ExamLabOwnership $ownership
        }
    }
    Assert-SafeDirectory $code -Readable
    Assert-SafeDirectory $state
    foreach ($name in $taskNames) {
        if ($name -eq $pollTask -and $DeferPolling) { continue }
        $check = Get-ExamLabTaskCheck $name
        Assert-ExamLabTaskCheck $check -RequireOwnership
        if (-not $check.Enabled) {
            Save-ExamLabTaskEnabledChange $check
            $task = Get-ExamLabRegisteredTask $name
            $task.Enabled = $true
        }
    }
    $verifiedPaths = @($files | Where-Object { $_.Path.StartsWith($code + '\', [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object Path)
    Save-ExamLabOwnedTree $ownership $code $verifiedPaths
    foreach ($path in @((Join-Path $state 'pc.json'), $registrationFile, $probeFile)) { Save-ExamLabOwnedFile $ownership $path }
    $result.TaskChecks = @(Get-ExamLabTaskCheck)
    $result.Files=$files; $result.Tasks=$taskNames; $result.Installed=$true
    Write-InstallReport
    if (-not $DeferPolling) {
        $lock.Dispose(); $lock = $null
        if ($pollWasEnabled) { Start-ExamLabPolling }
        Complete-ExamLabInstallChanges
    }
} catch {
    $failure = $_
    $result.Installed = $false
    $result.Error = $failure.Exception.Message
    $result.ErrorRecord = [ordered]@{
        Message = $failure.ToString(); Exception = $failure.Exception.ToString(); Id = $failure.FullyQualifiedErrorId
        Category = [string]$failure.CategoryInfo; Position = $failure.InvocationInfo.PositionMessage
        ScriptStackTrace = $failure.ScriptStackTrace
    }
    if ($lock) { $lock.Dispose(); $lock = $null }
    if ($result.TaskChecks.Count) {
        try { $result.TaskChecks = @(Get-ExamLabTaskCheck) } catch { $result.TaskReadError = $_.Exception.Message }
    }
    if ($worker) { $worker.Dispose(); $worker = $null }
    if ($ownsAttempt) {
        try { $result.Rollback = @(Undo-ExamLabInstallChanges) }
        catch { $result.Rollback = @([pscustomobject]@{ Status = 'Conflict'; Error = $_.Exception.Message }) }
    }
    try { Write-InstallReport }
    finally { Write-Error $failure -ErrorAction Continue }
    exit 1
} finally {
    if ($lock) { $lock.Dispose() }
    if ($worker) { $worker.Dispose() }
    if ($maintenance) { $maintenance.Dispose() }
    foreach ($source in $sources) { $source.Dispose() }
    foreach ($root in $roots) { $root.Dispose() }
}
