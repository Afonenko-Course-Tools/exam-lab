#Requires -Version 7.6
[CmdletBinding()]
param(
    [ValidateSet('Install', 'UpdateInstalledRunner', 'StartCollection', 'StopCollection', 'Uninstall')]
    [string]$Action = 'Install',
    [string]$MsiPath,
    [string]$ManagerIPv4,
    [string]$AgentKeyPath,
    [switch]$UsePublishedInstallers
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not [Environment]::Is64BitProcess -or -not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Нужен повышенный 64-битный PowerShell 7.'
}

$marker = 'HKLM:\SOFTWARE\ExamLabWazuhPilot'
$code = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ExamLabWazuh'
$installedScript = Join-Path $code 'Install-ExamLabWazuh.ps1'
$agent = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'ossec-agent'
$exe = Join-Path $agent 'wazuh-agent.exe'
$config = Join-Path $agent 'ossec.conf'
$internalOptions = Join-Path $agent 'local_internal_options.conf'
$clientKeys = Join-Path $agent 'client.keys'
$response = Join-Path $agent 'active-response\bin\exam-lab-alert.cmd'
$serviceName = 'WazuhSvc'
$msiHash = '54F83C01DD35573D8501EAB553EBDD72AD4DE75383636EFB25F01E782521E83281065F8075A369239C13A5A5E3F3599A754EB3204FF56CFCE2B2AFD9AE911152'
$expectedResponseSha256 = '@ALERT_RESPONSE_SHA256@'
$adminSids = @('S-1-5-18', 'S-1-5-32-544')
$runnerSourceRoot = $PSScriptRoot
$runnerWindowsSource = Join-Path $PSScriptRoot '../windows'
$runnerManifest = Join-Path $PSScriptRoot 'agents/wazuh/release-files.psd1'
if ((Get-FileHash -LiteralPath $runnerManifest -Algorithm SHA256).Hash -cne '@WAZUH_MANIFEST_SHA256@') {
    throw 'Wazuh dependency manifest SHA-256 mismatch.'
}
$runnerDependencies = Import-PowerShellDataFile -LiteralPath $runnerManifest
$accountsPath = if ($PSScriptRoot -ieq $code) { Join-Path $code 'ExamLab.LocalAccounts.ps1' }
    else { Join-Path $PSScriptRoot '../../../windows/accounts/ExamLab.LocalAccounts.ps1' }
# До первого dot-source проверяем все файлы по сгенерированному manifest.
foreach ($name in $runnerDependencies.Keys) {
    if ($name -cnotmatch '\A(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+\z' -or
        @($name.Split('/') | Where-Object { $_ -in '.', '..' }).Count) { throw 'Unexpected Wazuh dependency path.' }
    $dependency = if ($PSScriptRoot -ieq $code) { Join-Path $code $name }
        elseif ($name -ceq 'ExamLab.LocalAccounts.ps1' -or $name.StartsWith('accounts/')) { Join-Path $runnerWindowsSource $name }
        else { Join-Path $runnerSourceRoot $name }
    if ((Get-FileHash -LiteralPath $dependency -Algorithm SHA256).Hash -cne $runnerDependencies[$name]) {
        throw "Wazuh dependency SHA-256 mismatch: $name."
    }
}
. $accountsPath
. (Join-Path $PSScriptRoot 'modules/Ownership.ps1')
. (Join-Path $PSScriptRoot 'modules/Service.ps1')
. (Join-Path $PSScriptRoot 'modules/Package.ps1')

Assert-RunnerDependencies
$trustedSids = @(Get-ExamLabAdministratorSids -IncludeBuiltIn)
$trustedInstallerSid = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$previousRunnerHashes = @('14E6E60AAF418B7AF745518738DF9BB30992E66DBAB5AE16886BF94F2170CEB5',
    '8AFEA0790EF7C5EA2B459EB0A03C5B54FE22ED33343E7E7BC0AD9B10810BBE81', # c5f7aae, установленный сценарий с встроенной библиотекой
    'EE78FF7A7C7997FEB7BE809AC8AC4D6FF84BCFD8E4A4DE9C7EAF5507D32A3AB3',
    '6E3A79D578AF46E53D50746BB216F7E9639DA8D4302F12B4DD6EED2885B16ADA',
    'A7AFA121E339AA02D178EA399F2AA4FC5BC6D1993BFE790D7118C09A10894411')
$utf8 = [Text.UTF8Encoding]::new($false)
$staged = Join-Path $code 'wazuh-agent-4.14.10-1.msi'
$msiexec = Join-Path $env:SystemRoot 'System32\msiexec.exe'
$uninstallRoots = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')

if ($Action -in 'Install', 'UpdateInstalledRunner') {
    $runnerBytes = Get-InstalledRunnerBytes $PSCommandPath
    $sourceHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($runnerBytes))
}
if ($Action -eq 'Install') {
    $address = $null
    if (-not $MsiPath -or -not $AgentKeyPath -or -not [Net.IPAddress]::TryParse($ManagerIPv4, [ref]$address) -or
        $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $address.ToString() -cne $ManagerIPv4) {
        throw 'Укажите MsiPath, AgentKeyPath и IPv4 локального менеджера в десятичной записи.'
    }
    $keyLine = Get-AgentKeyLine $AgentKeyPath
    $msi = (Get-Item -LiteralPath $MsiPath).FullName
    $responseSource = Join-Path $PSScriptRoot '..\windows\alert\exam-lab-alert.cmd'
    $responseHash = (Get-FileHash -LiteralPath $responseSource -Algorithm SHA256).Hash
    if ($responseHash -cne $expectedResponseSha256) { throw 'Неизвестная команда Active Response из комплекта.' }
    if (-not (Test-Path -LiteralPath $code)) {
        if (Test-Path -LiteralPath $marker) { throw 'Отсутствует каталог ранее установленного Wazuh.' }
        Assert-NoExistingAgent
        Assert-NoReparse (Split-Path -Parent $code)
        $folderAcl = [Security.AccessControl.DirectorySecurity]::new()
        $folderAcl.SetAccessRuleProtection($true, $false)
        foreach ($value in $adminSids) {
            $sid = [Security.Principal.SecurityIdentifier]::new($value)
            $folderAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
        }
        [void][IO.FileSystemAclExtensions]::CreateDirectory($folderAcl, $code)
    }
}
Assert-AdministrativePath $code -Private
$lockPath = Join-Path $code 'service.lock'
if (Test-Path -LiteralPath $lockPath) { Assert-AdministrativePath $lockPath -Private }
try { $lock = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None') }
catch { throw 'Не удалось получить исключительный доступ к выделенной установке Wazuh.' }
$removePrivate = $false
try {
    $state = if (Test-Path -LiteralPath $marker) { Get-ItemProperty -LiteralPath $marker }
    if ($Action -eq 'UpdateInstalledRunner') {
        $service = Get-AgentService
        if ($null -eq $state -or $state.InstallState -cne 'Installed' -or $null -eq $service -or $service.State -ne 'Stopped') {
            throw 'Обновление сценария требует завершённой установки и остановленного WazuhSvc.'
        }
        $changed = Update-OwnedRunner $state $sourceHash $runnerBytes
        [pscustomobject]@{ Installed = $true; Changed = $changed; SourceSha256 = $sourceHash }
        return
    }
    if ($Action -ne 'Install') {
        if ($null -eq $state -or $PSCommandPath -ine $installedScript) {
            throw 'Действие доступно из установленного сценария выделенного агента Wazuh.'
        }
        if ($Action -eq 'Uninstall') {
            if (-not $state.PSObject.Properties['ProductCode'] -or $state.InstallState -cnotin 'Installed','Uninstalling') {
                throw 'Нет подтверждённого ProductCode собственной установки Wazuh.'
            }
            Assert-AdministrativePath $installedScript -Private
            if ((Get-FileHash -LiteralPath $installedScript).Hash -cne $state.SourceSha256) {
                throw 'Стало невозможно подтвердить установленный сценарий Wazuh.'
            }
            $null = Assert-RunnerDirectory
            $product = Get-RegisteredWazuhProduct $state.ProductCode
            if ($product) {
                $state.InstallState = 'Installed'
                Assert-OwnedInstallation $state -CheckCollection
                Assert-NoLegacyOssec
                Assert-WazuhMsiDirectory
                if ((Get-AgentService).State -ne 'Stopped') { throw 'Сначала завершите экзамен и остановите выделенный WazuhSvc.' }
                Assert-NoWazuhReparseChildren (Get-Item -LiteralPath $agent -Force)
                foreach ($path in $config, $internalOptions, $clientKeys, (Join-Path $agent 'installer.log')) {
                    if (Test-Path -LiteralPath "$path.save") { throw "Существующая резервная копия Wazuh сохранена: $path.save." }
                }
                $installerLog = Join-Path $agent 'installer.log'
                if (Test-Path -LiteralPath $installerLog) {
                    Assert-AdministrativePath $installerLog
                    Set-ItemProperty -LiteralPath $marker -Name InstallerLogSha256 -Value (Get-FileHash -LiteralPath $installerLog).Hash
                }
                Set-ItemProperty -LiteralPath $marker -Name InstallState -Value 'Uninstalling'
                Invoke-WazuhMsi ('/x {0}' -f $state.ProductCode)
            } elseif ($state.InstallState -cne 'Uninstalling') {
                throw 'Установленная регистрация MSI уже отсутствует. Сохранено исходное состояние учёта.'
            }
            if ((Get-RegisteredWazuhProduct $state.ProductCode) -or (Get-AgentService)) {
                throw 'Штатное удаление не подтвердило отсутствие продукта и службы.'
            }
            if (Test-Path -LiteralPath $agent) {
                # MSI переименовывает установочные файлы в *.save. Сверяем содержимое перед удалением.
                $remembered = Get-ItemProperty -LiteralPath $marker
                $ownedFiles = @(
                    @{ Path = $config; Hash = $state.ConfigSha256 },
                    @{ Path = $internalOptions; Hash = $state.OptionsSha256 },
                    @{ Path = $clientKeys; Hash = $state.ClientKeySha256 },
                    @{ Path = $response; Hash = $state.ResponseSha256 })
                if ($remembered.PSObject.Properties['InstallerLogSha256']) {
                    $ownedFiles += @{ Path = (Join-Path $agent 'installer.log'); Hash = $remembered.InstallerLogSha256 }
                }
                foreach ($file in $ownedFiles) {
                    foreach ($path in $file.Path, "$($file.Path).save") {
                        if (-not (Test-Path -LiteralPath $path)) { continue }
                        Assert-AdministrativePath $path
                        if ((Get-FileHash -LiteralPath $path).Hash -cne $file.Hash) {
                            throw "После удаления MSI сохранился изменённый файл: $path."
                        }
                        Remove-Item -LiteralPath $path
                    }
                }
                foreach ($path in (Join-Path $agent 'backup'), (Join-Path $agent 'upgrade'), $agent) {
                    if (-not (Test-Path -LiteralPath $path -PathType Container)) { continue }
                    Assert-AdministrativePath $path
                    if (-not (Get-ChildItem -LiteralPath $path -Force | Select-Object -First 1)) {
                        [IO.Directory]::Delete($path)
                    }
                }
            }
            $removePrivate = $true
            [pscustomobject]@{ Removed = $true; ProductCode = $state.ProductCode; PreservedAgentDirectory = (Test-Path -LiteralPath $agent) }
            return
        }
        if ($Action -eq 'StartCollection') {
            Assert-OwnedInstallation $state -CheckCollection
            $alertCode = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ExamLabAlert'
            Assert-AdministrativePath $alertCode -AllowTrustedInstaller
            Assert-AdministrativePath (Join-Path $alertCode 'ExamLabAlert.ps1') -AllowTrustedInstaller
            if (-not (Test-Path -LiteralPath 'HKLM:\SOFTWARE\ExamLabAlertPilot')) {
                throw 'Сначала инициализируйте локальный приёмник оповещения.'
            }
            Set-CollectionService 'Running'
        } else {
            if ($state.InstallState -ceq 'Uninstalling') {
                Assert-AdministrativePath $installedScript -Private
                if ((Get-FileHash -LiteralPath $installedScript).Hash -cne $state.SourceSha256) {
                    throw 'Изменён установленный сценарий Wazuh.'
                }
                if (-not (Get-RegisteredWazuhProduct $state.ProductCode) -and -not (Get-AgentService)) {
                    [pscustomobject]@{Name=$serviceName; State='Stopped'; StartMode=$null}
                    return
                }
                $state.InstallState = 'Installed'
            }
            Assert-OwnedInstallation $state
            Set-CollectionService 'Stopped'
        }
        return
    }

    if ($state -and $state.PSObject.Properties['InstallState'] -and $state.InstallState -ceq 'Installed') {
        Assert-AdministrativePath $clientKeys -Private
        if ($state.ManagerIPv4 -cne $ManagerIPv4 -or $state.ResponseSha256 -cne $responseHash -or
            [IO.File]::ReadAllText($clientKeys).TrimEnd() -cne $keyLine) {
            throw 'Параметры или файлы отличаются от выделенной установки Wazuh.'
        }
        $productCode = $null
        if (-not $state.PSObject.Properties['ProductCode']) {
            $productCode = Read-WazuhPackage $msi
            if (-not (Get-RegisteredWazuhProduct $productCode)) {
                throw 'Существующая регистрация Wazuh не совпадает с пакетом выпуска.'
            }
            Assert-WazuhMsiDirectory
        }
        $changed = Update-OwnedRunner $state $sourceHash $runnerBytes
        if ($productCode) {
            Set-ItemProperty -LiteralPath $marker -Name ProductCode -Value $productCode
            $changed = $true
        }
        [pscustomobject]@{ Installed = $true; Changed = $changed; Service = $serviceName }
        return
    }

    if ($state -and $state.PSObject.Properties['InstallState'] -and $state.InstallState -cne 'Preparing') {
        throw 'Другое обслуживание выделенной установки Wazuh ещё не завершено.'
    }
    Assert-NoReparse (Split-Path -Parent $agent)

    $keyAcl = [Security.AccessControl.FileSecurity]::new()
    $keyAcl.SetAccessRuleProtection($true, $false)
    foreach ($value in $adminSids) {
        $sid = [Security.Principal.SecurityIdentifier]::new($value)
        $keyAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'Allow'))
    }
    $cleanupStaged = $false
    try {
        if (Test-Path -LiteralPath $staged) {
            Assert-AdministrativePath $staged -Private
            (Get-Item -LiteralPath $staged -Force).IsReadOnly = $false
        }
        $cleanupStaged = $true
        [IO.File]::Copy($msi, $staged, $true)
        (Get-Item -LiteralPath $staged -Force).IsReadOnly = $false
        $stagedHash = (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash
        $productCode = Read-WazuhPackage $staged
        $digest = [Security.Cryptography.SHA256]::Create()
        try { $keyHash = [BitConverter]::ToString($digest.ComputeHash($utf8.GetBytes("$keyLine`n"))).Replace('-', '') }
        finally { $digest.Dispose() }
        $preparation = [ordered]@{
            ProductCode=$productCode; MsiSha256=$stagedHash; ManagerIPv4=$ManagerIPv4
            ClientKeySha256=$keyHash; SourceSha256=$sourceHash; ResponseSha256=$responseHash
        } | ConvertTo-Json -Compress
        if ($state -and $state.PSObject.Properties['Preparation']) {
            if ($state.Preparation -cne $preparation) { throw 'Пакет или регистрация изменились после начала установки Wazuh.' }
        } else {
            Assert-NoExistingAgent
            if (@(Get-ChildItem -LiteralPath $code -Force | Where-Object Name -cnotin 'service.lock','wazuh-agent-4.14.10-1.msi').Count) {
                throw 'Служебный каталог содержит файлы предыдущей подготовки Wazuh.'
            }
            if (-not $state) { [void](New-Item -Path $marker) }
            Set-ItemProperty -LiteralPath $marker -Name Preparation -Value $preparation
        }
        Set-ItemProperty -LiteralPath $marker -Name InstallState -Value 'Preparing'
        if (-not (Get-RegisteredWazuhProduct $productCode)) {
            Assert-NoExistingAgent
            Invoke-WazuhMsi ('/i "{0}"' -f $staged)
        }
        if (-not (Get-RegisteredWazuhProduct $productCode)) { throw 'Windows Installer не подтвердил регистрацию продукта Wazuh.' }
        Assert-WazuhMsiDirectory
        Assert-AgentService (Get-AgentService)
        Set-Service -Name $serviceName -StartupType Manual
        if ((Get-Service -Name $serviceName).Status -ne 'Stopped') {
            Set-CollectionService 'Stopped' | Out-Null
            throw 'MSI неожиданно запустил службу Wazuh. Служба остановлена.'
        }
        Assert-AdministrativePath $agent
        Assert-AdministrativePath $config
        Assert-AdministrativePath (Split-Path -Parent $response)
        if (Test-Path -LiteralPath $response) {
            Assert-AdministrativePath $response
            if ((Get-FileHash -LiteralPath $response).Hash -cne $responseHash) { throw 'Команда Active Response уже существует и отличается.' }
        }
        if (Test-Path -LiteralPath $clientKeys) {
            Assert-AdministrativePath $clientKeys
            if ((Get-Item -LiteralPath $clientKeys).Length -ne 0 -and
                (Get-FileHash -LiteralPath $clientKeys).Hash -cne $keyHash) { throw 'В агенте уже существует другой ключ регистрации.' }
        }
        $agentConfig = @"
<ossec_config>
  <client>
    <server><address>$ManagerIPv4</address><port>1514</port><protocol>tcp</protocol></server>
    <crypto_method>aes</crypto_method>
    <notify_time>20</notify_time>
    <time-reconnect>60</time-reconnect>
    <auto_restart>no</auto_restart>
    <enrollment><enabled>no</enabled></enrollment>
  </client>
  <localfile>
    <location>Application</location>
    <log_format>eventchannel</log_format>
    <only-future-events>yes</only-future-events>
    <query>*[System[Provider[@Name='ExamLab-Alert'] and EventID=6101 and Level=3]]</query>
  </localfile>
  <rootcheck><disabled>yes</disabled></rootcheck>
  <syscheck><disabled>yes</disabled></syscheck>
  <sca><enabled>no</enabled></sca>
  <wodle name="syscollector"><disabled>yes</disabled></wodle>
  <wodle name="cis-cat"><disabled>yes</disabled></wodle>
  <wodle name="osquery"><disabled>yes</disabled></wodle>
  <active-response>
    <disabled>no</disabled>
    <ca_store>wpk_root.pem</ca_store>
    <ca_verification>yes</ca_verification>
  </active-response>
  <logging><log_format>plain</log_format></logging>
</ossec_config>
"@
        Set-PreparedFile $config $utf8.GetBytes($agentConfig) $null
        Set-PreparedFile $internalOptions $utf8.GetBytes("agent.remote_conf=0`n") $null
        Set-PreparedFile $response ([IO.File]::ReadAllBytes((Get-Item -LiteralPath $responseSource).FullName)) $null
        Save-RunnerDependencies $state
        Set-PreparedFile $installedScript $runnerBytes $null
        Assert-AdministrativePath $installedScript -Private
        if ((Get-FileHash -LiteralPath $installedScript).Hash -cne $sourceHash -or
            (Get-FileHash -LiteralPath $response).Hash -cne $responseHash) {
            throw 'Исходный сценарий изменился во время подготовки Wazuh.'
        }
        Set-ItemProperty -LiteralPath $marker -Name SourceSha256 -Value $sourceHash
        Set-ItemProperty -LiteralPath $marker -Name ResponseSha256 -Value $responseHash
        Set-ItemProperty -LiteralPath $marker -Name AgentSha256 -Value (Get-FileHash -LiteralPath $exe).Hash
        Set-ItemProperty -LiteralPath $marker -Name ConfigSha256 -Value (Get-FileHash -LiteralPath $config).Hash
        Set-ItemProperty -LiteralPath $marker -Name OptionsSha256 -Value (Get-FileHash -LiteralPath $internalOptions).Hash
        Set-PreparedFile $clientKeys $utf8.GetBytes("$keyLine`n") $keyAcl
        Assert-AdministrativePath $clientKeys -Private
        Set-ItemProperty -LiteralPath $marker -Name ClientKeySha256 -Value (Get-FileHash -LiteralPath $clientKeys).Hash
        Set-ItemProperty -LiteralPath $marker -Name ManagerIPv4 -Value $ManagerIPv4
        Set-ItemProperty -LiteralPath $marker -Name ProductCode -Value $productCode
        Remove-Item -LiteralPath $staged
        Set-ItemProperty -LiteralPath $marker -Name InstallState -Value 'Installed'
    } finally {
        if ($cleanupStaged -and (Test-Path -LiteralPath $staged)) {
            try {
                Assert-AdministrativePath $staged -Private
                Remove-Item -LiteralPath $staged -Force
            } catch { Write-Warning "Не удалось удалить временный MSI Wazuh: $_" }
        }
    }
    [pscustomobject]@{ Installed = $true; Changed = $true; Service = $serviceName }
} finally {
    $lock.Dispose()
    if ($removePrivate) {
        Remove-Item -LiteralPath $lockPath
        Remove-RunnerDependencies
        Remove-Item -LiteralPath $installedScript
        Remove-Item -LiteralPath $code
        Remove-Item -LiteralPath $marker
    }
}
