# Предпосылки Windows, память и ранний preflight без установки.
# Загружается в области видимости основной точки входа.

function Get-PhysicalMemoryAssessment {
    $minimum = 8GB
    try {
        $modules = @(Get-CimInstance -ClassName Win32_PhysicalMemory -Property Capacity -OperationTimeoutSec 8 -ErrorAction Stop)
        if (-not $modules.Count -or @($modules | Where-Object { $_.Capacity -le 0 }).Count) {
            throw 'Windows не вернула ёмкость всех установленных модулей.'
        }
        $installed = [uint64](($modules | Measure-Object -Property Capacity -Sum).Sum)
        $status = if ($installed -ge $minimum) { 'Sufficient' } else { 'Insufficient' }
        $detail = if ($status -eq 'Insufficient') {
            'Установлено {0:0.##} ГиБ ОЗУ. Для подготовки ExamLab требуется минимум 8 ГиБ.' -f ($installed / 1GB)
        } else { $null }
    } catch {
        $installed = $null
        $status = 'Unknown'
        $detail = 'Не удалось подтвердить минимум 8 ГиБ установленной ОЗУ. ' + $_.Exception.Message
    }
    [pscustomobject]@{
        Status=$status; InstalledBytes=$installed; MinimumBytes=$minimum
        Source='Win32_PhysicalMemory.Capacity'; Detail=$detail
    }
}

function Get-Platform {
    # Первые признаки ОС читаются через registry/native API до inventory и установок.
    $registry = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = [int]$registry.CurrentBuildNumber
    # IsWow64Process2 доступен с 1709; старые ОС отклоняются до вызова API.
    if ($build -lt 17763) { throw 'Conflict: нужны client Windows10 1809+ x64 (build не ниже 17763)' }
    if (-not ('ExamLabNativePlatform' -as [type])) {
        Add-Type -TypeDefinition ([IO.File]::ReadAllText((Join-Path $PSScriptRoot '../../../windows/shared/native/ExamLabNativePlatform.cs')))
    }
    [UInt16]$processMachine = 0; [UInt16]$nativeMachine = 0
    $currentProcess = [Diagnostics.Process]::GetCurrentProcess()
    try {
        try { $detected = [ExamLabNativePlatform]::IsWow64Process2($currentProcess.Handle,[ref]$processMachine,[ref]$nativeMachine) }
        catch { throw 'Conflict: не удалось определить native architecture Windows через IsWow64Process2; нужна client Windows10 1809+ x64' }
        if (-not $detected) { throw ('Conflict: IsWow64Process2 не определил native architecture Windows; Win32 error ' + [Runtime.InteropServices.Marshal]::GetLastWin32Error()) }
    } finally { $currentProcess.Dispose() }
    $x64 = $nativeMachine -eq 0x8664 # IMAGE_FILE_MACHINE_AMD64; эмуляция x64 на ARM64 не подходит.
    if (-not $x64) { throw ('Conflict: нужна native x64 Windows (AMD64); IsWow64Process2 NativeMachine=0x{0:X4}' -f $nativeMachine) }
    $product = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions'
    $client = $product.ProductType -eq 'WinNT'
    $edition = [string]$registry.EditionID
    $sharedPCEditions = @('Professional','ProfessionalN','ProfessionalEducation','ProfessionalEducationN',
        'ProfessionalWorkstation','ProfessionalWorkstationN','ProfessionalSingleLanguage','ProfessionalCountrySpecific',
        'Enterprise','EnterpriseN','EnterpriseS','EnterpriseSN','EnterpriseEval','EnterpriseSEval',
        'Education','EducationN','IoTEnterprise','IoTEnterpriseS','IoTEnterpriseSK')
    $editionEligible = $edition -in $sharedPCEditions
    $bridge = 'NotCheckedWithoutElevation'
    if ($script:IsAdmin) {
        try { $null = Get-CimClass -Namespace root\cimv2\mdm\dmmap -ClassName MDM_SharedPC -ErrorAction Stop; $bridge = 'Present' }
        catch { $bridge = 'UnknownOrUnavailable: ' + $_.Exception.Message }
    }
    $domain = $null; $memory = $null
    $observations = [Collections.Generic.List[string]]::new()
    try { $domain = [bool](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain }
    catch { $observations.Add('DomainObservationUnavailable: ' + $_.Exception.Message) }
    try { $memory = [math]::Round([double](Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).FreePhysicalMemory / 1MB,2) }
    catch { $observations.Add('MemoryObservationUnavailable: ' + $_.Exception.Message) }
    [pscustomobject]@{ Caption=[string]$registry.ProductName; Edition=$edition; Version=('10.0.'+$build); Build=$build;
        UBR=[int]$registry.UBR; NativeX64=$x64; NativeMachine=('0x{0:X4}' -f $nativeMachine);
        ArchitectureDetection='IsWow64Process2'; ClientWindows=$client; PowerShell=[string]$PSVersionTable.PSVersion;
        SoftwareEligible=($x64 -and $client -and $build -ge 17763);
        SharedPCPlatformEligible=($client -and $build -ge 14393 -and $editionEligible); SharedPCBridge=$bridge;
        SharedPCEditionRecognition=$(if ($editionEligible) { 'KnownSupportedFamily' } elseif ($edition -match '^Core') { 'HomeUnsupported' } else { 'UnknownEdition' });
        PartOfDomain=$domain; PhysicalMemory=(Get-PhysicalMemoryAssessment);
        FreeMemoryGiB=$memory; OptionalObservations=@($observations.ToArray());
        MatchesTestedOsBuild=($edition -eq 'EnterpriseEval' -and $build -eq 19045 -and [int]$registry.UBR -eq 2006);
        OsBuildMatchMeaning='Совпадает с ОС испытательного стенда; это не приёмка данного ПК и не проверка Guest/IDEA/USB/network.' }
}

function Get-EarlyPreflight($Platform, [switch]$InspectOnly) {
    $system = [Environment]::GetFolderPath('System')
    $modules = [ordered]@{}
    $specifications = @(
        @{ Name='NetSecurity'; Commands=@('Get-NetFirewallRule','Get-NetFirewallProfile','New-NetFirewallRule','Set-NetFirewallProfile') },
        @{ Name='ScheduledTasks'; Commands=@('Get-ScheduledTask','Register-ScheduledTask','Start-ScheduledTask') },
        @{ Name='Microsoft.PowerShell.LocalAccounts'; Commands=@('Get-LocalUser','Get-LocalGroup') }
    )
    foreach ($specification in $specifications) {
        $folder = Join-Path $system ('WindowsPowerShell\v1.0\Modules\' + $specification.Name)
        $available = @(Get-Module -ListAvailable -Name $folder | Where-Object Name -eq $specification.Name | Sort-Object Version -Descending)
        $manifest = Join-Path $folder ($specification.Name + '.psd1')
        if ($available.Count) { $manifest = $available[0].Path }
        $status = 'Absent'; $detail = ''; $commands = $false; $readProbe = $false; $moduleVersion = $null
        try {
            if (Test-Path -LiteralPath $manifest) {
                if (-not (Test-TrustedExecutable $manifest)) { throw 'Незащищённый путь штатного модуля' }
                if ($InspectOnly) {
                    if ($available.Count) { $moduleVersion = [string]$available[0].Version }
                    $commands = $null
                    $readProbe = $null
                    $status = 'PresentNotProbed'
                } else {
                    $loaded = Import-Module -Name $manifest -SkipEditionCheck -PassThru -ErrorAction Stop
                    $moduleVersion = [string]@($loaded | Where-Object Name -eq $specification.Name | Select-Object -First 1)[0].Version
                    $commands = @($specification.Commands | Where-Object {
                        -not (Get-Command -Name $_ -Module $specification.Name -ListImported -ErrorAction SilentlyContinue)
                    }).Count -eq 0
                    if (-not $commands) { throw 'Не найден обязательный штатный cmdlet' }
                    switch ($specification.Name) {
                        'NetSecurity' { $null = Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop }
                        'ScheduledTasks' { $null = Get-ScheduledTask -ErrorAction Stop | Select-Object -First 1 }
                        'Microsoft.PowerShell.LocalAccounts' { $null = Get-LocalUser -ErrorAction Stop | Select-Object -First 1 }
                    }
                    $readProbe = $true; $status = 'Available'
                }
            }
        } catch { $status = 'UnknownOrUnavailable'; $detail = $_.Exception.Message }
        $modules[$specification.Name] = [pscustomobject]@{ Status=$status; Manifest=$manifest; Version=$moduleVersion;
            RequiredCommandsPresent=$commands; AdministrativeReadProbe=$readProbe; Detail=$detail }
    }
    $gpoFiles = (Test-Path -LiteralPath (Join-Path $system 'gpedit.dll')) -and
        (Test-Path -LiteralPath (Join-Path $system 'gpupdate.exe'))
    $gpoClass = Test-Path 'HKLM:\SOFTWARE\Classes\CLSID\{EA502722-A23D-11D1-A7D3-0000F87571E3}\InprocServer32'
    $gpo = [pscustomobject]@{ Status=$(if ($gpoFiles -and $gpoClass) { 'BindingsPresent' } else { 'AbsentBindings' });
        FilesPresent=$gpoFiles; COMRegistrationPresent=$gpoClass;
        ProbeMeaning='Только штатные файлы и регистрация GroupPolicyObject; запись MLGPO и применение политик не выполняются';
        ExternalLGPO='Подписанный LGPO.exe поставляется отдельно с локальным пилотом' }
    $services = @('Schedule','BFE','MpsSvc','gpsvc' | ForEach-Object {
        $name = $_
        try { [pscustomobject]@{ Name=$name; Status=[string](Get-Service -Name $name -ErrorAction Stop).Status;
            StartValue=[int](Get-ItemProperty ('HKLM:\SYSTEM\CurrentControlSet\Services\'+$name) -Name Start).Start } }
        catch { [pscustomobject]@{ Name=$name; Status='UnknownOrUnavailable'; StartValue=$null } }
    })
    $capabilities = $Platform.SharedPCPlatformEligible -and $Platform.SharedPCBridge -eq 'Present' -and
        $gpoFiles -and $gpoClass -and @($modules.Values | Where-Object Status -ne 'Available').Count -eq 0 -and
        @($services | Where-Object { $_.Status -eq 'UnknownOrUnavailable' -or $_.StartValue -eq 4 }).Count -eq 0
    [pscustomobject]@{ CompletedAtUtc=[DateTime]::UtcNow.ToString('o'); ElevatedAdministrator=$script:IsAdmin;
        KnownMinimums=[pscustomobject]@{ SoftwareWindowsBuild=17763; SharedPCWindowsBuild=14393;
            LocalMLGPOApi='IGroupPolicyObject2: Windows Vista+; общий предел этого скрипта Windows10 1809+';
            Architecture='Native x64'; PowerShell='PowerShell 7';
            SharedPCEditions='Pro/Enterprise/Education/IoT Enterprise; Home не поддерживает экзаменационный Guest' };
        LocalMLGPO=$gpo; Modules=[pscustomobject]$modules; Services=$services;
        ServiceMeaning='Проверяется наличие и отсутствие Disabled; demand/trigger-start service может быть Stopped. Запуск/перенастройка не выполняются';
        ExamPlatformPrerequisitesAvailable=$(if ($InspectOnly) { $null } else { [bool]$capabilities }); SoftwareOnlyRequested=[bool]$SoftwareOnly;
        Acceptance='Это чтение предпосылок, не проверка действия Guest/USB/network и не приёмка ПК' }
}
