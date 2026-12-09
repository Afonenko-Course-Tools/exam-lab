#requires -Version 5.1
<#
.SYNOPSIS
Проверяет и подготавливает инструменты на существующей Windows без экзаменационных политик.
.DESCRIPTION
Check строит план по метаданным и доступен в Windows PowerShell 5.1 без повышения.
Prepare (Apply) и Verify требуют PowerShell 7.6 x64 и повышенного token.
Коды: 0 план выполним или инструменты готовы; 2 конфликт; 1 ошибка; 3010 нужен перезапуск.
.PARAMETER ExpectedPlanPath
Отчёт Check. Prepare сверяет действия, версии и пути перед изменениями.
.PARAMETER ReplaceIdeaPath
Явное согласие на удаление одной зарегистрированной машинной установки IDEA по её полному пути.
.PARAMETER ResolveIdeaConflict
Разрешает заменить единственную подтверждённую конфликтующую установку IDEA. Check показывает действие в плане.
.PARAMETER UsePublishedInstallers
Внутренний режим локального пилота. Требует защищённый CacheDirectory с готовой HTTPS-поставкой.
.PARAMETER HumanOutput
Показывает в консоли путь к полному JSON-отчёту. Требует ReportPath.
#>
[CmdletBinding()]
param(
    [ValidateSet('Check','Prepare','Apply','Verify')][string]$Action = 'Check',
    [string]$CacheDirectory = "$env:ProgramData\ExamLab\Installers",
    [string]$ReportPath,
    [string]$IdeaPath,
    [string]$JdkPath,
    [string]$GitPath,
    [switch]$InstallAlongside,
    [switch]$SoftwareOnly,
    [switch]$DisableBundledGenerativePlugins,
    [string]$GradlePath,
    [switch]$UsePublishedInstallers,
    [string]$ExpectedPlanPath,
    [string]$ReplaceIdeaPath,
    [switch]$ResolveIdeaConflict,
    [switch]$RequireEdge,
    [switch]$HumanOutput
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
if ($HumanOutput -and -not $ReportPath) { throw 'HumanOutput requires ReportPath.' }
$script:RebootRequired = $false
$script:Changes = [Collections.Generic.List[object]]::new()
$script:Failures = [Collections.Generic.List[string]]::new()
$script:InstallerLocks = [Collections.Generic.List[object]]::new()
$script:WorkingDirectory = $null
# PayloadBytes are the pinned files. InstalledBytes and ScratchBytes are rounded disk-planning estimates.
$pins = @{
    IDEA = @{ File='ideaIC-2025.2.6.4.exe'; Version='2025.2.6.4'; Publisher='JetBrains';
        Uri='https://download.jetbrains.com/idea/ideaIC-2025.2.6.4.exe';
        Hash='57301793b57b9f2b87a5c79fd06b619e6bbd881501d793ecd78482b20525ea34';
        PayloadBytes=993423664; InstalledBytes=4GB; ScratchBytes=1GB }
    JDK = @{ File='OpenJDK25U-jdk_x64_windows_hotspot_25.0.5_8.msi'; Version='25.0.5'; Publisher='Eclipse';
        Uri='https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5%2B8/OpenJDK25U-jdk_x64_windows_hotspot_25.0.5_8.msi';
        Hash='e1d3c94032579dc16af9abb311f4552ba271466b74c8767e8ce39585a4c64d40';
        PayloadBytes=116088832; InstalledBytes=512MB; ScratchBytes=384MB }
    Git = @{ File='Git-2.56.1-64-bit.exe'; Version='2.56.1'; Publisher='O=Johannes Schindelin';
        Uri='https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.1/Git-2.56.1-64-bit.exe';
        Hash='c330c72e10b408cc39994bfefdb63542b0d93d21699325c3e0bd874af8a5a559';
        PayloadBytes=66870448; InstalledBytes=512MB; ScratchBytes=128MB }
    Gradle = @{ File='gradle-9.8.2-bin.zip'; Version='9.8.2';
        Uri='https://services.gradle.org/distributions/gradle-9.8.2-bin.zip';
        Hash='21bd5da2de49b642904077f38c0efdc7778e92b3ed0889392dca61b97e389607';
        PayloadBytes=151620138; InstalledBytes=192MB; ScratchBytes=0 }
    WinDirStat = @{ File='WinDirStat-2.9.3-x64.msi'; Version='2.9.3'; Publisher='CN=Open Source Developer Bryan Berns';
        Uri='https://github.com/windirstat/windirstat/releases/download/release/v2.9.3/WinDirStat-x64.msi';
        Hash='96c4c4beb63c7c5ad6b1a206f96560d7a9a2b6063f3cd175a82f392977a9af5d';
        PayloadBytes=2486272; InstalledBytes=16MB; ScratchBytes=8MB }
    Edge = @{ File='MicrosoftEdgeEnterprise-158.0.4370.45-x64.msi'; Version='158.0.4370.45'; Publisher='O=Microsoft Corporation';
        Uri='https://msedge.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/c2bf670e-30a9-46a9-b0e2-9ec403428385/MicrosoftEdgeEnterpriseX64.msi';
        Hash='8bfccaf626627e37b72e3e57108530b1479fac5710f939e528866cc1095ca172';
        PayloadBytes=294813696; InstalledBytes=768MB; ScratchBytes=512MB }
}

function Invoke-Native([string]$Executable, [string[]]$Arguments, [string]$WorkingDirectory) {
    # Сохраняем stderr Java и stdout отдельно вместе с кодом завершения.
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $Executable
    foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.CreateNoWindow = $true
    $info.WorkingDirectory = if ($WorkingDirectory) { $WorkingDirectory } else { Split-Path $Executable -Parent }
    if ([IO.Path]::GetFileName($Executable) -eq 'git.exe') {
        foreach ($name in @($info.EnvironmentVariables.Keys | Where-Object { $_ -like 'GIT_*' })) { $info.EnvironmentVariables.Remove($name) }
        $info.EnvironmentVariables['GIT_CONFIG_NOSYSTEM'] = '1'
        $info.EnvironmentVariables['GIT_CONFIG_GLOBAL'] = 'NUL'
        $info.EnvironmentVariables['GIT_CONFIG_SYSTEM'] = 'NUL'
        $info.EnvironmentVariables['GIT_OPTIONAL_LOCKS'] = '0'
    }
    if ([IO.Path]::GetFileName($Executable) -in @('java.exe','javac.exe')) {
        foreach ($name in @('JAVA_TOOL_OPTIONS','_JAVA_OPTIONS','JDK_JAVA_OPTIONS','JDK_JAVAC_OPTIONS','CLASSPATH')) { $info.EnvironmentVariables.Remove($name) }
    }
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $info
    try {
        if (-not $process.Start()) { throw "Не запущен $Executable" }
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) { $process.Kill(); throw "Таймаут проверки $Executable" }
        [pscustomobject]@{ ExitCode=$process.ExitCode; Output=($stdout.Result + $stderr.Result).Trim() }
    } finally { $process.Dispose() }
}

. (Join-Path $PSScriptRoot 'modules/Inventory.ps1')
. (Join-Path $PSScriptRoot 'modules/Paths.ps1')
. (Join-Path $PSScriptRoot 'modules/Plan.ps1')
. (Join-Path $PSScriptRoot 'modules/Install.ps1')
. (Join-Path $PSScriptRoot 'modules/Platform.ps1')
. (Join-Path $PSScriptRoot 'modules/Verify.ps1')

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$script:CurrentSid = $identity.User.Value
$script:IsAdmin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$script:IsAdministratorAccount = $script:IsAdmin -or 'S-1-5-32-544' -in @($identity.Groups | ForEach-Object Value)
$inspectOnly = $Action -eq 'Check'
$apply = $Action -in @('Prepare','Apply')
$report = [ordered]@{ Timestamp=[DateTime]::UtcNow.ToString('o'); ScriptSHA256=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash;
    Action=$Action; Platform=$null; Preflight=$null; Plan=$null; DiskSpace=$null; Before=$null; After=$null;
    EnvironmentBefore=$null; EnvironmentAfter=$null; EnvironmentPreserved=$null; CLIProbe=$null; WorkingDirectory=$null;
    Changes=@(); Errors=@(); RebootRequired=$false; SoftwareReady=$false; ExamReady=$false;
    ManualChecks=@('Настоящий Shared PC Guest','IDEA: SDK/run/debug, completion/inspection/refactoring, отсутствие генеративных помощников',
        'Gradle с JDK 25: запуск и сборка исходного проекта в IDEA из Guest',
        'Moodle и PrairieLearn','Физические флешки','Локальное завершение и сохранность обычных занятий') }
$installOrder = @('JDK','Git','IDEA','Gradle','WinDirStat')
if ($RequireEdge) { $installOrder += 'Edge' }
$exitCode = 0
try {
    if (-not [Environment]::Is64BitProcess) { throw 'Conflict: запустите 64-битный PowerShell.' }
    if (-not $inspectOnly -and (-not $script:IsAdmin -or $PSVersionTable.PSVersion -lt [version]'7.6')) {
        throw 'Запустите 64-битный PowerShell 7.6 от администратора (повышенный UAC token).'
    }
    if ($UsePublishedInstallers) { Write-Host 'Checking Windows prerequisites...' }
    $report.Platform = Get-Platform
    if ($Action -ne 'Verify' -and $report.Platform.PhysicalMemory.Status -ne 'Sufficient') {
        throw ('Conflict: ' + $report.Platform.PhysicalMemory.Detail)
    }
    $report.Preflight = Get-EarlyPreflight $report.Platform -InspectOnly:$inspectOnly
    if (-not $report.Platform.SoftwareEligible) {
        throw 'Conflict: нужна клиентская Windows 10 1809+ x64.'
    }
    if (-not $SoftwareOnly -and ((-not $inspectOnly -and -not $report.Preflight.ExamPlatformPrerequisitesAvailable) -or
        ($inspectOnly -and -not $report.Platform.SharedPCPlatformEligible))) {
        throw 'Conflict: не подтверждены предпосылки GPO/SharedPC/NetSecurity/ScheduledTasks/LocalAccounts; см. Preflight. Для одних программ используйте явный -SoftwareOnly'
    }
    $report.EnvironmentBefore = Get-EnvironmentObservation
    $inventory = Get-Inventory
    $report.Before = $inventory
    $report.Plan = Get-SoftwarePlan $inventory
    $report.DiskSpace = Get-SoftwareDiskSpace $report.Plan.Size
    if ($report.Plan.Blockers.Count) { throw ('Conflict: ' + ($report.Plan.Blockers -join ' ')) }
    if ($apply -or $inspectOnly) { Confirm-SoftwareDiskSpace $report.DiskSpace -Apply:$apply }
    if ($apply) {
        if ($ExpectedPlanPath) {
            $expected = Get-Content -LiteralPath $ExpectedPlanPath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($expected.Action -ne 'Check' -or $expected.ExitCode -ne 0 -or $null -eq $expected.Plan -or
                ($expected.Plan.Actions | ConvertTo-Json -Compress -Depth 6) -cne ($report.Plan.Actions | ConvertTo-Json -Compress -Depth 6)) {
                throw 'Conflict: план программ изменился. Сравните ожидаемые и текущие Plan.Actions и повторите Check.'
            }
        }
        $pending = @($report.Plan.Packages)
        if ($pending.Count -and $UsePublishedInstallers -and (-not $PSBoundParameters.ContainsKey('CacheDirectory') -or
            -not (Test-Path -LiteralPath $CacheDirectory -PathType Container) -or -not (Test-TrustedExecutable $CacheDirectory))) {
            throw 'Для локального пилота укажите защищённый каталог опубликованных установщиков.'
        }
        foreach ($actionItem in @($report.Plan.Actions | Where-Object { $_.Operation -eq 'Keep' -and $_.Name -in @('JDK','Git','Edge') })) {
            $observed = Get-Tool $actionItem.Name $actionItem.ExistingPath @() -VerifyVersion
            if ($observed.State -ne 'Compatible' -or $observed.Selected.Version -ne $actionItem.ExistingVersion) {
                throw "Conflict: проба $($actionItem.Name) не подтвердила план. См. Before и After."
            }
        }
        if ($pending.Count) {
            $script:WorkingDirectory = New-ProtectedDirectory
            $report.WorkingDirectory = $script:WorkingDirectory
        }
        # Проверка всех требуемых файлов до первого запуска установщика.
        $installers = @{}
        foreach ($package in $pending) { $installers[$package.Name] = Get-Installer $package.Name }
        foreach ($actionItem in $report.Plan.Actions) {
            $name = $actionItem.Name
            if ($actionItem.Replacement) {
                if ($script:RebootRequired) { continue }
                # Части выпуска IDEA могут использовать одну запись удаления Windows.
                # Сначала проверен весь кэш, затем выполняется явная замена.
                Remove-ReplacedIdea $actionItem.Replacement
            }
            if ($installers.ContainsKey($name)) {
                Install-Tool $name $installers[$name] $actionItem.Destination
            } else {
                if ($UsePublishedInstallers) { Write-Host "Keeping installed $name $($actionItem.ExistingVersion)." }
                $script:Changes.Add([pscustomobject]@{ Tool=$name; Operation='PreservedCompatible'; Path=$actionItem.ExistingPath })
            }
        }
        if ($UsePublishedInstallers) { Write-Host 'Verifying the installed tool versions...' }
        if (-not $script:RebootRequired) {
            foreach ($package in $pending) {
                $name = $package.Name
                $location = if ($name -eq 'Edge') { '' } else { $package.Destination }
                $installed = Get-Tool $name $location @() -VerifyVersion
                if ($installed.State -ne 'Compatible' -or $installed.Selected.Version -ne $pins[$name].Version) {
                    throw "Не подтверждена версия $name $($pins[$name].Version) в $($package.Destination)."
                }
            }
        }
        $inventory = Get-Inventory
        if ($inventory.IDEA.State -eq 'Compatible') {
            $freshIdea = $installers.ContainsKey('IDEA')
            $pluginTarget = if ($freshIdea) { ($pending | Where-Object Name -eq 'IDEA').Destination } else { $inventory.IDEA.Selected.Path }
            $pluginRoot = Join-Path $pluginTarget 'plugins'
            $excluded = @(@('plugin-classpath.txt','fullLine') | ForEach-Object { Join-Path $pluginRoot $_ } |
                Where-Object { Test-Path -LiteralPath $_ })
            if (-not $script:RebootRequired -and ($freshIdea -or $DisableBundledGenerativePlugins) -and $excluded.Count) {
                foreach ($path in $excluded) {
                    if (-not (Test-TrustedExecutable $path)) { throw 'Путь плагина или bundled descriptor не защищён от записи обычным пользователем; автоматическое перемещение запрещено' }
                }
                if (@(Get-Process -Name idea64 -ErrorAction SilentlyContinue).Count) { throw 'Закройте IDEA перед исключением Full Line; работающие IDE не останавливаются автоматически' }
                if (-not $script:WorkingDirectory) { $script:WorkingDirectory = New-ProtectedDirectory; $report.WorkingDirectory = $script:WorkingDirectory }
                # Bundled descriptors содержат plugin.xml даже после переноса fullLine.
                # Сначала переносим descriptor: при частичном отказе останется штатное
                # сканирование каталогов вместо ссылки на уже перенесённый плагин.
                $backup = Join-Path $script:WorkingDirectory ('excluded-plugins-' + [Guid]::NewGuid().ToString('N'))
                if (Test-Path -LiteralPath $backup) { throw 'Conflict: каталог резервной копии уже существует' }
                New-Item -ItemType Directory -Path $backup | Out-Null
                foreach ($path in $excluded) {
                    $destination = Join-Path $backup (Split-Path $path -Leaf)
                    Move-Item -LiteralPath $path -Destination $destination
                    $operation = if ((Split-Path $path -Leaf) -eq 'fullLine') { 'FullLineExcluded' } else { 'BundledPluginClasspathExcluded' }
                    $script:Changes.Add([pscustomobject]@{ Tool='IDEA'; Operation=$operation; Source=$path; Backup=$destination })
                }
            }
        }
    }
    $report.After = if ($inspectOnly) { $inventory } else { Get-Inventory -VerifyVersions }
    $report.EnvironmentAfter = Get-EnvironmentObservation
    $report.EnvironmentPreserved = $report.EnvironmentBefore.MachineJAVA_HOME -ceq $report.EnvironmentAfter.MachineJAVA_HOME -and
        $report.EnvironmentBefore.UserJAVA_HOME -ceq $report.EnvironmentAfter.UserJAVA_HOME -and
        $report.EnvironmentBefore.MachineGRADLE_HOME -ceq $report.EnvironmentAfter.MachineGRADLE_HOME -and
        $report.EnvironmentBefore.UserGRADLE_HOME -ceq $report.EnvironmentAfter.UserGRADLE_HOME -and
        $report.EnvironmentBefore.MachinePath -ceq $report.EnvironmentAfter.MachinePath -and
        $report.EnvironmentBefore.UserPath -ceq $report.EnvironmentAfter.UserPath
    if (-not $inspectOnly) {
        if ($UsePublishedInstallers) { Write-Host 'Testing Java compilation and local Git commands...' }
        $report.CLIProbe = Test-CLI $report.After
        $report.SoftwareReady = $report.Platform.SoftwareEligible -and $installOrder.Where({ $report.After.$_.State -ne 'Compatible' }).Count -eq 0 -and $report.CLIProbe.Passed
        if (-not $report.SoftwareReady) { $exitCode = 2 }
    }
    $report.PluginReview = Get-IDEPlugins $report.After.IDEA
    if (-not $report.EnvironmentPreserved) { $script:Failures.Add('Обнаружено изменение JAVA_HOME, GRADLE_HOME или PATH.'); $exitCode = 1 }
    if ($script:RebootRequired -and $report.EnvironmentPreserved -and $script:Failures.Count -eq 0) { $exitCode = 3010 }
} catch {
    if ($UsePublishedInstallers) { Write-Host "Tool preparation failed. $($_.Exception.Message)" }
    $script:Failures.Add($_.Exception.Message)
    $exitCode = 1
    if ($_.Exception.Message -like 'Conflict:*') { $exitCode = 2 }
    if ($report.Before) {
        try { $report.After = Get-Inventory -VerifyVersions:(!$inspectOnly) }
        catch { $script:Failures.Add($_.Exception.Message) }
        try { $report.EnvironmentAfter = Get-EnvironmentObservation }
        catch { $script:Failures.Add($_.Exception.Message) }
    }
} finally {
    foreach ($lock in $script:InstallerLocks) { $lock.Dispose() }
    if ($script:WorkingDirectory) {
        # The private working directory keeps logs; signed or pinned installer inputs are reusable upstream.
        foreach ($kind in $installOrder) {
            $stagedInstaller = Join-Path $script:WorkingDirectory $pins[$kind].File
            if (Test-Path -LiteralPath $stagedInstaller -PathType Leaf) {
                try { [IO.File]::Delete($stagedInstaller) }
                catch { Write-Warning "Не удалена временная копия установщика $stagedInstaller." }
            }
        }
    }
    if ($script:WorkingDirectory -and (Test-Path -LiteralPath $script:WorkingDirectory) -and
        @(Get-ChildItem -LiteralPath $script:WorkingDirectory -Force).Count -eq 0) {
        Remove-Item -LiteralPath $script:WorkingDirectory
        $report.WorkingDirectory = $null
    }
    $report.Changes = @($script:Changes.ToArray())
    $report.Errors = @($script:Failures.ToArray())
    $report.RebootRequired = $script:RebootRequired
    $report.ExitCode = $exitCode
    $json = $report | ConvertTo-Json -Depth 8
    if ($ReportPath) { $json | Set-Content -LiteralPath $ReportPath -Encoding UTF8 }
    if ($HumanOutput) { Write-Host "Software report saved to $ReportPath" }
    else { Write-Output $json }
}
exit $exitCode
