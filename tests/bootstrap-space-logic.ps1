# Переносимый тест. Подменены чтение томов Win32, проверка Windows ACL и размеры компонентов.
# Проверяются расчёт порогов, очистка файлов и квитанция диагностики с подменённым HTTP.
$ErrorActionPreference = 'Stop'
$script:cachedDownloadCaptures = @()
function Save-ExamLabCachedDownloads($Artifacts) { $script:cachedDownloadCaptures += @($Artifacts) }
Set-StrictMode -Version 2

$launcher = Join-Path $PSScriptRoot '../setup/Start-ExamLab.Native.ps1.in'
$source = [IO.File]::ReadAllText($launcher) -creplace '@[A-Z0-9_]+@', '0'
$parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$null, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
foreach ($table in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.HashtableAst] }, $true)) {
    foreach ($pair in $table.KeyValuePairs) {
        # Older PowerShell parsers lose the newline following a bare if with no else in a hash literal.
        if ($pair.Item2 -is [Management.Automation.Language.IfStatementAst] -and -not $pair.Item2.ElseClause) {
            throw "Несовместимый синтаксис Windows PowerShell возле ключа $($pair.Item1.Extent.Text)."
        }
    }
}
foreach ($name in 'Test-Artifact', 'New-SpaceNeed', 'Test-ReleaseSpace', 'Remove-CachedReleaseInstallers',
    'Invoke-ArtifactCacheCommit', 'Save-Artifact', 'Send-Diagnostics', 'Get-ExamLabPackageEvidence', 'Read-SeatEvidence',
    'Invoke-Bootstrap', 'Get-ExamLabSessionPlan', 'Get-ExamLabLoadedNonAdminProfiles', 'Select-ExamLabMaintenance') {
    $definition = $ast.EndBlock.Statements | Where-Object {
        $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name
    }
    if (-not $definition) { throw "Не найдена функция $name." }
    . ([ScriptBlock]::Create($definition.Extent.Text))
}

& {
    $start = $source.IndexOf('if (0) {')
    $end = $source.IndexOf('if ($action -eq ''Check'' -and [Console]::IsOutputRedirected)')
    $parseArguments = [ScriptBlock]::Create($source.Substring($start, $end - $start))
    $elevation = $ast.EndBlock.Statements | Where-Object { $_.Extent.Text.StartsWith('if (-not $admin -and') }
    $requireElevation = [ScriptBlock]::Create($elevation.Extent.Text)
    $previous = @{}
    foreach ($number in 1..5) {
        $name = "EXAMLAB_ARG$number"
        $previous[$name] = [Environment]::GetEnvironmentVariable($name)
    }
    $previous['EXAMLAB_NO_PAUSE'] = $env:EXAMLAB_NO_PAUSE
    try {
        $env:EXAMLAB_ARG1 = 'Apply'
        $env:EXAMLAB_ARG2 = '--quiet'
        $env:EXAMLAB_ARG3 = '--offline'
        $env:EXAMLAB_ARG4 = '--clean'
        $env:EXAMLAB_ARG5 = $null
        . $parseArguments
        if ($action -cne 'Apply' -or -not ($quiet -and $offline -and $clean)) {
            throw 'Apply --quiet должен сохранять явные параметры offline и clean.'
        }
        $admin = $false
        function Start-Process { throw 'Quiet запустил UAC.' }
        $refused = $false
        try { . $requireElevation }
        catch { $refused = $_.Exception.Message -like 'Quiet mode requires an already elevated*' }
        if (-not $refused) { throw 'Quiet должен отклонять запуск без повышения до UAC.' }

        $admin = $true
        $env:EXAMLAB_ARG4 = $null
        $env:EXAMLAB_NO_PAUSE = $null
        . $parseArguments
        $calls = [Collections.Generic.List[string]]::new()
        function Get-ScheduledTask { $calls.Add('Get-ScheduledTask') }
        $maintenance = (Get-Item Function:Select-ExamLabMaintenance).Definition.Replace('[Console]::IsInputRedirected', '$false')
        & ([ScriptBlock]::Create($maintenance))
        if ($calls.Count) { throw 'Quiet не должен открывать меню обслуживания.' }
    } finally {
        foreach ($name in $previous.Keys) { [Environment]::SetEnvironmentVariable($name, $previous[$name]) }
    }
}
'PASS: Apply --quiet сохраняет параметры и пропускает UAC и меню обслуживания.'

& {
    $report = 'test report'
    $offline = $false
    $clean = $true
    function Invoke-EarlyCheck {
        [pscustomobject]@{ Platform=[pscustomobject]@{PhysicalMemory=$memoryFixture} }
    }
    function Save-Artifact { throw 'Загрузка запущена до проверки ОЗУ.' }
    function Remove-CachedReleaseInstallers { throw 'Очистка запущена до проверки ОЗУ.' }
    foreach ($action in 'Check','Apply','Prefetch') {
        foreach ($status in 'Insufficient','Unknown') {
            $memoryFixture = [pscustomobject]@{ Status=$status; Detail='Требуется 8 ГиБ ОЗУ.' }
            $script:memoryBlocked = $false
            if ((Invoke-Bootstrap) -ne 2 -or -not $script:memoryBlocked) {
                throw "$action не завершился с кодом 2 при результате проверки ОЗУ $status."
            }
        }
    }
}
'PASS Check, Apply и Prefetch останавливаются до очистки и загрузки, если ОЗУ недостаточно или не подтверждена.'

$sessions = @(
    [pscustomobject]@{ Id=0; Account='NT AUTHORITY\SYSTEM' },
    [pscustomobject]@{ Id=1; Account='LAB\Admin' },
    [pscustomobject]@{ Id=2; Account='LAB\Student' },
    [pscustomobject]@{ Id=3; Account='lab\ADMIN' },
    [pscustomobject]@{ Id=4; Account='LAB\Test' }
)
$sessionPlan = Get-ExamLabSessionPlan $sessions 1 'LAB\Admin'
if ($sessionPlan.Error -or ($sessionPlan.Targets.Id -join ',') -ne '2,4') {
    throw 'План должен сохранять все сеансы текущей учётной записи, включая консоль.'
}
$sessionPlan = Get-ExamLabSessionPlan $sessions 2 'LAB\Admin'
if (-not $sessionPlan.Error -or $sessionPlan.Targets.Count) {
    throw 'Запуск через UAC из Student не должен завершать чужие сеансы.'
}
$sessionPlan = Get-ExamLabSessionPlan $sessions 0 'LAB\Admin'
if ($sessionPlan.Error -or ($sessionPlan.Targets.Id -join ',') -ne '2,4') {
    throw 'При удалённом запуске нужно сохранить сеансы текущей учётной записи.'
}
$accounts = @([pscustomobject]@{ Name='Student'; SID=[pscustomobject]@{ Value='student-sid' } })
$profiles = @(
    [pscustomobject]@{ Loaded=$true; Special=$true; SID='system-sid' },
    [pscustomobject]@{ Loaded=$true; Special=$false; SID='admin-sid' },
    [pscustomobject]@{ Loaded=$true; Special=$false; SID='student-sid' },
    [pscustomobject]@{ Loaded=$false; Special=$false; SID='other-sid' }
)
$loaded = @(Get-ExamLabLoadedNonAdminProfiles $profiles $accounts @('admin-sid'))
if ($loaded.Count -ne 1 -or $loaded[0].Name -ne 'Student') {
    throw 'Отчёт должен показывать имя только загруженного обычного профиля.'
}
'PASS Завершение сеансов: текущий пользователь защищён, запуск из чужого сеанса отклоняется.'

function Get-ReleaseVolume([string]$Path) {
    if (-not $script:fixtureVolumes.ContainsKey($Path)) { throw "Неожиданный путь тома $Path." }
    $script:fixtureVolumes[$Path]
}

function Get-InstallationSpaceNeeds {
    New-SpaceNeed $installation 'SetupFiles' 16MB
    New-SpaceNeed $installation 'WorkingEstimates' 8MB
}

function Read-InstallVolumeReport {
    $saved = Get-Content -LiteralPath (Join-Path $report 'release-plan.json') -Raw | ConvertFrom-Json
    $saved.SpaceChecks[-1].Volumes | Where-Object VolumeId -CEQ 'Install'
}

function Assert-ExamLabProtectedPath([string]$Path) {
    $item = Get-Item -LiteralPath $Path
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Неожиданный файл тестового кэша $Path."
    }
}

function New-TestPackage([string]$Name) {
    $path = Join-Path $cache $Name
    [IO.File]::WriteAllText($path, 'known')
    @{ Name=$Name; Bytes=(Get-Item -LiteralPath $path).Length; SHA256=(Get-FileHash -LiteralPath $path).Hash }
}

$temporary = Join-Path ([IO.Path]::GetTempPath()) ('exam-lab-bootstrap-space-' + [Guid]::NewGuid().ToString('N'))
$cache = Join-Path $temporary 'cache'
$report = Join-Path $temporary 'report'
$installation = Join-Path $temporary 'installed'
try {
    [void][IO.Directory]::CreateDirectory($cache)
    [void][IO.Directory]::CreateDirectory($report)
    $script:fixtureVolumes = @{}
    $script:fixtureVolumes[$cache] = [pscustomobject]@{ Id='Cache'; MountPath='D:\'; FreeBytes=8MB; Error=$null }
    $script:fixtureVolumes[$installation] = [pscustomobject]@{ Id='Install'; MountPath='C:\'; FreeBytes=2MB; Error=$null }
    $plan = [pscustomobject]@{ Report=[ordered]@{
        CacheGrowthUpperBoundBytes=4MB; KnownCacheGrowthBytes=4MB; SpaceChecks=@()
    } }

    $action = 'Prefetch'
    if (-not (Test-ReleaseSpace $plan $true 'Initial')) { throw 'Prefetch зависит от места на томе установки.' }
    $script:fixtureVolumes[$cache].FreeBytes = 1MB
    if (Test-ReleaseSpace $plan $true 'Initial') { throw 'Prefetch пропустил известную нехватку места в кэше.' }
    $script:fixtureVolumes[$cache].FreeBytes = 8MB

    $action = 'Apply'
    if (Test-ReleaseSpace $plan $true 'Initial') { throw 'Apply пропустил известную нехватку места на томе установки.' }
    $installVolume = Read-InstallVolumeReport
    if ($installVolume.Status -cne 'InsufficientSpace' -or $installVolume.RequiredBytesForAction -ne 16MB) {
        throw 'В отчёте Apply потеряна причина отказа.'
    }

    $action = 'Check'
    if (Test-ReleaseSpace $plan $true 'Initial') { throw 'Check пропустил известную нехватку места.' }
    $installVolume = Read-InstallVolumeReport
    if ($installVolume.Status -cne 'InsufficientSpace' -or $installVolume.AvailableBytes -ne 2MB -or
        $installVolume.RequiredBytesForAction -ne 16MB -or -not $installVolume.Reason) {
        throw 'В отчёте Check отсутствуют измерение и причина отказа.'
    }

    $action = 'Apply'
    $script:fixtureVolumes[$installation].FreeBytes = 20MB
    $result = @(Test-ReleaseSpace $plan $true 'Initial' 3>&1)
    $warnings = @($result | Where-Object { $_ -is [Management.Automation.WarningRecord] })
    if ($result[-1] -ne $true -or $warnings.Count -ne 1) {
        throw 'Apply должен продолжиться с предупреждением при оценочном риске.'
    }
    $installVolume = Read-InstallVolumeReport
    if ($installVolume.Status -cne 'EstimatedSpaceRisk' -or $installVolume.RequiredBytesForAction -ne 16MB -or
        $installVolume.EstimatedPeakBytes -ne 24MB -or -not $installVolume.Reason) {
        throw 'В отчёте Apply потеряна причина предупреждения об оценочном риске.'
    }

    $tools = @(New-TestPackage 'release.exe'; New-TestPackage 'renamed.exe'; New-TestPackage 'release.msi')
    [IO.File]::WriteAllText((Join-Path $cache 'renamed.exe'), 'wrong')
    [IO.File]::WriteAllText((Join-Path $cache 'foreign.exe'), 'known')
    Remove-CachedReleaseInstallers
    if (Test-Path -LiteralPath (Join-Path $cache 'release.exe')) { throw 'Закреплённый EXE остался в кэше.' }
    foreach ($name in 'renamed.exe', 'foreign.exe', 'release.msi') {
        if (-not (Test-Path -LiteralPath (Join-Path $cache $name) -PathType Leaf)) { throw "Очистка удалила $name." }
    }
    $cleanup = Get-Content -LiteralPath (Join-Path $report 'installer-cleanup.json') -Raw | ConvertFrom-Json
    if (($cleanup | Where-Object Name -CEQ 'renamed.exe').Status -cne 'Retained') {
        throw 'В отчёте очистки отсутствует сохранённый EXE с другим SHA-256.'
    }
    $programFiles = $temporary
    $legacy = Join-Path $programFiles 'ExamLabSetup-0123456789abcdef0123456789abcdef'
    $unrelated = Join-Path $programFiles 'ExamLabSetup-Other'
    [void][IO.Directory]::CreateDirectory($legacy)
    [void][IO.Directory]::CreateDirectory($unrelated)
    $oldPackage = Join-Path $legacy 'release.exe'
    $otherPackage = Join-Path $unrelated 'release.exe'
    $oldLog = Join-Path $legacy 'error.log'
    $partial = Join-Path $cache "release.exe.$($tools[0].SHA256).partial"
    foreach ($path in $oldPackage, $otherPackage, $oldLog, $partial) { [IO.File]::WriteAllText($path, 'known') }
    $probe = Read-SeatEvidence { Get-ExamLabPackageEvidence $oldPackage }
    if ($probe.Status -cne 'Observed' -or $probe.Value.State -cne 'Readable' -or
        $probe.Value.Bytes -ne 5 -or [IO.File]::ReadAllText($oldPackage) -cne 'known') {
        throw 'Check должен измерить пакет без его изменения.'
    }
    if ((Read-SeatEvidence { throw 'Проверка недоступна.' }).Status -cne 'Unavailable') {
        throw 'Недоступная проверка не должна пропадать из отчёта.'
    }
    Remove-CachedReleaseInstallers -Abandoned
    if (Test-Path -LiteralPath $oldPackage) { throw 'Проверенная копия EXE прежней установки осталась на диске.' }
    foreach ($path in $otherPackage, $oldLog, $partial) {
        if (-not (Test-Path -LiteralPath $path)) { throw "Автоматическая очистка удалила $path." }
    }
    Remove-CachedReleaseInstallers -Abandoned -IncludePartials
    if (Test-Path -LiteralPath $partial) { throw 'Явная очистка оставила прерванную загрузку.' }
    $gradle = New-TestPackage 'gradle-9.8.2-bin.zip'
    $small = New-TestPackage 'gradle-exam-cache.zip'
    $tools += @($gradle, $small)
    $gradlePartial = Join-Path $cache "$($gradle.Name).$($gradle.SHA256).partial"
    [IO.File]::WriteAllText($gradlePartial, 'partial download')
    Remove-CachedReleaseInstallers -IncludeMsiAndGradle -IncludePartials
    foreach ($path in (Join-Path $cache 'release.msi'), (Join-Path $cache $gradle.Name), $gradlePartial) {
        if (Test-Path -LiteralPath $path) { throw "После завершения Apply осталась загрузка $path." }
    }
    if (-not (Test-Path -LiteralPath (Join-Path $cache $small.Name))) { throw 'Удалён небольшой архив зависимостей.' }
    'PASS: раздельные тома, отказ при подтверждённой нехватке, оценочный риск и адресная очистка EXE.'
} finally { Remove-Item -LiteralPath $temporary -Recurse -Force }

& {
    Add-Type -TypeDefinition @'
using System.IO;
public static class ExamLabCacheCommitFixture
{
    public static int Calls, FailuresRemaining, ErrorCode;
    public static void BeforeCommit()
    {
        Calls++;
        if (FailuresRemaining > 0) {
            FailuresRemaining--;
            throw new IOException("Simulated cache commit failure", ErrorCode);
        }
    }
}
'@
    $realCommit = (Get-Command Invoke-ArtifactCacheCommit -CommandType Function).ScriptBlock
    function Invoke-ArtifactCacheCommit([scriptblock]$Operation) {
        & $realCommit { [ExamLabCacheCommitFixture]::BeforeCommit(); & $Operation }
    }
    $waits = [Collections.Generic.List[int]]::new()
    function Start-Sleep([int]$Milliseconds) { $waits.Add($Milliseconds) }
    function Get-SuppliedArtifact { throw 'Проверенная часть не должна загружаться заново.' }
    function Receive-Artifact { throw 'Проверенная часть не должна загружаться заново.' }
    $offline = $false
    $cache = Join-Path ([IO.Path]::GetTempPath()) ('exam-lab-cache-commit-' + [Guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($cache)
    try {
        $artifact = New-TestPackage 'release.exe'
        $target = Join-Path $cache $artifact.Name
        $partial = "$target.$($artifact.SHA256).partial"
        [IO.File]::Move($target, $partial)
        [ExamLabCacheCommitFixture]::ErrorCode = 0x80070020
        [ExamLabCacheCommitFixture]::FailuresRemaining = 2
        Save-Artifact $artifact
        if ([ExamLabCacheCommitFixture]::Calls -ne 3 -or ($waits -join ',') -cne '250,500' -or
            -not (Test-Artifact $target $artifact) -or [IO.File]::Exists($partial)) {
            throw 'Временная блокировка помешала переносу проверенного пакета.'
        }

        [IO.File]::Copy($target, $partial)
        [IO.File]::WriteAllText($target, 'wrong')
        foreach ($failure in @(
            @{ Code=0x80070021; ExpectedCalls=9; ExpectedWaits=8 },
            @{ Code=0x80070070; ExpectedCalls=1; ExpectedWaits=0 }
        )) {
            [ExamLabCacheCommitFixture]::Calls = 0
            [ExamLabCacheCommitFixture]::ErrorCode = $failure.Code
            [ExamLabCacheCommitFixture]::FailuresRemaining = 20
            $waits.Clear()
            $caught = $null
            try { Save-Artifact $artifact }
            catch [IO.IOException] { $caught = $_.Exception.GetBaseException() }
            if ($null -eq $caught -or $caught.HResult -ne $failure.Code -or
                [ExamLabCacheCommitFixture]::Calls -ne $failure.ExpectedCalls -or $waits.Count -ne $failure.ExpectedWaits -or
                ($waits | Measure-Object -Sum).Sum -gt 32000 -or
                -not (Test-Artifact $partial $artifact) -or [IO.File]::ReadAllText($target) -cne 'wrong') {
                throw 'Сбой переноса скрыл причину или повредил файлы кэша.'
            }
        }

        [ExamLabCacheCommitFixture]::FailuresRemaining = 0
        Save-Artifact $artifact
        if (-not (Test-Artifact $target $artifact) -or [IO.File]::Exists($partial)) {
            throw 'Повторный запуск не использовал сохранённую проверенную часть.'
        }
        'PASS: перенос в кэш переживает краткую блокировку, сохраняет пакет после отказа и не повторяет прочие ошибки.'
    } finally { Remove-Item -LiteralPath $cache -Recurse -Force }
}

& {
    $offline = $admin = $false
    $baseUrl = 'https://fixture.invalid/install'
    $receiver = 'diagnostics-fixture'
    $reportId = 'c0ffee1234567890c0ffee1234567890'
    $response = [pscustomobject]@{ StatusCode=201; Body=(@{reportId=$reportId} | ConvertTo-Json -Compress) }
    $response | Add-Member ScriptMethod GetResponseStream {
        [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($this.Body))
    }
    $response | Add-Member ScriptMethod Dispose { }
    $request = [pscustomobject]@{
        Method=$null; ContentType=$null; AllowWriteStreamBuffering=$true; ContentLength=0L
        ServicePoint=[pscustomobject]@{ Expect100Continue=$true }; Uploaded=$null; Response=$response
    }
    $request | Add-Member ScriptMethod GetRequestStream {
        $this.Uploaded = [IO.MemoryStream]::new()
        $this.Uploaded
    }
    $request | Add-Member ScriptMethod GetResponse { $this.Response }
    $transport = [pscustomobject]@{ Calls=0; CurrentRequest=$request }
    $transport | Add-Member ScriptMethod Request { $this.Calls++; $this.CurrentRequest }
    function Start-BootstrapTransport { }

    $directory = Join-Path ([IO.Path]::GetTempPath()) ('exam-lab-bootstrap-receipt-' + [Guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($directory)
    try {
        $inputFile = Join-Path $directory 'report.txt'
        $archive = Join-Path $directory 'diagnostics.zip'
        $receiptPath = Join-Path $directory 'upload-result.json'
        [IO.File]::WriteAllText($inputFile, 'Synthetic Check report')
        Compress-Archive -LiteralPath $inputFile -DestinationPath $archive
        [IO.File]::WriteAllText((Join-Path $directory 'delivery-target.txt'), $receiver)
        $archiveHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($archiveHash.StartsWith($reportId, [StringComparison]::Ordinal)) { throw 'Тесту нужен независимый номер архива.' }

        if ((Send-Diagnostics $directory) -cne $reportId) { throw 'Случайный номер из ответа 201 отклонён.' }
        $uploaded = [IO.MemoryStream]::new($request.Uploaded.ToArray())
        try { $uploadedHash = (Get-FileHash -InputStream $uploaded -Algorithm SHA256).Hash.ToLowerInvariant() }
        finally { $uploaded.Dispose() }
        $saved = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
        if ($uploadedHash -cne $archiveHash -or $saved.reportId -cne $reportId -or $saved.archiveSha256 -cne $archiveHash) {
            throw 'Локальная квитанция не связывает номер с SHA-256 фактически отправленного ZIP.'
        }
        if ((Send-Diagnostics $directory) -cne $reportId -or $transport.Calls -ne 1) { throw 'ZIP с совпадающим SHA-256 отправлен повторно.' }

        [IO.File]::WriteAllText($receiptPath, $response.Body)
        if ((Send-Diagnostics $directory) -cne $reportId -or $transport.Calls -ne 1) { throw 'Квитанция прежнего формата вызвала повторную отправку.' }

        $saved.archiveSha256 = '0' * 64
        [IO.File]::WriteAllText($receiptPath, ($saved | ConvertTo-Json -Compress))
        if ((Send-Diagnostics $directory) -cne $reportId -or $transport.Calls -ne 2) { throw 'Квитанция с неверным SHA-256 помешала отправить ZIP.' }
        $retried = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
        if ($retried.archiveSha256 -cne $archiveHash) { throw 'Повтор не сохранил правильный SHA-256.' }
        'PASS: случайный номер из ответа 201, SHA-256 отправленного ZIP и проверка повтора для обеих форм квитанции.'
    } finally { Remove-Item -LiteralPath $directory -Recurse -Force }
}

if (-not $script:cachedDownloadCaptures.Count) { throw 'Pinned download ownership was not captured.' }
