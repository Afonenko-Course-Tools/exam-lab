# Проверка PowerShell, выбор обслуживания и запуск проверенного установщика.
# Загружается в области видимости основной точки входа.

function Test-PowerShellRuntime {
    if (-not (Test-Path -LiteralPath $pwsh -PathType Leaf)) { return $false }
    if ($admin) {
        Assert-ExamLabProtectedPath ([IO.Path]::GetDirectoryName($pwsh)) -Readable
        Assert-ExamLabProtectedPath $pwsh -Readable
    }
    $probe = 'if ($PSVersionTable.PSVersion.Major -ne 7 -or $PSVersionTable.PSVersion -lt [semver]"' +
        $minimumPowerShellVersion + '" -or $PSVersionTable.PSVersion.PreReleaseLabel -or -not [Environment]::Is64BitProcess) { exit 1 }'
    & $pwsh -NoLogo -NoProfile -NonInteractive -Command $probe | Out-Host
    return $LASTEXITCODE -eq 0
}

function Test-PowerShellRuntimeMetadata {
    if (-not (Test-Path -LiteralPath $pwsh -PathType Leaf)) { return $false }
    try {
        $productVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo($pwsh).ProductVersion
        if ($productVersion -notmatch '\A(7\.\d+\.\d+)(?:\z|[+ ])' -or
            [version]$Matches[1] -lt [version]$minimumPowerShellVersion) { return $false }
        $stream = [IO.File]::OpenRead($pwsh)
        try {
            $reader = [IO.BinaryReader]::new($stream)
            if ($reader.ReadUInt16() -ne 0x5A4D) { return $false }
            $stream.Position = 0x3C
            $header = $reader.ReadUInt32()
            if ($header -lt 0x40 -or $header -gt $stream.Length - 6) { return $false }
            $stream.Position = $header
            return $reader.ReadUInt32() -eq 0x4550 -and $reader.ReadUInt16() -eq 0x8664
        } finally { $stream.Dispose() }
    } catch { return $false }
}

function Select-ExamLabMaintenance {
    if ($checkOnly -or $quiet -or -not $admin -or $clean -or $action -notin 'Check', 'Apply' -or
        $env:EXAMLAB_NO_PAUSE -or [Console]::IsInputRedirected) { return }
    $taskNames = @('ExamLab-Local-prepare', 'ExamLab-Local-check', 'ExamLab-Local-exam',
        'ExamLab-Local-normal', 'ExamLab-Controller-Poll')
    try {
        $existing = @(Get-ScheduledTask -TaskPath '\' | Where-Object TaskName -In $taskNames)
        if (-not $existing.Count) { return }
        $stamp = Join-Path $reports 'install-final.json'
        if (Test-Path -LiteralPath $stamp) {
            Assert-ExamLabProtectedPath $stamp
            $completion = [IO.File]::ReadAllText($stamp) | ConvertFrom-Json
            if ($completion.PSObject.Properties['version'] -and $completion.version -ceq $release) { return }
        }
    } catch {
        Write-Warning "Could not check for obsolete ExamLab tasks: $_"
        return
    }
    Write-Host 'Обнаружены задачи прежней или незавершённой установки ExamLab.'
    Write-Host '1. Очистить подтверждённые остатки и запустить установку.'
    Write-Host '2. Очистить подтверждённые остатки и запустить Check.'
    Write-Host 'Enter. Продолжить выбранную операцию как обычно.'
    $choice = [Console]::ReadLine()
    if ($choice -in '1', '2') {
        $script:clean = $true
        $script:action = if ($choice -eq '1') { 'Apply' } else { 'Check' }
    }
}

function Invoke-VerifiedInstallerEntry([string]$EntryAction) {
    $entry = Join-Path $cache $installer.Name
    Assert-ExamLabProtectedPath $entry
    $localEntry = Join-Path $work 'Install-ExamLab.ps1'
    [IO.File]::Copy($entry, $localEntry)
    if (-not (Test-Artifact $localEntry $installer)) { throw 'The cached installer failed SHA-256 verification.' }
    $arguments = @('-Action', $EntryAction)
    if ($offline) { $arguments += '-Offline' }
    if ($clean -and $EntryAction -eq 'Apply') { $arguments += '-Clean' }
    $ErrorActionPreference = 'Continue'
    $modulePath = $env:PSModulePath
    $diagnosticDirectory = $env:EXAMLAB_DIAGNOSTICS_DIR
    try {
        $env:EXAMLAB_DIAGNOSTICS_DIR = $work
        $env:PSModulePath = (Join-Path ([IO.Path]::GetDirectoryName($pwsh)) 'Modules') + ';' + (Join-Path $PSHOME 'Modules')
        & $pwsh -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $localEntry @arguments 2>&1 |
            ForEach-Object { [string]$_ } | Tee-Object -FilePath (Join-Path $report 'powershell-console.log') | Out-Host
        return $LASTEXITCODE
    } finally {
        $env:PSModulePath = $modulePath
        $env:EXAMLAB_DIAGNOSTICS_DIR = $diagnosticDirectory
    }
}
