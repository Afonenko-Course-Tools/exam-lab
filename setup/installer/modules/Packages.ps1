# Закреплённый комплект, запуск установки и Gradle-кэш.
# Загружается в области видимости основной точки входа.

function Invoke-Setup([string]$Name, [string[]]$Arguments, [ref]$RestartRequired, [switch]$WindowsPowerShell) {
    $step = [IO.Path]::GetFileNameWithoutExtension($Name)
    $log = Join-Path $diagnosticReport "$step.log"
    Add-InstallPhase $step
    $PSNativeCommandUseErrorActionPreference = $false
    $engine = if ($WindowsPowerShell) {
        Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
    } else { $examLabPowerShell }
    try {
        $env:EXAMLAB_DIAGNOSTICS_DIR = $diagnosticReport
        & $engine -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $setup $Name) @Arguments 2>&1 |
            ForEach-Object { [string]$_ } | Tee-Object -FilePath $log | Out-Host
        $code = $LASTEXITCODE
    } finally { $env:EXAMLAB_DIAGNOSTICS_DIR = $diagnosticDirectory }
    if ($code -eq 3010) {
        if ($null -eq $RestartRequired) { throw 'Restart Windows and run the same installation command again.' }
        $RestartRequired.Value = $true
        return
    }
    if ($code -ne 0) { throw "$Name failed with exit code $code. See $log." }
}

function Get-PublishedTool([string]$Name) {
    if (-not $toolHashes.ContainsKey($Name)) { throw "Missing SHA-256 for $Name." }
    $path = Join-Path $published $Name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Missing package $Name. Run Prefetch with the verified Start-ExamLab.cmd."
    }
    Assert-ExamLabProtectedPath $path
    Assert-Sha256 $path $toolHashes[$Name]
    return $path
}

function New-SetupDirectory([string]$Path, [switch]$ReadOnlyForUsers) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($value in 'S-1-5-18', 'S-1-5-32-544') {
        $sid = [Security.Principal.SecurityIdentifier]::new($value)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    }
    if ($ReadOnlyForUsers) {
        foreach ($value in 'S-1-5-32-545', 'S-1-5-32-546') {
            $sid = [Security.Principal.SecurityIdentifier]::new($value)
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $sid, 'ReadAndExecute', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
        }
    }
    [void][IO.FileSystemAclExtensions]::CreateDirectory($acl, $Path)
}

function Install-PilotGradleCache {
    $target = Join-Path $programFiles 'ExamLabGradleCache'
    if (Test-Path -LiteralPath $target) {
        Assert-ExamLabProtectedPath $target -Readable
        $marker = Join-Path $target '.exam-lab-cache'
        if ((Get-Item -LiteralPath $target -Force).Attributes -band [IO.FileAttributes]::ReparsePoint -or
            -not (Test-Path -LiteralPath $marker -PathType Leaf) -or
            -not (Test-Path -LiteralPath (Join-Path $target 'modules-2') -PathType Container)) {
            throw 'An existing ExamLabGradleCache requires administrator review.'
        }
    } else {
        $archive = Get-PublishedTool 'gradle-exam-cache.zip'
        $unpacked = Join-Path $stage 'gradle-cache'
        New-SetupDirectory $unpacked -ReadOnlyForUsers
        Expand-Archive -LiteralPath $archive -DestinationPath $unpacked
        $entries = @(Get-ChildItem -LiteralPath $unpacked -Force)
        if ($entries.Count -ne 1 -or $entries[0].Name -cne 'modules-2' -or -not $entries[0].PSIsContainer) {
            throw 'The Gradle dependency cache must contain one modules-2 directory.'
        }
        New-Item -ItemType File -Path (Join-Path $unpacked '.exam-lab-cache') | Out-Null
        [IO.Directory]::Move($unpacked, $target)
    }
    Write-Host "Gradle shared dependency cache: $target"
}

function Assert-Sha256([string]$Path, [string]$Expected) {
    if ($Expected -notmatch '^[a-fA-F0-9]{64}$' -or
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Expected) {
        throw "SHA-256 does not match: $([IO.Path]::GetFileName($Path))."
    }
}

function Get-CachedBundle {
    # Корень извлечён из проверенного ZIP до загрузки установочных библиотек.
    if (-not $examLabPackageRoot -or -not (Test-Path -LiteralPath $examLabPackageRoot -PathType Container)) {
        throw 'Start ExamLab through the verified release entry point.'
    }
    return $examLabPackageRoot
}
