# Расчёт пикового места на томах перед загрузкой и установкой.
# Загружается в области видимости основной точки входа.

function Get-ReleaseVolume([string]$Path) {
    $directory = $Path
    while ($directory -and -not [IO.Directory]::Exists($directory)) {
        $directory = [IO.Path]::GetDirectoryName($directory)
    }
    try {
        if (-not $directory) { throw 'No existing destination directory is accessible.' }
        Initialize-BootstrapTypes
        $volume = [ExamLabBootstrapVolume]::Read($directory)
        [pscustomobject]@{ Id=$volume.Id; MountPath=$volume.MountPath; FreeBytes=$volume.FreeBytes; Error=$null }
    } catch {
        $root = [IO.Path]::GetPathRoot($Path)
        [pscustomobject]@{ Id="Unknown:$root"; MountPath=$root; FreeBytes=$null; Error=$_.Exception.Message }
    }
}

function New-SpaceNeed([string]$Path, [string]$Kind, [long]$Bytes) {
    [pscustomobject]@{ Path=$Path; Kind=$Kind; Bytes=$Bytes }
}

function Get-InstallationSpaceNeeds($ReleasePlan, [bool]$RuntimeReady, $Warnings) {
    $windows = [Environment]::GetFolderPath('Windows')
    $programData = [Environment]::GetFolderPath('CommonApplicationData')
    $stage = $programFiles
    $software = $ReleasePlan.Software
    $downloaded = $ReleasePlan.Artifacts
    $names = 'LGPO.zip', 'PolicyFileEditor-3.0.1.zip', 'gradle-9.8.2-bin.zip', 'gradle-exam-cache.zip',
        'wazuh-agent-4.14.10-1.msi'
    $required = @{}
    foreach ($name in $names) { $required[$name] = $downloaded | Where-Object Name -ceq $name }

    New-SpaceNeed $stage 'SetupFiles' ($installer.Bytes + $bundle.ExpandedBytes)
    foreach ($name in 'LGPO.zip', 'PolicyFileEditor-3.0.1.zip') {
        $artifact = $required[$name]
        if ($artifact.ContainsKey('ExpandedBytes') -and $null -ne $artifact.ExpandedBytes) {
            New-SpaceNeed $stage 'SetupFiles' $artifact.ExpandedBytes
        } else { $Warnings.Add("Expanded archive size is unknown for $name.") }
    }

    foreach ($package in $software.Packages) {
        $artifact = $downloaded | Where-Object Name -ceq $package.File
        New-SpaceNeed $stage 'InstallerCopies' $artifact.Bytes
    }
    if ($software.PSObject.Properties['Size'] -and $software.Size) {
        foreach ($component in $software.Size.Components) {
            if ($component.Operation -eq 'Keep') { continue }
            $destination = $component.Destination
            if ($null -eq $component.AdditionalInstalledBytes -or -not $destination) {
                $Warnings.Add("Installed growth is unknown for $($component.Name).")
                continue
            }
            $payload = $software.Packages | Where-Object Name -ceq $component.Name
            $publishedPayload = if ($payload) { $downloaded | Where-Object Name -ceq $payload.File }
            if ($component.Name -eq 'Gradle' -and $publishedPayload -and $publishedPayload.ContainsKey('ExpandedBytes') -and
                $null -ne $publishedPayload.ExpandedBytes) {
                New-SpaceNeed $destination 'InstalledAssets' $publishedPayload.ExpandedBytes
                New-SpaceNeed $destination 'InstalledEstimates' ([Math]::Max(0L,
                    [long]$component.AdditionalInstalledBytes - [long]$publishedPayload.ExpandedBytes))
            } else { New-SpaceNeed $destination 'InstalledEstimates' $component.AdditionalInstalledBytes }
            if ($null -eq $component.StagingBytes) { $Warnings.Add("Installer working space is unknown for $($component.Name).") }
            else {
                $scratch = [Math]::Max(0L, [long]$component.StagingBytes - [long]$component.PayloadBytes)
                $scratchPath = $component.StagingDestination
                if ($payload -and $payload.File -like '*.msi') {
                    $scratchPath = $windows
                    New-SpaceNeed $windows 'InstalledEstimates' $publishedPayload.Bytes
                } elseif ($payload -and $payload.File -like '*.exe' -and $env:TEMP) { $scratchPath = $env:TEMP }
                if ($scratchPath) { New-SpaceNeed $scratchPath 'WorkingEstimates' $scratch }
                elseif ($scratch) { $Warnings.Add("Installer working volume is unknown for $($component.Name).") }
            }
        }
    } else { $Warnings.Add('Application installation sizes are unavailable.') }

    $sharedGradle = Join-Path $programFiles 'ExamLabGradleCache'
    $gradleCache = $required['gradle-exam-cache.zip']
    if (-not ((Test-Path -LiteralPath (Join-Path $sharedGradle '.exam-lab-cache') -PathType Leaf -ErrorAction SilentlyContinue) -and
        (Test-Path -LiteralPath (Join-Path $sharedGradle 'modules-2') -PathType Container -ErrorAction SilentlyContinue))) {
        if ($gradleCache.ContainsKey('ExpandedBytes') -and $null -ne $gradleCache.ExpandedBytes) {
            New-SpaceNeed $sharedGradle 'InstalledAssets' $gradleCache.ExpandedBytes
        } else { $Warnings.Add('Expanded Gradle dependency cache size is unknown.') }
    }
    $gradleLauncher = $required['gradle-9.8.2-bin.zip']
    $ideaRoot = Join-Path $programFiles 'ExamLabIdea'
    if (-not (Test-Artifact (Join-Path $ideaRoot $gradleLauncher.Name) $gradleLauncher)) {
        New-SpaceNeed $ideaRoot 'InstalledAssets' $gradleLauncher.Bytes
    }

    if (-not $RuntimeReady) {
        New-SpaceNeed (Split-Path -Parent $pwsh) 'InstalledEstimates' ([Math]::Max(256MB, 2L * $runtime.Bytes))
        New-SpaceNeed $windows 'InstalledEstimates' $runtime.Bytes
        New-SpaceNeed $windows 'WorkingEstimates' ([Math]::Max(128MB, $runtime.Bytes))
    }
    if (-not (Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue)) {
        $wazuh = $required['wazuh-agent-4.14.10-1.msi']
        New-SpaceNeed (Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'ossec-agent') 'InstalledEstimates' `
            ([Math]::Max(100MB, 2L * $wazuh.Bytes))
        New-SpaceNeed $windows 'InstalledEstimates' $wazuh.Bytes
        New-SpaceNeed $windows 'WorkingEstimates' ([Math]::Max(64MB, $wazuh.Bytes))
    }
    # The bundle and policy archives provide a conservative bound for stamps, code and side-by-side file updates.
    $examLabCodeBytes = [long]$bundle.ExpandedBytes
    foreach ($name in 'LGPO.zip', 'PolicyFileEditor-3.0.1.zip') {
        if ($required[$name].ContainsKey('ExpandedBytes')) { $examLabCodeBytes += [long]$required[$name].ExpandedBytes }
    }
    if (Test-Path -LiteralPath (Join-Path $programFiles 'ExamLab') -PathType Container -ErrorAction SilentlyContinue) {
        New-SpaceNeed $programFiles 'WorkingEstimates' $examLabCodeBytes
    } else { New-SpaceNeed $programFiles 'InstalledEstimates' $examLabCodeBytes }
    New-SpaceNeed $programData 'WorkingEstimates' 16MB
    New-SpaceNeed $programFiles 'WorkingEstimates' 32MB
}

function Test-ReleaseSpace($ReleasePlan, [bool]$RuntimeReady, [string]$Phase) {
    $warnings = [Collections.Generic.List[string]]::new()
    $cacheBytes = if ($Phase -eq 'Initial') { $ReleasePlan.Report.CacheGrowthUpperBoundBytes } else { 0L }
    $trustedCacheBytes = if ($Phase -eq 'Initial') { $ReleasePlan.Report.KnownCacheGrowthBytes } else { 0L }
    $needs = @(New-SpaceNeed $cache 'Cache' $cacheBytes)
    $needs += @(Get-InstallationSpaceNeeds $ReleasePlan $RuntimeReady $warnings)
    $volumes = @{}
    $resolvedPaths = @{}
    foreach ($need in $needs) {
        if (-not $resolvedPaths.ContainsKey($need.Path)) { $resolvedPaths[$need.Path] = Get-ReleaseVolume $need.Path }
        $volume = $resolvedPaths[$need.Path]
        if (-not $volumes.ContainsKey($volume.Id)) {
            $volumes[$volume.Id] = [ordered]@{
                Id=$volume.Id; MountPath=$volume.MountPath; FreeBytes=$volume.FreeBytes; Error=$volume.Error
                Cache=0L; SetupFiles=0L; InstallerCopies=0L; InstalledAssets=0L; InstalledEstimates=0L; WorkingEstimates=0L
            }
        }
        $row = $volumes[$volume.Id]
        if ($null -ne $volume.FreeBytes -and $volume.FreeBytes -lt $row.FreeBytes) { $row.FreeBytes = $volume.FreeBytes }
        $row[$need.Kind] += $need.Bytes
    }
    $cacheVolumeId = $resolvedPaths[$cache].Id
    $rows = foreach ($row in $volumes.Values | Sort-Object MountPath) {
        # The setup files stay present while installers run. Installer copies and the later Gradle assets need not coexist.
        $minimumCache = if ($row.Id -eq $cacheVolumeId) { $trustedCacheBytes } else { 0L }
        $minimum = $minimumCache + $row.SetupFiles + [Math]::Max($row.InstallerCopies, $row.InstalledAssets)
        $estimatedGrowth = $row.InstalledAssets + $row.InstalledEstimates
        $estimatedPeak = $row.Cache + $row.SetupFiles + $row.InstallerCopies + $estimatedGrowth + $row.WorkingEstimates
        $blockingThreshold = if ($action -eq 'Prefetch') { $minimumCache } else { $minimum }
        $status = 'Available'
        $reason = $null
        if ($null -eq $row.FreeBytes) { $status = 'Unknown'; $reason = $row.Error }
        elseif ($row.FreeBytes -lt $blockingThreshold) {
            $status = 'InsufficientSpace'
            $reason = "Free space is below the known requirement of $blockingThreshold bytes."
        } elseif ($row.FreeBytes -lt $estimatedPeak) {
            $status = 'EstimatedSpaceRisk'
            $reason = 'Available space is below the estimated installation peak.'
        }
        [pscustomobject]@{
            VolumeId=$row.Id; MountPath=$row.MountPath; AvailableBytes=$row.FreeBytes; Status=$status; Reason=$reason
            CacheGrowthBytes=$row.Cache; SetupStagingBytes=$row.SetupFiles; InstallerCopiesBytes=$row.InstallerCopies
            AdditionalInstalledBytes=$estimatedGrowth; OtherWorkingBytes=$row.WorkingEstimates
            KnownInstallationPeakBytes=$minimum; RequiredBytesForAction=$blockingThreshold; EstimatedPeakBytes=$estimatedPeak
        }
    }
    $installedGrowth = [long]0
    foreach ($row in $rows) { $installedGrowth += $row.AdditionalInstalledBytes }
    $measurement = [pscustomobject]@{
        Phase=$Phase; TimeUtc=[DateTime]::UtcNow; EstimatedAdditionalInstalledBytes=$installedGrowth
        Volumes=@($rows); Warnings=$warnings.ToArray()
    }
    $ReleasePlan.Report.SpaceChecks += $measurement
    $ReleasePlan.Report | ConvertTo-Json -Depth 9 |
        Set-Content -LiteralPath (Join-Path $report 'release-plan.json') -Encoding UTF8
    Write-Host "Disk space ($Phase). Estimated additional installed bytes: $installedGrowth."
    $rows | Format-Table @{Label='Volume';Expression={$_.MountPath}}, @{Label='Free bytes';Expression={$_.AvailableBytes}},
        @{Label='Cache bytes';Expression={$_.CacheGrowthBytes}}, @{Label='Install bytes';Expression={$_.AdditionalInstalledBytes}},
        @{Label='Peak estimate';Expression={$_.EstimatedPeakBytes}}, Status -AutoSize | Out-Host
    foreach ($row in $rows) {
        if ($row.Reason) { Write-Warning "$($row.MountPath) $($row.Reason)" }
    }
    foreach ($warning in $warnings) { Write-Warning $warning }
    return (-not @($rows | Where-Object Status -eq 'InsufficientSpace').Count)
}
