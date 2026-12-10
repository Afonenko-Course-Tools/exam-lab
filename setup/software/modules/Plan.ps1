# План действий, конфликтов и потребности в дисковом пространстве.
# Загружается в области видимости основной точки входа.

function Get-IdeaReplacement($Inventory, [string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:[\\/]') { throw 'Conflict: замена IDEA требует полный локальный путь.' }
    $target = ConvertTo-ToolRoot $Path IDEA
    $candidate = @($Inventory.IDEA.Candidates | Where-Object Path -ieq $target)
    if ($candidate.Count -and $candidate[0].Compatible -and $candidate[0].Version -eq $pins.IDEA.Version) { return }
    $launcher = Join-Path $target 'bin\idea64.exe'
    $uninstaller = Join-Path $target 'bin\uninstall.exe'
    $matches = @(Get-UninstallEntries | Where-Object {
        $_.Name -match '^IntelliJ IDEA' -and (Get-IdeaRegisteredExecutable $_) -ieq $uninstaller
    })
    if (-not $matches.Count -and -not (Test-Path -LiteralPath $launcher) -and -not (Test-Path -LiteralPath $uninstaller)) { return }
    if ($candidate.Count -ne 1 -or -not $candidate[0].Version -or
        -not (Test-Path -LiteralPath $launcher -PathType Leaf) -or -not (Test-TrustedExecutable $launcher) -or
        -not (Test-TrustedExecutable (Join-Path $target 'product-info.json'))) {
        throw "Conflict: не подтверждён установленный экземпляр IntelliJ IDEA в $target."
    }
    if ($matches.Count -ne 1 -or -not $matches[0].Machine -or $matches[0].Publisher -notmatch 'JetBrains' -or
        ($matches[0].Location -and (ConvertTo-ToolRoot $matches[0].Location IDEA) -ine $target) -or
        -not (Test-Path -LiteralPath $uninstaller -PathType Leaf) -or -not (Test-TrustedExecutable $uninstaller)) {
        throw "Conflict: для $target нужна единственная машинная запись со штатным защищённым bin\uninstall.exe."
    }
    if ($ResolveIdeaConflict -and -not $ReplaceIdeaPath) {
        $signature = Get-AuthenticodeSignature -LiteralPath $uninstaller
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'JetBrains') {
            throw "Conflict: не подтверждена подпись JetBrains штатного деинсталлятора в $target."
        }
    }
    $environment = Get-EnvironmentObservation
    $registeredPaths = @($environment.MachinePath -split ';') + @($environment.UserPath -split ';')
    foreach ($entryPath in @($registeredPaths | Where-Object { $_ })) {
        $expanded = [Environment]::ExpandEnvironmentVariables($entryPath.Trim().Trim('"')).TrimEnd('\', '/')
        if ($expanded -ieq $target -or $expanded.StartsWith("$target\", [StringComparison]::OrdinalIgnoreCase)) {
            throw "Conflict: $target используется в PATH. Замену с сохранением прежнего PATH должен выполнить администратор."
        }
    }
    foreach ($process in @(Get-Process -Name idea64,idea -ErrorAction SilentlyContinue)) {
        if (-not $process.Path -or $process.Path.StartsWith("$target\", [StringComparison]::OrdinalIgnoreCase)) {
            throw "Conflict: закройте экземпляр IDEA в $target перед заменой."
        }
    }
    [pscustomobject]@{ Path=$target; Version=$candidate[0].Version; RegistryPath=$matches[0].RegistryPath;
        Build=$candidate[0].Probe; RegisteredVersion=$matches[0].Version;
        Uninstaller=$uninstaller; SHA256=(Get-FileHash -LiteralPath $uninstaller -Algorithm SHA256).Hash }
}

function Get-SoftwarePlan($Inventory) {
    $destinations = @{ IDEA="$env:ProgramFiles\JetBrains\IntelliJ IDEA Community Edition 2025.2.6.4";
        JDK=(Get-JdkDestination); Git="$env:ProgramFiles\Git"; Gradle=(Get-GradleDestination); WinDirStat="$env:ProgramFiles\WinDirStat" }
    $actions = [Collections.Generic.List[object]]::new()
    $packages = [Collections.Generic.List[object]]::new()
    $componentSizes = [Collections.Generic.List[object]]::new()
    $blockers = [Collections.Generic.List[string]]::new()
    $replacement = $null
    if ($ReplaceIdeaPath) {
        try {
            if ($IdeaPath) { throw 'Conflict: -IdeaPath и -ReplaceIdeaPath задают несовместимые действия.' }
            $replacement = Get-IdeaReplacement $Inventory $ReplaceIdeaPath
        } catch { $blockers.Add($_.Exception.Message) }
    } elseif ($ResolveIdeaConflict -and -not ($IdeaPath -or $InstallAlongside) -and $Inventory.IDEA.State -eq 'Conflict') {
        $conflicts = @($Inventory.IDEA.Candidates | Where-Object { -not $_.Compatible -and $_.Version })
        if ($conflicts.Count -eq 1) {
            try { $replacement = Get-IdeaReplacement $Inventory $conflicts[0].Path }
            catch { $blockers.Add($_.Exception.Message) }
        }
    }
    foreach ($name in $installOrder) {
        $pin = $pins[$name]
        $tool = $Inventory.$name
        $selected = $tool.Selected
        $remove = $null
        $replaceIdea = $name -eq 'IDEA' -and ($ReplaceIdeaPath -or $replacement) -and -not $blockers.Count
        if ($replaceIdea) {
            $remove = $replacement
            $selected = $tool.Candidates | Where-Object { $_.Compatible -and $_.Version -eq $pins.IDEA.Version -and
                (-not $remove -or $_.Path -ine $remove.Path) } | Select-Object -First 1
        }
        $operation = 'Keep'
        if ($remove) { $operation = 'Replace' }
        $destination = $null
        $payloadBytes = 0L
        $additionalInstalledBytes = 0L
        $stagingBytes = 0L
        if (-not $selected) {
            $alongside = -not $tool.ExplicitPath -and ($name -eq 'JDK' -or ($InstallAlongside -and $name -in @('IDEA','Gradle')))
            $existingTemurin25 = $name -eq 'JDK' -and @($tool.Registered | Where-Object {
                $_.Name -match 'Temurin' -and ($_.Version -match '^25(?:\.|$)' -or $_.Name -match '\b25(?:\.|\s|$)')
            }).Count -gt 0
            $destination = $destinations[$name]
            if ($name -eq 'Edge') { $destination = Get-EdgeDestination }
            $reason = $null
            if ($existingTemurin25) {
                $reason = 'Непригодный Temurin 25 уже зарегистрирован. Второй MSI этой версии может изменить прежний JDK.'
            } elseif ($name -eq 'WinDirStat' -and $tool.State -eq 'Conflict') {
                $reason = 'Обнаружена машинная установка WinDirStat, пригодность которой не подтверждена. Проверьте её перед установкой.'
            } elseif ($tool.State -eq 'Conflict' -and -not ($alongside -or $replaceIdea)) {
                $reason = "Выберите подходящий каталог через -${name}Path. IDEA и Gradle можно установить рядом с -InstallAlongside."
            } elseif ($name -ne 'Edge' -and (Test-Path -LiteralPath $destination) -and (-not $remove -or $remove.Path -ine $destination)) {
                $reason = "Занят каталог назначения $destination."
            }
            if ($reason) {
                $operation = 'Block'
                $blockers.Add("${name}: $reason")
            } else {
                if (-not $remove) { $operation = 'Install' }
                $payloadBytes = [long]$pin.PayloadBytes
                $additionalInstalledBytes = [long]$pin.InstalledBytes
                $stagingBytes = $payloadBytes + [long]$pin.ScratchBytes
                $packages.Add([pscustomobject]@{ Name=$name; File=$pin.File; SHA256=$pin.Hash; Uri=$pin.Uri;
                    Destination=$destination; PayloadBytes=$payloadBytes })
            }
        }
        # Windows PowerShell 5.1 can serialize an empty pipeline as {} instead of null.
        $existingPath = $null
        $existingVersion = $null
        if ($selected) {
            $existingPath = $selected.Path
            $existingVersion = $selected.Version
        }
        $actions.Add([pscustomobject]@{ Name=$name; Operation=$operation;
            ExistingPath=$existingPath; ExistingVersion=$existingVersion;
            Destination=$destination; Replacement=$remove })
        $footprint = [long]$pin.InstalledBytes
        $basis = 'PinnedReleaseEstimate'
        if ($operation -eq 'Block') {
            $footprint = $null
            $basis = 'Unavailable'
        } elseif ($selected -and $existingVersion -ne $pin.Version) {
            $basis = 'CompatibleVersionEstimate'
        }
        $componentSizes.Add([pscustomobject]@{ Name=$name; Operation=$operation;
            Destination=$(if ($destination) { $destination } else { $existingPath });
            PayloadBytes=$payloadBytes; AdditionalInstalledBytes=$additionalInstalledBytes;
            EstimatedInstalledFootprintBytes=$footprint; InstalledSizeBasis=$basis;
            StagingBytes=$stagingBytes; StagingDestination=$env:ProgramFiles })
    }
    $size = [pscustomobject]@{
        KnownPayloadBytes=[long](($componentSizes | Measure-Object -Property PayloadBytes -Sum).Sum);
        EstimatedAdditionalInstalledBytes=[long](($componentSizes | Measure-Object -Property AdditionalInstalledBytes -Sum).Sum);
        EstimatedInstalledFootprintBytes=[long](($componentSizes | Measure-Object -Property EstimatedInstalledFootprintBytes -Sum).Sum);
        EstimatedStagingBytes=[long](($componentSizes | Measure-Object -Property StagingBytes -Sum).Sum);
        Complete=($blockers.Count -eq 0); Components=$componentSizes.ToArray()
    }
    [pscustomobject]@{ Actions=$actions.ToArray(); Packages=$packages.ToArray(); Blockers=$blockers.ToArray(); Size=$size }
}

function Get-SoftwareDiskSpace($Size) {
    $volume = [IO.Path]::GetPathRoot([Environment]::GetFolderPath('ProgramFiles'))
    $estimatedPeak = $Size.EstimatedAdditionalInstalledBytes + $Size.EstimatedStagingBytes
    $observation = [ordered]@{ Volume=$volume; AvailableBytes=$null; RequiredPackageStagingBytes=$Size.KnownPayloadBytes;
        EstimatedPeakAdditionalBytes=$estimatedPeak; Status='Unknown'; Detail=$null }
    try { $observation.AvailableBytes = [IO.DriveInfo]::new($volume).AvailableFreeSpace }
    catch { $observation.Detail = $_.Exception.Message; return [pscustomobject]$observation }
    $observation.Status = if ($observation.AvailableBytes -lt $Size.KnownPayloadBytes) { 'InsufficientForStagedPackages' }
        elseif ($observation.AvailableBytes -lt $estimatedPeak) { 'BelowEstimatedPeak' }
        else { 'SufficientForEstimate' }
    [pscustomobject]$observation
}

function Confirm-SoftwareDiskSpace($Space, [switch]$Apply) {
    if ($Space.Status -eq 'InsufficientForStagedPackages') {
        $message = "На $($Space.Volume) свободно $($Space.AvailableBytes) байт, для временных копий пакетов нужно $($Space.RequiredPackageStagingBytes) байт."
        if ($Apply) { throw "Conflict: $message" }
        Write-Warning $message
    } elseif ($Space.Status -eq 'BelowEstimatedPeak') {
        Write-Warning "На $($Space.Volume) свободно $($Space.AvailableBytes) байт при расчётном пике установки $($Space.EstimatedPeakAdditionalBytes) байт."
    }
}
