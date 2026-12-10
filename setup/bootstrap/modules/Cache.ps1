# План выпуска и адресная очистка закреплённого кэша.
# Загружается в области видимости основной точки входа.

# Ранний bootstrap работает до загрузки полного Maintenance Core.
function Write-ExamLabBootstrapPrivateJson([string]$Path, $Value) {
    Assert-ExamLabProtectedPath (Split-Path -Parent $Path)
    if (Test-Path -LiteralPath $Path) { Assert-ExamLabProtectedPath $Path }
    $temporary=$Path+'.'+[Guid]::NewGuid().ToString('N')+'.tmp'
    try {
        $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Value -Depth 8 -Compress))
        $stream=[IO.File]::Open($temporary,'CreateNew','Write','None')
        try {$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)} finally {$stream.Dispose()}
        Assert-ExamLabProtectedPath $temporary
        if ([IO.File]::Exists($Path)) {[IO.File]::Replace($temporary,$Path,[NullString]::Value)}
        else {[IO.File]::Move($temporary,$Path)}
    } finally {[IO.File]::Delete($temporary)}
}

function Save-ExamLabCachedDownloads($Artifacts) {
    if (-not $admin -or $action -notin 'Apply','Prefetch') { return }
    Assert-ExamLabProtectedPath $reports
    $path=Join-Path $reports 'downloads-owned.json'
    $known=@()
    if (Test-Path -LiteralPath $path) {
        Assert-ExamLabProtectedPath $path
        if ((Get-Item -LiteralPath $path).Length -gt 4MB) {throw 'Unexpected download ownership size.'}
        # Windows PowerShell 5.1 возвращает JSON-массив одним pipeline object.
        # Присваивание + foreach перечисляет его элементы также для [], null и singleton.
        $decoded=[IO.File]::ReadAllText($path) | ConvertFrom-Json
        foreach ($record in $decoded) {
            if ($null -eq $record) { continue }
            if (-not $record.PSObject.Properties['Name'] -or
                -not $record.PSObject.Properties['SHA256'] -or -not $record.PSObject.Properties['Bytes'] -or
                $record.Name -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._-]+\z' -or
                $record.SHA256 -notmatch '\A[0-9a-fA-F]{64}\z' -or [long]$record.Bytes -le 0) {
                throw 'Invalid cached download ownership record.'
            }
            $known+=$record
        }
    }
    foreach ($artifact in $Artifacts) {
        if ($artifact.Name -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._-]+\z' -or
            $artifact.SHA256 -notmatch '\A[0-9a-fA-F]{64}\z' -or [long]$artifact.Bytes -le 0) {
            throw 'Invalid pinned download.'
        }
        $known=@($known | Where-Object {$_.Name -cne $artifact.Name -or $_.SHA256 -cne $artifact.SHA256})
        $known+=[pscustomobject]@{Name=$artifact.Name;SHA256=$artifact.SHA256;Bytes=[long]$artifact.Bytes}
    }
    Write-ExamLabBootstrapPrivateJson $path @($known)
}

function Remove-CachedReleaseInstallers([switch]$Abandoned, [switch]$IncludePartials, [switch]$KeepCachePackages,
    [switch]$IncludeMsiAndGradle,
    [string]$ReportName = 'installer-cleanup.json') {
    Save-ExamLabCachedDownloads $tools
    $directories = @($cache)
    if ($Abandoned) {
        $directories += @(Get-ChildItem -LiteralPath $programFiles -Directory -Force |
            Where-Object Name -Match '\AExamLab-?Setup-[0-9a-f]{32}\z' | ForEach-Object FullName)
    }
    $installers = @($tools | Where-Object {
        $_.Name -match '\.exe$' -or ($IncludeMsiAndGradle -and $_.Name -match '(?:\.msi$|^gradle-[0-9.]+-bin\.zip$)')
    })
    $records = foreach ($directory in $directories) {
        foreach ($artifact in $installers) {
            if ($directory -ne $cache -and $artifact.Name -notmatch '\.exe$') { continue }
            $paths = @()
            if ($directory -ne $cache -or -not $KeepCachePackages) { $paths += Join-Path $directory $artifact.Name }
            if ($IncludePartials -and $directory -eq $cache) {
                $paths += Join-Path $directory "$($artifact.Name).$($artifact.SHA256).partial"
            }
            foreach ($path in $paths) {
                $state = 'Absent'
                $reason = $null
                $bytes = 0L
                try {
                    if (Test-Path -LiteralPath $path) {
                        Assert-ExamLabProtectedPath $directory
                        Assert-ExamLabProtectedPath $path
                        if (-not [IO.File]::Exists($path) -or
                            (-not $path.EndsWith('.partial') -and -not (Test-Artifact $path $artifact))) {
                            throw 'The file does not match the pinned release installer.'
                        }
                        $bytes = (Get-Item -LiteralPath $path).Length
                        [IO.File]::Delete($path)
                        $state = 'Removed'
                        Write-Host "Removed installer file $path."
                    }
                } catch {
                    $state = 'Retained'
                    $reason = $_.Exception.Message
                    Write-Warning "Installer file retained at ${path}: $reason"
                }
                [pscustomobject]@{ Name=$artifact.Name; Path=$path; Status=$state; Bytes=$bytes; Reason=$reason }
            }
        }
    }
    ConvertTo-Json -InputObject @($records) |
        Set-Content -LiteralPath (Join-Path $report $ReportName) -Encoding UTF8
}

function Get-ReleasePlan($Check, [bool]$RuntimeReady) {
    $plannedFiles = @($Check.Plan.Packages | ForEach-Object { $_.File })
    $requiredTools = @('LGPO.zip', 'PolicyFileEditor-3.0.1.zip', 'wazuh-agent-4.14.10-1.msi',
        'gradle-9.8.2-bin.zip', 'gradle-exam-cache.zip') + $plannedFiles
    $artifacts = @($installer, $bundle)
    if (-not $RuntimeReady) { $artifacts += $runtime }
    foreach ($name in $requiredTools | Select-Object -Unique) {
        $tool = @($tools | Where-Object { $_.Name -ceq $name })
        if ($tool.Count -ne 1) { throw "No pinned release artifact for $name." }
        $artifacts += $tool[0]
    }
    $rows = foreach ($artifact in $artifacts) {
        $target = Join-Path $cache $artifact.Name
        $status = 'UnknownWithoutElevation'
        $partialBytes = 0L
        $partialCredit = 0L
        if ($sharedCacheRead) {
            $status = 'Missing'
            if (Test-Path -LiteralPath $target) { Assert-ExamLabProtectedPath $target }
            if (Test-Artifact $target $artifact) { $status = 'Cached' }
            else {
                $partial = "$target.$($artifact.SHA256).partial"
                if (Test-Path -LiteralPath $partial) {
                    Assert-ExamLabProtectedPath $partial
                    $item = Get-Item -LiteralPath $partial -Force
                    if (Test-Artifact $partial $artifact) { $status = 'VerifiedPartial' }
                    elseif (-not $item.PSIsContainer -and $item.Length -gt 0) {
                        if ($item.Length -lt $artifact.Bytes) {
                            $status = 'Partial'
                            $partialBytes = $item.Length
                        }
                        if (-not ($item.Attributes -band ([IO.FileAttributes]::SparseFile -bor [IO.FileAttributes]::Compressed))) {
                            $partialCredit = [Math]::Min([long]$item.Length, [long]$artifact.Bytes)
                        }
                    }
                }
            }
        }
        $ready = $status -in 'Cached', 'VerifiedPartial'
        $supplied = (-not $ready) -and [bool](Get-SuppliedArtifact $artifact)
        $cacheGrowth = if ($ready) { 0L } else { [long]$artifact.Bytes - $partialCredit }
        $networkMaximum = if ($ready -or $supplied) { 0L } else { [long]$artifact.Bytes }
        [pscustomobject]@{
            Name=$artifact.Name; Bytes=$artifact.Bytes; CacheStatus=$status; Supplied=$supplied; PartialBytes=$partialBytes
            CacheGrowthBytes=$cacheGrowth; DownloadBytesIfRanges=$networkMaximum - [Math]::Min($networkMaximum, $partialBytes)
            DownloadUpperBoundBytes=$networkMaximum; RemoveAfterSuccessfulApply=$artifact.Name -match '\.exe$'
        }
    }
    $knownCacheGrowth = 0L
    $upperCacheGrowth = 0L
    $retainedCacheGrowth = 0L
    $downloadUpper = 0L
    $downloadWithRanges = 0L
    foreach ($row in $rows) {
        if ($row.CacheStatus -ne 'UnknownWithoutElevation') { $knownCacheGrowth += $row.CacheGrowthBytes }
        $upperCacheGrowth += $row.CacheGrowthBytes
        if (-not $row.RemoveAfterSuccessfulApply) { $retainedCacheGrowth += $row.CacheGrowthBytes }
        $downloadUpper += $row.DownloadUpperBoundBytes
        $downloadWithRanges += $row.DownloadBytesIfRanges
    }
    $plannedDownload = $null
    if (-not @($rows | Where-Object CacheStatus -eq 'UnknownWithoutElevation').Count) { $plannedDownload = $downloadWithRanges }
    $footprint = $null
    if ($Check.Plan.PSObject.Properties['Size'] -and $Check.Plan.Size -and
        $Check.Plan.Size.PSObject.Properties['EstimatedInstalledFootprintBytes']) { $footprint = $Check.Plan.Size.EstimatedInstalledFootprintBytes }
    $plan = [ordered]@{
        Release=$release; Attempt=$attempt; Action=$action; Elevated=$admin; Offline=$offline
        PowerShell7Ready=$RuntimeReady; PowerShell7Observation=$(if ($action -eq 'Check') { 'FileMetadataOnly' } else { 'RuntimeProbe' });
        Artifacts=@($rows); Transport='HTTPS; byte ranges tested during delivery'
        DownloadBytes=$plannedDownload; DownloadUpperBoundBytes=$downloadUpper
        KnownCacheGrowthBytes=$knownCacheGrowth; CacheGrowthUpperBoundBytes=$upperCacheGrowth
        RetainedCacheGrowthIfApplySucceedsBytes=$retainedCacheGrowth
        EstimatedSelectedApplicationFootprintBytes=$footprint; SpaceChecks=@()
    }
    Write-Host "PowerShell 7 ready: $RuntimeReady."
    $rows | Format-Table Name, Bytes, CacheStatus, Supplied, PartialBytes -AutoSize | Out-Host
    Write-Host "Online download upper bound: $downloadUpper bytes."
    if ($offline) { Write-Host 'Offline mode uses supplied or cached files.' }
    if ($null -ne $plannedDownload) { Write-Host "Expected network bytes when ranges are honored: $plannedDownload." }
    if ($null -ne $footprint) { Write-Host "Estimated installed footprint of selected applications: $footprint bytes." }
    return [pscustomobject]@{ Report=$plan; Artifacts=$artifacts; Software=$Check.Plan }
}
