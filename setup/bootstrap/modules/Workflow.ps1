# Последовательность Check, Prefetch, Apply и Verify.
# Загружается в области видимости основной точки входа.

function Invoke-Bootstrap {
    $check = Invoke-EarlyCheck
    if ($action -ne 'Verify' -and $check.Platform -and $check.Platform.PhysicalMemory.Status -ne 'Sufficient') {
        $script:memoryBlocked = $true
        Write-Host $check.Platform.PhysicalMemory.Detail
        Write-Host "Check report: $report"
        return 2
    }
    if ($admin -and $action -in 'Apply','Prefetch') { Save-ExamLabCachedDownloads $tools }
    if ($clean -and $action -eq 'Check') {
        Remove-CachedReleaseInstallers -Abandoned -IncludePartials -IncludeMsiAndGradle
        if (-not (Test-PowerShellRuntime)) { throw 'PowerShell 7 x64 is needed to clean previously installed ExamLab tasks.' }
        Save-Artifact $installer
        $cleanupExit = Invoke-VerifiedInstallerEntry 'Cleanup'
        if ($cleanupExit -ne 0) { return $cleanupExit }
        $check = Invoke-EarlyCheck
    }
    $bootCheck = [Collections.Generic.List[string]]::new()
    if ($check.Platform) {
        $platform = $check.Platform
        $domain = if ($null -eq $platform.PartOfDomain) { 'unknown' } else { $platform.PartOfDomain }
        Write-Host "Windows $($platform.Edition), build $($platform.Build). Domain member: $domain. Elevated: $admin."
        $platform.OptionalObservations | ForEach-Object { Write-Host "Check: $_" }
        if (-not $platform.ClientWindows -or [int]$platform.Build -lt 19041) {
            $bootCheck.Add('The pilot requires a Windows client, build 19041 or newer.')
        }
        if ($platform.PartOfDomain -eq $true) { $bootCheck.Add('The pilot requires a standalone Windows computer.') }
    }
    if ($check.Preflight) {
        $check.Preflight.Services | Format-Table Name, Status, StartValue -AutoSize | Out-Host
        foreach ($service in @($check.Preflight.Services | Where-Object StartValue -eq 4)) {
            $bootCheck.Add("The required Windows service $($service.Name) is disabled.")
        }
        if ($admin -and $check.Preflight.LocalMLGPO.Status -eq 'AbsentBindings') {
            $bootCheck.Add('Windows Local Group Policy components are absent.')
        }
    }
    $setupAccount = $null
    $accountObservation = 'NotProbed'
    $members = $null
    $installation = $null
    if ($action -in 'Apply', 'Check') {
        $members = Read-ExamLabSeatAccounts
        $installation = Read-ExamLabSeatLocalInstall
        try { Save-ExamLabSeatPreflight $members $installation }
        catch { Write-Warning "Seat preflight unavailable: $_" }
        if ($members.Status -eq 'Observed') {
            $accountObservation = 'Observed'
            $placeholder = $members.Value.DefaultUser0 | Select-Object -First 1
            $setupAccount = [pscustomobject]@{ Present=[bool]$placeholder; Enabled=$null }
            if ($placeholder) {
                $setupAccount.Enabled = [bool]$placeholder.Enabled
                Write-Host 'Check: found the Windows Setup placeholder account. Enrollment will check Windows Setup state.'
            }
        } else { $accountObservation = "Unknown: $($members.Error)" }
    }
    $sessionResult = $null
    if ($action -eq 'Check' -or ($action -eq 'Apply' -and $checkExit -eq 0 -and -not $bootCheck.Count)) {
        $sessionResult = Invoke-ExamLabSessionPreflight -Apply:($action -eq 'Apply')
        if ($sessionResult.Error) {
            if ($action -eq 'Apply') { $bootCheck.Add($sessionResult.Error) }
            else { Write-Warning $sessionResult.Error }
        }
    }
    $loadedProfiles = $null
    if ($action -in 'Apply', 'Check') {
        $profileClock = [Diagnostics.Stopwatch]::StartNew()
        if ($sessionResult -and $sessionResult.Requested.Count -and -not $sessionResult.Error) {
            do {
                $members = Read-ExamLabSeatAccounts
                if ($members.Status -ne 'Observed' -or -not $members.Value.LoadedNonAdminProfileCount) { break }
                Start-Sleep -Milliseconds 500
            } while ($profileClock.Elapsed.TotalSeconds -lt 20)
        }
        $current = if ($members.Status -eq 'Observed') { $members.Value.LoadedNonAdminProfiles } else { @() }
        $loadedProfiles = [pscustomobject]@{ Status=$members.Status; Value=$current; Error=$members.Error }
        if ($current) {
            $mode = if ($installation.Status -eq 'Observed') { $installation.Value.RecordedLocalMode } else { $null }
            if ($clean -or -not ($mode -and $mode.Prepared -is [bool] -and $mode.Prepared)) {
                $message = "Загружены обычные профили Windows: $($current.Name -join ', '). Завершите их сеансы командой «Выйти». Затем войдите в Windows как администратор."
                if ($action -eq 'Apply') { $bootCheck.Add($message) }
                else { Write-Warning $message }
            }
        }
    }
    $taskObservation = 'NotCheckedWithoutElevation'
    if ($admin) {
        try {
            $tasks = @(Get-ScheduledTask -TaskPath '\' -ErrorAction Stop |
                Where-Object TaskName -in 'ExamLab-Local-prepare', 'ExamLab-Local-check', 'ExamLab-Local-exam',
                    'ExamLab-Local-normal', 'ExamLab-Controller-Poll' | Select-Object TaskName, State)
            $taskObservation = $tasks
            $tasks | Format-Table -AutoSize | Out-Host
        } catch { $taskObservation = "Unknown: $_" }
    }
    if ($check.Plan) {
        $check.Plan.Actions | Format-Table Name, Operation, ExistingVersion, ExistingPath, Destination -AutoSize | Out-Host
    }
    $check.Errors | ForEach-Object { Write-Host "Check: $_" }
    $bootCheck | ForEach-Object { Write-Host "Check: $_" }
    [ordered]@{
        Blockers=$bootCheck.ToArray(); NativeCheckExit=$checkExit; InstalledTasks=$taskObservation
        LocalAccounts=$accountObservation; WindowsSetupAccount=$setupAccount; LoadedNonAdminProfiles=$loadedProfiles
    } | ConvertTo-Json -Depth 5 |
        Set-Content -LiteralPath (Join-Path $report 'pilot-preflight.json') -Encoding UTF8
    if ($action -ne 'Verify' -and ($checkExit -ne 0 -or $bootCheck.Count)) {
        Write-Host "Check report: $report"
        if ($checkExit -ne 0) { return $checkExit }
        return 2
    }
    if ($clean -and $action -eq 'Apply') {
        Remove-CachedReleaseInstallers -Abandoned -IncludePartials -KeepCachePackages:$offline
    }
    $runtimeReady = if ($action -eq 'Check') { Test-PowerShellRuntimeMetadata } else { Test-PowerShellRuntime }
    if ($action -ne 'Verify') {
        if (-not $check.Plan) { throw 'Check returned no installation plan.' }
        $releasePlan = Get-ReleasePlan $check $runtimeReady
        if (-not (Test-ReleaseSpace $releasePlan $runtimeReady 'Initial')) { return 2 }
        if ($action -eq 'Check') {
            Write-Host "Check report: $report"
            return 0
        }
        foreach ($artifact in $releasePlan.Artifacts) { Save-Artifact $artifact }
        if ($action -eq 'Prefetch') { return 0 }
        if (-not (Test-ReleaseSpace $releasePlan $runtimeReady 'AfterPrefetch')) { return 2 }
    }
    if (-not $runtimeReady) {
        if ($action -eq 'Verify') { throw 'PowerShell 7 x64 for this release is unavailable.' }
        if (Test-Path -LiteralPath (Join-Path $programFiles 'ExamLab')) {
            throw 'The existing ExamLab installation requires local maintenance before changing its PowerShell runtime.'
        }
        $msi = Join-Path $cache $runtime.Name
        $log = Join-Path $report 'PowerShell-msi.log'
        $signature = Get-AuthenticodeSignature -LiteralPath $msi
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Microsoft Corporation') {
            throw "The PowerShell MSI signature did not pass verification: $($signature.Status)."
        }
        Write-Host 'Installing PowerShell 7 x64.'
        $process = Start-Process -FilePath (Join-Path ([Environment]::GetFolderPath('System')) 'msiexec.exe') `
            -ArgumentList "/i `"$msi`" /quiet /norestart USE_MU=0 ENABLE_MU=0 /L*v `"$log`"" -Wait -PassThru
        if ($process.ExitCode -ne 0) { return $process.ExitCode }
        if (-not (Test-PowerShellRuntime)) { throw 'The PowerShell 7 MSI ran, but the specified runtime did not pass verification.' }
        if (-not (Test-ReleaseSpace $releasePlan $true 'AfterRuntimeInstall')) { return 2 }
    }
    return Invoke-VerifiedInstallerEntry $action
}
