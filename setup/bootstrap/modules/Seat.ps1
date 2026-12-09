# Метаданные пакетов, входа и локального места без изменения политик.
# Загружается в области видимости основной точки входа.

function Read-SeatEvidence([scriptblock]$Probe) {
    try { [pscustomobject]@{ Status='Observed'; Value=(& $Probe); Error=$null } }
    catch { [pscustomobject]@{ Status='Unavailable'; Value=$null; Error=$_.Exception.Message } }
}

function Get-ExamLabPackageEvidence([string]$Path) {
    try { $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop }
    catch [Management.Automation.ItemNotFoundException] { return }
    if ($item -isnot [IO.FileInfo] -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        return [pscustomobject]@{ Path=$Path; State='UnexpectedFileType'; Bytes=$null }
    }
    $stream = $null
    try {
        $stream = [IO.File]::Open($item.FullName, 'Open', 'Read', [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
        [pscustomobject]@{ Path=$item.FullName; State='Readable'; Bytes=$item.Length }
    } catch {
        $code = $_.Exception.GetBaseException().HResult
        $state = if ($code -in -2147024864, -2147024863) { 'SharingViolation' } else { 'Unreadable' }
        [pscustomobject]@{ Path=$item.FullName; State=$state; Bytes=$item.Length; HResult=$code }
    } finally { if ($stream) { $stream.Dispose() } }
}

function Get-ExamLabDownloadEvidence {
    if ($offline) { return [pscustomobject]@{ Status='SkippedOffline'; Http=$null; Detail=$null } }
    Start-BootstrapTransport
    $request = $transport.Request("$baseUrl/$($installer.Name)")
    $request.Method = 'HEAD'
    $request.Timeout = $request.ReadWriteTimeout = 8000
    try {
        $response = $request.GetResponse()
        try {
            $status = if ($response.ContentLength -eq $installer.Bytes) { 'Available' } else { 'UnexpectedLength' }
            [pscustomobject]@{ Status=$status; Http=[int]$response.StatusCode; Detail=$response.ContentLength }
        } finally { $response.Dispose() }
    } catch [Net.WebException] {
        $response = $_.Exception.Response
        try {
            $http = if ($response) { [int]$response.StatusCode }
            [pscustomobject]@{ Status='Unavailable'; Http=$http; Detail=[string]$_.Exception.Status }
        } finally { if ($response) { $response.Dispose() } }
    }
}

function Get-ExamLabSessionPlan($Sessions, [uint32]$CurrentId, [string]$CurrentAccount) {
    $current = @($Sessions | Where-Object Id -eq $CurrentId)
    if ($CurrentId -gt 0 -and ($current.Count -ne 1 -or $current[0].Account -ine $CurrentAccount)) {
        return [pscustomobject]@{
            Targets=@(); Error='Войдите непосредственно в административный сеанс Windows. Запуск через UAC из чужого сеанса не позволяет безопасно завершить другие сеансы.'
        }
    }
    [pscustomobject]@{
        Targets=@($Sessions | Where-Object { $_.Id -ne 0 -and $_.Id -ne $CurrentId -and $_.Account -ine $CurrentAccount })
        Error=$null
    }
}

function Invoke-ExamLabSessionPreflight([switch]$Apply) {
    $process = [Diagnostics.Process]::GetCurrentProcess()
    try { $currentId = [uint32]$process.SessionId }
    finally { $process.Dispose() }
    $account = $identity.Name
    $sessionReport = [ordered]@{
        CurrentId=$currentId; CurrentAccount=$account; Targets=@(); Requested=@(); Remaining=@(); Error=$null
    }
    try {
        Initialize-BootstrapTypes
        $plan = Get-ExamLabSessionPlan ([ExamLabBootstrapSession]::Read()) $currentId $account
        $sessionReport.Targets = $plan.Targets
        if ($plan.Error) { throw $plan.Error }
        if (-not $plan.Targets.Count) { return }
        $names = $plan.Targets.Account -join ', '
        if (-not $Apply) {
            Write-Host "Другие сеансы Windows перед Apply: $names."
            return
        }
        Write-Warning "Завершаются другие сеансы Windows: $names. Несохранённые данные в этих сеансах могут быть потеряны."
        foreach ($session in $plan.Targets) {
            if ([ExamLabBootstrapSession]::LogOffIfUnchanged($session.Id, $session.Account, $currentId, $account)) {
                $sessionReport.Requested += $session
            }
        }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        do {
            $remaining = Get-ExamLabSessionPlan ([ExamLabBootstrapSession]::Read()) $currentId $account
            if ($remaining.Error) { throw $remaining.Error }
            $sessionReport.Remaining = $remaining.Targets
            if (-not $remaining.Targets.Count) { return }
            Start-Sleep -Milliseconds 500
        } while ($clock.Elapsed.TotalSeconds -lt 30)
        throw "Windows не завершила все другие сеансы за 30 секунд: $($sessionReport.Remaining.Account -join ', ')."
    } catch { $sessionReport.Error = $_.Exception.Message }
    finally {
        $sessionReport | ConvertTo-Json -Depth 5 |
            Set-Content -LiteralPath (Join-Path $report 'windows-sessions.json') -Encoding UTF8
        [pscustomobject]$sessionReport
    }
}

function Get-ExamLabLoadedNonAdminProfiles($Profiles, $LocalAccounts, [string[]]$AdminSids) {
    foreach ($profile in $Profiles) {
        if (-not $profile.Loaded -or $profile.Special -or $profile.SID -in $AdminSids) { continue }
        $account = $LocalAccounts | Where-Object { $_.SID.Value -eq $profile.SID } | Select-Object -First 1
        $name = if ($account) { $account.Name } elseif ($profile.LocalPath) {
            [IO.Path]::GetFileName($profile.LocalPath)
        } else { $profile.SID }
        [pscustomobject]@{ Name=$name; Sid=$profile.SID }
    }
}

function Read-ExamLabRecordedMode {
    if (-not $admin) { return }
    $data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ExamLab'
    $modePath = Join-Path $data 'mode.json'
    if (Test-Path -LiteralPath $modePath) {
        Assert-ExamLabProtectedPath $data
        Assert-ExamLabProtectedPath $modePath
        Get-Content -LiteralPath $modePath -Raw | ConvertFrom-Json | Select-Object Prepared, LastCompletedMode
    }
}

function Read-ExamLabSeatAccounts {
    Read-SeatEvidence {
        $local = @(Get-LocalUser -ErrorAction Stop)
        $sids = @(Get-ExamLabAdministratorSids -CompilerTempPath $work)
        $profiles = @(Get-CimInstance Win32_UserProfile -Property SID,Loaded,Special,LocalPath -OperationTimeoutSec 10)
        $loaded = @(Get-ExamLabLoadedNonAdminProfiles $profiles $local $sids)
        $setup = @($local | Where-Object Name -eq 'defaultuser0')
        [pscustomobject]@{
            DirectAdministratorSidCount=$sids.Count
            NonLocalAdministratorSidCount=@($sids | Where-Object { $_ -notin @($local.SID.Value) }).Count
            LoadedNonAdminProfileCount=$loaded.Count
            LoadedNonAdminProfiles=$loaded
            DefaultUser0=@($setup | ForEach-Object {
                $sid = $_.SID.Value
                [pscustomobject]@{ Enabled=$_.Enabled; Loaded=@($profiles | Where-Object { $_.SID -eq $sid -and $_.Loaded }).Count -gt 0 }
            })
        }
    }
}

function Read-ExamLabSeatLocalInstall {
    Read-SeatEvidence {
        $data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ExamLab'
        $enrollment = Join-Path $reports 'Enrollment'
        [pscustomobject]@{
            StateDirectoryVisible=Test-Path -LiteralPath $data -PathType Container
            RecordedLocalMode=(Read-ExamLabRecordedMode)
            PendingInstallJournalVisible=Test-Path -LiteralPath (Join-Path $reports 'installation-pending.json') -PathType Leaf
            CompletionReportVisible=Test-Path -LiteralPath (Join-Path $reports 'install-final.json') -PathType Leaf
            EnrollmentDirectoryVisible=Test-Path -LiteralPath $enrollment -PathType Container
            EnrollmentRecordVisible=Test-Path -LiteralPath (Join-Path $enrollment 'enrollment.json') -PathType Leaf
            WazuhService=[string](Get-Service WazuhSvc -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Status)
        }
    }
}

function Save-ExamLabSeatPreflight($Members, $Installation) {
    $mdmService = Read-SeatEvidence {
        $service = Get-Service -Name 'dmwappushservice' -ErrorAction Stop
        [pscustomobject]@{ Name=$service.Name; StartType=[string]$service.StartType; Status=[string]$service.Status }
    }
    $mdmDisabled = $mdmService.Status -eq 'Observed' -and $mdmService.Value.StartType -eq 'Disabled'
    $sharedPc = if ($mdmDisabled) {
        [pscustomobject]@{ Status='NotProbed'; Value=$null; Error='Windows device management service dmwappushservice is disabled.' }
    } else { Read-SeatEvidence {
        $values = @(Get-CimInstance -Namespace root\cimv2\mdm\dmmap -ClassName MDM_SharedPC -OperationTimeoutSec 10 |
            Select-Object EnableSharedPCMode, EnableAccountManager, AccountModel, DeletionPolicy, SetEduPolicies, SetPowerPolicies, RestrictLocalStorage)
        [pscustomobject]@{ InstanceCount=$values.Count; Values=$values }
    } }
    $policy = Read-SeatEvidence {
        $policyPath = Join-Path ([Environment]::GetFolderPath('System')) 'GroupPolicy\Machine\Registry.pol'
        $file = Get-Item -LiteralPath $policyPath -Force -ErrorAction SilentlyContinue
        $policyBytes = if ($file -is [IO.FileInfo]) { $file.Length }
        $policyHash = if ($file -is [IO.FileInfo] -and -not ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            try { (Get-FileHash -LiteralPath $policyPath -Algorithm SHA256 -ErrorAction Stop).Hash }
            catch { $null }
        }
        [pscustomobject]@{
            MachineRegistryPolBytes=$policyBytes
            MachineRegistryPolSHA256=$policyHash
            SharedPCNodeValuesPresent=Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\SharedPC\NodeValues'
            SharedPCPolicyManagerPresent=Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\SharedPC'
        }
    }
    $tasks = Read-SeatEvidence {
        $scheduler = New-Object -ComObject 'Schedule.Service'
        $scheduler.Connect()
        $scheduler.GetFolder('\').GetTasks(1) | Where-Object Name -in @(
            'ExamLab-Local-prepare', 'ExamLab-Local-check', 'ExamLab-Local-exam', 'ExamLab-Local-normal', 'ExamLab-Controller-Poll'
        ) | ForEach-Object {
            [pscustomobject]@{ Name=$_.Name; Enabled=$_.Enabled; State=[int]$_.State
                LastRunUtc=$_.LastRunTime.ToUniversalTime().ToString('o'); LastTaskResult=$_.LastTaskResult
                MissedRuns=$_.NumberOfMissedRuns; ExecutionTimeLimit=$_.Definition.Settings.ExecutionTimeLimit }
        }
    }
    $packages = Read-SeatEvidence {
        $idea = $tools | Where-Object Name -like 'ideaIC-*.exe'
        if ($admin -and (Test-Path -LiteralPath $cache -PathType Container)) {
            Assert-ExamLabProtectedPath $cache
            Get-ExamLabPackageEvidence (Join-Path $cache $idea.Name)
            Get-ExamLabPackageEvidence (Join-Path $cache "$($idea.Name).$($idea.SHA256).partial")
        }
        Get-ChildItem -LiteralPath $programFiles -Directory -Filter 'ExamLab*Setup-*' -Force |
            Where-Object { $_.Name -match '\AExamLab-?Setup-[0-9a-f]{32}\z' -and
                -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
            ForEach-Object { Get-ExamLabPackageEvidence (Join-Path $_.FullName $idea.Name) }
    }
    $download = Read-SeatEvidence { Get-ExamLabDownloadEvidence }
    $findings = @(
        if ($mdmDisabled) { 'SharedPCServiceDisabled' }
        if ($members.Status -eq 'Observed') {
            if ($members.Value.LoadedNonAdminProfileCount) { 'NonAdminProfilesLoaded' }
            if (@($members.Value.DefaultUser0 | Where-Object { $_.Enabled -or $_.Loaded }).Count) { 'WindowsSetupAccountActive' }
        }
        if ($tasks.Status -eq 'Observed' -and @($tasks.Value | Where-Object {
            $_.Name -eq 'ExamLab-Local-prepare' -and $_.LastTaskResult -eq 267014
        }).Count) { 'PreviousPrepareTerminated' }
        if ($installation.Status -eq 'Observed' -and $installation.Value.PendingInstallJournalVisible) {
            'PreviousInstallRecoveryPending'
        }
        if ($packages.Status -eq 'Observed' -and @($packages.Value | Where-Object State -eq 'SharingViolation').Count) {
            'IdeaInstallerSharingViolation'
        }
        if ($download.Status -eq 'Unavailable' -or
            ($download.Status -eq 'Observed' -and $download.Value.Status -in 'Unavailable', 'UnexpectedLength')) {
            'ReleaseDownloadUnavailable'
        }
    )
    [ordered]@{
        Schema=1; Release=$release; Attempt=$attempt; ComputerName=[Environment]::MachineName
        ObservedUtc=[DateTime]::UtcNow; Elevated=$admin; Accounts=$members; SharedPC=$sharedPc; SharedPCService=$mdmService
        LocalPolicy=$policy; SignInPolicy=(Get-ExamLabSignInPolicy)
        ScheduledTasks=$tasks; LocalInstall=$installation; IdeaInstallers=$packages
        ReleaseDownload=$download; Findings=$findings; EnrollmentPermission='NotProbed'; PrepareAsSystem='NotRun'; ExamMode='NotRun'
    } | ConvertTo-Json -Depth 8 |
        Set-Content -LiteralPath (Join-Path $report 'seat-preflight.json') -Encoding UTF8
}
