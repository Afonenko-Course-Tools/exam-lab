# Предпосылки Shared PC, аудит Guest и видимость обычного входа.
# Загружается в области видимости основной точки входа.

function Start-PilotSharedPCService {
    $name = 'dmwappushservice'
    $service = Get-Service -Name $name
    $previousStartType = [string]$service.StartType
    $previousStatus = [string]$service.Status
    try {
        if ($previousStartType -eq 'Disabled') {
            throw 'Windows device management service is disabled; preserve the existing configuration and resolve the prerequisite.'
        }
        if ($previousStatus -ne 'Running') {
            Start-Service -Name $name
            (Get-Service -Name $name).WaitForStatus('Running', [TimeSpan]::FromSeconds(15))
        }
    } finally {
        $current = Get-Service -Name $name
        Save-InstallReport 'shared-pc-service.json' ([ordered]@{
            Name=$name; PreviousStartType=$previousStartType; PreviousStatus=$previousStatus
            StartType=[string]$current.StartType; Status=[string]$current.Status
        })
    }
}

function Read-PilotGuestAuditSetting([string]$Path) {
    # Audit.csv has a numeric Setting Value even when its display text is localized.
    $rows = @(Import-Csv -LiteralPath $Path -Header Machine,Target,Name,Guid,Inclusion,Exclusion,Setting |
        Where-Object { $_.Guid -ieq $guestAuditSubcategory -and $_.Target -ieq 'System' })
    if ($rows.Count -eq 0) { return }
    if ($rows.Count -ne 1 -or $rows[0].Setting -cnotmatch '\A[0-4]\z') {
        throw 'Invalid numeric User Account Management audit setting.'
    }
    [int]$rows[0].Setting
}

function Get-PilotGuestAuditEffectiveSetting {
    if (-not ('ExamLabGuestAuditQuery' -as [type])) {
        Add-Type -TypeDefinition ([IO.File]::ReadAllText((Join-Path $PSScriptRoot '../../shared/native/ExamLabGuestAuditQuery.cs')))
    }
    [ExamLabGuestAuditQuery]::Read([Guid]$guestAuditSubcategory)
}

function Get-PilotGuestAuditState([string]$PolicyPath) {
    $localSetting = if (Test-Path -LiteralPath $PolicyPath -ErrorAction Stop) {
        Assert-ExamLabProtectedPath $PolicyPath -Readable
        Read-PilotGuestAuditSetting $PolicyPath
    }
    if ($localSetting -in 2, 4) {
        throw 'Local Group Policy explicitly omits success auditing for User Account Management.'
    }
    $setting = Get-PilotGuestAuditEffectiveSetting
    [pscustomobject]@{
        Setting=$setting; LocalPolicySetting=$localSetting
        Success=[bool]($setting -band 1); Failure=[bool]($setting -band 2)
    }
}

function Enable-PilotGuestAudit([string]$AuditpolPath, [string]$PolicyPath) {
    $report = [ordered]@{
        Subcategory=$guestAuditSubcategory; Status='Error'; Before=$null; After=$null; EventProbed=$false
    }
    $PSNativeCommandUseErrorActionPreference = $false
    try {
        $report.Before = Get-PilotGuestAuditState $PolicyPath
        $report.After = $report.Before
        if ($report.Before.Success) {
            $report.Status = 'Unchanged'
            return
        }
        Save-ExamLabSettingChange 'Audit.UserAccountManagement' `
            ([pscustomobject]@{Present=$true; Value=[int]$report.Before.Setting}) `
            ([pscustomobject]@{Present=$true; Value=(([int]$report.Before.Setting -band 2) -bor 1)})
        Add-ExamLabInstallResidual 'User Account Management audit' 'Verify success auditing after interruption.'
        $report.After = $null
        & $AuditpolPath /set "/subcategory:$guestAuditSubcategory" /success:enable 2>&1 |
            Tee-Object -FilePath (Join-Path $diagnosticReport 'guest-audit-auditpol.log') | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Audit policy change returned exit code $LASTEXITCODE." }
        $report.After = Get-PilotGuestAuditState $PolicyPath
        if (-not $report.After.Success -or $report.After.Failure -ne $report.Before.Failure) {
            throw 'User Account Management audit policy did not retain the expected success and failure settings.'
        }
        $report.Status = 'Enabled'
    } catch {
        $report.Error = $_.Exception.Message
        throw
    } finally { Save-InstallReport 'guest-audit-policy.json' $report }
}

function Get-PilotSignInPolicySource([string]$LgpoPath, [string]$PolicyPath, [string]$Key, [string]$Name) {
    if (-not (Test-Path -LiteralPath $PolicyPath -ErrorAction Stop)) { return 'NotConfigured' }
    Assert-ExamLabProtectedPath $PolicyPath -Readable
    $PSNativeCommandUseErrorActionPreference = $false
    $output = & $LgpoPath /parse /q /m $PolicyPath 2>&1
    if ($LASTEXITCODE -ne 0) { throw "LGPO could not read machine Registry.pol (exit code $LASTEXITCODE)." }
    $entry = '(?im)^Computer[ \t]*\r?\n{0}\r?\n{1}\r?\n([^\r\n]+)' -f [regex]::Escape($Key), [regex]::Escape($Name)
    $entries = [regex]::Matches(($output -join "`n"), $entry)
    if (-not $entries.Count) { return 'NotConfigured' }
    if ($entries.Count -ne 1) { return 'Unexpected' }
    switch ($entries[0].Groups[1].Value.Trim()) {
        'DWORD:0' { 'Shown' }
        'DWORD:1' { 'Hidden' }
        default { 'Unexpected' }
    }
}

function Set-PilotSignInPolicy([string]$LgpoPath, [string]$PolicyPath, [string]$GpupdatePath) {
    $before = Get-ExamLabSignInPolicy
    $key = 'Software\Microsoft\Windows\CurrentVersion\Policies\System'
    $policy = [ordered]@{
        Before=$before; After=$before; Status='NeedsReview'; Error=$null
        LocalSourceBefore='Unknown'; LocalSourceAfter='Unknown'
        ScreenProbed=$false; GuestSignOutProbed=$false
    }
    try {
        if ($before.Status -notin 'Hidden','Shown','NotConfigured') {
            throw "Unable to confirm the sign-in policy state ($($before.Status)). $($before.Error)"
        }
        Assert-ExamLabProtectedPath $LgpoPath
        $signature = Get-AuthenticodeSignature -LiteralPath $LgpoPath
        if ($signature.Status -ne 'Valid' -or
            $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
            throw 'Microsoft signature on LGPO.exe could not be verified.'
        }
        $policy.LocalSourceBefore = Get-PilotSignInPolicySource $LgpoPath $PolicyPath $key $before.Name
        $policy.LocalSourceAfter = $policy.LocalSourceBefore
        if ($policy.LocalSourceBefore -eq 'Hidden') {
            Save-ExamLabSettingChange 'SignIn.LocalPolicy' `
                ([pscustomobject]@{Present=$true; Value=1}) ([pscustomobject]@{Present=$true; Value=0})
            Save-ExamLabSettingChange 'SignIn.DontDisplayLastUserName' `
                ([pscustomobject]@{Present=($before.Status -ne 'NotConfigured'); Value=$before.Value}) `
                ([pscustomobject]@{Present=$true; Value=0})
            $template = Join-Path $stage 'sign-in-visibility.txt'
            [IO.File]::WriteAllLines($template, [string[]]@('Computer', $key, $before.Name, 'DWORD:0'), [Text.Encoding]::Unicode)
            Add-ExamLabInstallResidual 'Local sign-in visibility' 'Verify the Windows sign-in setting after interruption.'
            $PSNativeCommandUseErrorActionPreference = $false
            $policy.LocalSourceAfter = 'Unknown'
            & $LgpoPath /t $template 2>&1 | ForEach-Object { [string]$_ } |
                Tee-Object -FilePath (Join-Path $diagnosticReport 'sign-in-lgpo.log') | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "LGPO returned exit code $LASTEXITCODE." }
            $policy.LocalSourceAfter = Get-PilotSignInPolicySource $LgpoPath $PolicyPath $key $before.Name
            $policy.After = Get-ExamLabSignInPolicy
            if ($policy.LocalSourceAfter -ne 'Shown') { throw 'LGPO did not confirm the local sign-in policy change.' }
        }
        if ($policy.LocalSourceAfter -eq 'Shown' -and $policy.After.Status -ne 'Shown') {
            $PSNativeCommandUseErrorActionPreference = $false
            & $GpupdatePath /target:computer /wait:30 2>&1 | ForEach-Object { [string]$_ } |
                Tee-Object -FilePath (Join-Path $diagnosticReport 'sign-in-gpupdate.log') | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Computer policy refresh returned exit code $LASTEXITCODE." }
            $policy.LocalSourceAfter = Get-PilotSignInPolicySource $LgpoPath $PolicyPath $key $before.Name
            $policy.After = Get-ExamLabSignInPolicy
        }
        if ($policy.LocalSourceAfter -eq 'Shown' -and $policy.After.Status -eq 'Shown') {
            $policy.Status = if ($policy.LocalSourceBefore -eq 'Hidden' -or $before.Status -ne 'Shown') { 'Applied' }
                else { 'Unchanged' }
        } elseif ($policy.LocalSourceBefore -eq 'NotConfigured' -and $before.Status -in 'Shown','NotConfigured') {
            $policy.Status = 'Unchanged'
        } else {
            throw 'The effective sign-in setting does not match the confirmed local machine policy.'
        }
        Write-Host "Sign-in policy: $($policy.Status)."
    } catch {
        $policy.After = Get-ExamLabSignInPolicy
        $policy.Error = $_.Exception.Message
        Write-Warning "Sign-in policy needs review. $($policy.Error)"
    } finally { Save-InstallReport 'sign-in-policy.json' $policy }
}
