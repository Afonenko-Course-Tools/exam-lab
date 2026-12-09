# Проверка итоговой локальной установки.
# Загружается в области видимости основной точки входа.

function Test-LocalInstallation($TaskChecks) {
    $reportFile = Join-Path $diagnosticReport 'software.json'
    $errors = [Collections.Generic.List[string]]::new()
    try {
        $verifyArguments = @('-Action', 'Verify', '-HumanOutput', '-ReportPath', $reportFile)
        if ($moodleActivityUrl) { $verifyArguments += '-RequireEdge' }
        Invoke-Setup 'Prepare-ExamLab.ps1' $verifyArguments
        Invoke-Setup 'Install-ExamLabIdea.ps1' @('-Verify', '-SoftwareReportPath', $reportFile)
    }
    catch { $errors.Add($_.Exception.Message) }
    foreach ($task in $TaskChecks) {
        if (-not $task.Exists -or -not $task.Owned -or -not $task.Enabled -or $task.Differences.Count) {
            $errors.Add("Unverified task: $($task.Name).")
        }
    }
    $final = $null
    if (Test-Path -LiteralPath $examLabFinalReport -PathType Leaf) { $final = Read-ExamLabProtectedJson $examLabFinalReport }
    if (-not $final -or $final.version -cne $release) { $errors.Add('This release has no local completion receipt.') }
    if (Test-Path -LiteralPath $examLabInstallChangesPath) { $errors.Add('The installation has an unfinished change journal.') }
    $wazuh = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
    if (-not $wazuh) { $errors.Add('The Wazuh service is absent.') }
    $guestAudit = $null
    try {
        $guestAudit = Get-PilotGuestAuditState $auditPolicyPath
        if (-not $guestAudit.Success) { $errors.Add('User Account Management success auditing is inactive.') }
    } catch { $errors.Add($_.Exception.Message) }
    Save-InstallReport 'verification.json' ([ordered]@{
        Release=$release; Completion=$final; Tasks=$TaskChecks; Errors=$errors.ToArray()
        WazuhService=$(if ($wazuh) { [string]$wazuh.Status }); NetworkProbed=$false; GuestProbed=$false
        SignInPolicy=(Get-ExamLabSignInPolicy); GuestAuditPolicy=$guestAudit
    })
    if ($errors.Count) { throw ($errors -join ' ') }
    Write-Host 'The installed software, task definitions and completion receipt passed local verification.'
}
