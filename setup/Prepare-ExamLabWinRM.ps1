#requires -Version 5.1
[CmdletBinding()]
param([string]$ReportPath, [switch]$PassThru)

$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$vmAddress = '10.135.250.231'
$listenerRegistry = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener'
$listenerUri = 'winrm/config/Listener'
$selector = @{ Address='*'; Transport='HTTP' }
$service = Get-Service -Name WinRM
$report = [ordered]@{
    ManagementSource=$vmAddress; Status='Unknown'; ServiceBefore=[string]$service.Status
    StartupBefore=[string]$service.StartType; Listeners=@(); FirewallRules=@(); Error=$null
}

$createdRules = [Collections.Generic.List[string]]::new()
$createdListener = $false
$changedStartup = $false
$startedService = $false
try {
    $existing = @(
        if (Test-Path -LiteralPath $listenerRegistry) { Get-ChildItem -LiteralPath $listenerRegistry }
    )
    if ($existing.Count) {
        $report.Status = 'ExistingListener'
    } else {
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
        if (-not $profiles.Count -or @($profiles | Where-Object { $_.Enabled -ne 'True' }).Count) {
            throw 'Windows Firewall must be enabled on all profiles before exposing a new WinRM listener.'
        }
        $blocked = @('0.0.0.0-10.135.250.230', '10.135.250.232-255.255.255.255', '::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
        $rules = @(
            @{ Name='ExamLab-WinRM-Block'; Action='Block'; RemoteAddress=$blocked }
            @{ Name='ExamLab-WinRM-Allow'; Action='Allow'; RemoteAddress=$vmAddress }
        )
        foreach ($rule in $rules) {
            if (Get-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue) {
                throw "A rule named $($rule.Name) already exists."
            }
        }
        foreach ($rule in $rules) {
            New-NetFirewallRule @rule -DisplayName $rule.Name -Direction Inbound -Protocol TCP -LocalPort 5985 -Profile Any | Out-Null
            $createdRules.Add($rule.Name)
        }
        foreach ($rule in $rules) {
            $active = Get-NetFirewallRule -PolicyStore ActiveStore -Name $rule.Name
            if ($active.Enabled -ne 'True' -or $active.Action -ne $rule.Action) {
                throw "The firewall did not activate $($rule.Name)."
            }
        }
        if ($service.StartType -ne 'Automatic') {
            Set-Service -Name WinRM -StartupType Automatic
            $changedStartup = $true
        }
        if ($service.Status -ne 'Running') {
            Start-Service -Name WinRM
            $startedService = $true
        }
        $auth = Get-WSManInstance -ResourceURI winrm/config/service/auth
        $settings = Get-WSManInstance -ResourceURI winrm/config/service
        $shell = Get-WSManInstance -ResourceURI winrm/config/winrs
        if ([string]$auth.Basic -ine 'false' -or [string]$auth.Negotiate -ine 'true' -or
            [string]$settings.AllowUnencrypted -ine 'false' -or [string]$shell.AllowRemoteShellAccess -ine 'true') {
            throw 'WinRM policy does not allow encrypted Negotiate shell access.'
        }
        New-WSManInstance -ResourceURI $listenerUri -SelectorSet $selector -ValueSet @{ Port='5985' } | Out-Null
        $createdListener = $true
        Test-WSMan localhost -Port 5985 | Out-Null
        $report.Status = 'Configured'
    }

    $report.Service = [string](Get-Service -Name WinRM).Status
    if ($report.Service -eq 'Running') {
        $report.Listeners = @(Get-WSManInstance -ResourceURI $listenerUri -Enumerate |
            Select-Object Address,Transport,Port,Enabled)
    }
    $report.FirewallRules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Name 'ExamLab-WinRM-*','WINRM-HTTP-In-TCP*' -ErrorAction SilentlyContinue |
        ForEach-Object {
            [pscustomobject]@{ Name=$_.Name; Enabled=[string]$_.Enabled; Action=[string]$_.Action
                RemoteAddress=@(($_ | Get-NetFirewallAddressFilter).RemoteAddress) }
        })
    Write-Host "WinRM status: $($report.Status)."
} catch {
    $report.Status = 'ReviewRequired'
    $report.Error = $_.Exception.Message
    try {
        if ($createdListener) { Remove-WSManInstance -ResourceURI $listenerUri -SelectorSet $selector }
        if ($startedService) { Stop-Service -Name WinRM }
        if ($changedStartup) { Set-Service -Name WinRM -StartupType $report.StartupBefore }
        foreach ($name in $createdRules) { Remove-NetFirewallRule -Name $name }
    } catch { $report.RecoveryError = $_.Exception.Message }
    Write-Warning "WinRM needs review: $($report.Error)"
} finally {
    if ($ReportPath) {
        $report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ReportPath -Encoding UTF8
    }
}
if ($PassThru) { [pscustomobject]$report }
