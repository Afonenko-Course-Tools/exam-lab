#requires -Version 5.1
[CmdletBinding()]
param([string]$ReportPath, [switch]$PassThru, [switch]$EnsureAccess)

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
    if ($existing.Count -and -not $EnsureAccess) {
        $report.Status = 'ExistingListener'
    } else {
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
        if (-not $profiles.Count -or @($profiles | Where-Object { $_.Enabled -ne 'True' }).Count) {
            throw 'Windows Firewall must be enabled on all profiles before enabling access to WinRM.'
        }
        $blocked = @('0.0.0.0-10.135.250.230', '10.135.250.232-255.255.255.255', '::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
        $rules = @(
            @{ Name='ExamLab-WinRM-Block'; Action='Block'; RemoteAddress=$blocked; LocalPort='5985' }
            @{ Name='ExamLab-WinRM-Allow'; Action='Allow'; RemoteAddress=$vmAddress; LocalPort='5985' }
        )
        if ($existing.Count) {
            # A stopped listener may use a custom port. Scope the service before starting it.
            $rules = @(@{ Name='ExamLab-WinRM-ServiceBlock'; Action='Block'; RemoteAddress=$blocked;
                LocalPort='Any'; Service='WinRM' }) + $rules
        }
        foreach ($rule in $rules) {
            if (-not (Get-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue)) {
                New-NetFirewallRule @rule -DisplayName $rule.Name -Direction Inbound -Protocol TCP -Profile Any | Out-Null
                $createdRules.Add($rule.Name)
            }
            $active = Get-NetFirewallRule -PolicyStore ActiveStore -Name $rule.Name
            $ports = $active | Get-NetFirewallPortFilter
            $addresses = $active | Get-NetFirewallAddressFilter
            $serviceFilter = $active | Get-NetFirewallServiceFilter
            $expectedService = if ($rule.Service) { $rule.Service } else { 'Any' }
            $actualSources = @($addresses.RemoteAddress | ForEach-Object { $_ -replace '/32$' })
            if ($active.Enabled -ne 'True' -or $active.Action -ne $rule.Action -or $active.Direction -ne 'Inbound' -or
                $active.Profile -ne 'Any' -or $ports.Protocol -notin 'TCP','6' -or $ports.LocalPort -ne $rule.LocalPort -or
                $ports.RemotePort -ne 'Any' -or $serviceFilter.Service -ne $expectedService -or $addresses.LocalAddress -ne 'Any' -or
                (Compare-Object -ReferenceObject @($rule.RemoteAddress) -DifferenceObject $actualSources) -or
                ($active | Get-NetFirewallApplicationFilter).Program -ne 'Any' -or
                ($active | Get-NetFirewallInterfaceTypeFilter).InterfaceType -ne 'Any' -or
                ($active | Get-NetFirewallInterfaceFilter).InterfaceAlias -ne 'Any') {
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
        $listeners = @(Get-WSManInstance -ResourceURI $listenerUri -Enumerate)
        if (-not $listeners.Count) {
            New-WSManInstance -ResourceURI $listenerUri -SelectorSet $selector -ValueSet @{ Port='5985' } | Out-Null
            $createdListener = $true
        } elseif ($EnsureAccess) {
            $enabled = @($listeners | Where-Object { [string]$_.Enabled -ieq 'true' })
            if ($enabled.Count -ne 1 -or $enabled[0].Transport -ne 'HTTP' -or $enabled[0].Port -ne '5985') {
                throw 'Expected one active HTTP WinRM listener on TCP 5985.'
            }
        }
        Test-WSMan localhost -Port 5985 | Out-Null
        $report.Status = if ($createdListener) { 'Configured' } else { 'ExistingListenerReady' }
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
