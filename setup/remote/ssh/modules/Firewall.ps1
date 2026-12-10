# Библиотека функций подсистемы ssh; подключается в области видимости владельца.

function Get-ExamLabSshRules {
    @(
        @{ Name='ExamLab-RecoverySSH-InstallGuard'; Action='Block'; RemoteAddress=@('Any') }
        @{ Name='ExamLab-RecoverySSH-Block'; Action='Block'; RemoteAddress=@(
            # Windows 10 NetSecurity rejects ::/0. These prefixes still cover all IPv6 addresses.
            '0.0.0.0-10.135.250.230', '10.135.250.232-255.255.255.255', '::/1', '8000::/1') }
        @{ Name='ExamLab-RecoverySSH-Allow'; Action='Allow'; RemoteAddress=@('10.135.250.231') }
    )
}

function Get-ExamLabSshFirewallRule([string]$Name, [string]$Store) {
    @(Get-NetFirewallRule -PolicyStore $Store -Name $Name -ErrorAction SilentlyContinue)
}

function Assert-ExamLabSshFirewallRule($Actual, [hashtable]$Expected) {
    $ports = $Actual | Get-NetFirewallPortFilter
    $addresses = $Actual | Get-NetFirewallAddressFilter
    $service = $Actual | Get-NetFirewallServiceFilter
    $application = $Actual | Get-NetFirewallApplicationFilter
    $interfaces = $Actual | Get-NetFirewallInterfaceFilter
    $interfaceTypes = $Actual | Get-NetFirewallInterfaceTypeFilter
    $remote = $addresses.RemoteAddress | ForEach-Object {
        if ($_ -ceq '::/0') { '::/1'; '8000::/1' }
        else { $_ -replace '^10\.135\.250\.231/32$', '10.135.250.231' }
    }
    $actualRemote = ($remote | Sort-Object) -join ','
    $expectedRemote = ($Expected.RemoteAddress | Sort-Object) -join ','
    if ($Actual.Direction -ne 'Inbound' -or $Actual.Action -ne $Expected.Action -or $Actual.Profile -ne 'Any' -or
        $Actual.Enabled -ne 'True' -or $Actual.EdgeTraversalPolicy -ne 'Block' -or
        $ports.Protocol -notin @('TCP', '6') -or @($ports.LocalPort).Count -ne 1 -or $ports.LocalPort -ne '22' -or
        $ports.RemotePort -ne 'Any' -or $addresses.LocalAddress -ne 'Any' -or
        $service.Service -ne 'Any' -or $application.Program -ne 'Any' -or
        $interfaces.InterfaceAlias -ne 'Any' -or $interfaceTypes.InterfaceType -ne 'Any' -or
        $actualRemote -cne $expectedRemote) {
        throw "Правило OpenSSH не соответствует назначенной области: $($Expected.Name)."
    }
}

function Assert-ExamLabSshEffectiveRule([hashtable]$Rule) {
    $effective = @(Get-ExamLabSshFirewallRule $Rule.Name 'ActiveStore')
    if ($effective.Count -ne 1) { throw "Правило OpenSSH не действует: $($Rule.Name)." }
    Assert-ExamLabSshFirewallRule $effective[0] $Rule
}

function Enable-ExamLabSshFirewallRule([hashtable]$Rule) {
    $stored = @(Get-ExamLabSshFirewallRule $Rule.Name 'PersistentStore')
    if (-not $stored.Count) {
        if (@(Get-ExamLabSshFirewallRule $Rule.Name 'ActiveStore').Count) {
            throw "Обнаружено чужое активное правило OpenSSH: $($Rule.Name)."
        }
        $scope = @{
            PolicyStore='PersistentStore'; DisplayName=$Rule.Name; Direction='Inbound'
            Enabled='True'; Profile='Any'; Protocol='TCP'; LocalPort=22; EdgeTraversalPolicy='Block'
        }
        New-NetFirewallRule @Rule @scope | Out-Null
    } elseif ($stored.Count -ne 1) {
        throw "Обнаружены дубли правил OpenSSH: $($Rule.Name)."
    } else {
        Assert-ExamLabSshFirewallRule $stored[0] $Rule
    }
    Assert-ExamLabSshEffectiveRule $Rule
}

function Assert-ExamLabSshFirewallReady {
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if ($profiles.Count -ne 3 -or @($profiles | Where-Object { $_.Enabled -ne 'True' }).Count) {
        throw 'Windows Firewall должен действовать для всех трёх профилей.'
    }
}
