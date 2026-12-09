$ErrorActionPreference = 'Stop'
$helper = Join-Path $PSScriptRoot '../../../setup/remote/winrm/Prepare-ExamLabWinRM.ps1'
$events = [Collections.Generic.List[string]]::new()
$fakeRules = @{}
$fakeService = [pscustomobject]@{ Status='Stopped'; StartType='Manual' }
$scope = @{ Existing=$true; Reject=$false }

function Get-Service { $fakeService }
function Test-Path { $scope.Existing }
function Get-ChildItem { if ($scope.Existing) { 'saved listener' } }
function Get-NetFirewallProfile { [pscustomobject]@{ Enabled='True' } }
function Get-NetFirewallRule {
    [CmdletBinding()]param([string[]]$Name, $PolicyStore)
    foreach ($pattern in $Name) {
        $fakeRules.Values | Where-Object { $_.Name -like $pattern }
    }
}
function New-NetFirewallRule($Name, $Action, $RemoteAddress, $LocalPort, $Service, $DisplayName, $Direction, $Protocol, $Profile) {
    $fakeRules[$Name] = [pscustomobject]@{
        Name=$Name; Action=$Action; Enabled='True'; RemoteAddress=$RemoteAddress; LocalPort=$LocalPort
        Service=if ($Service) { $Service } else { 'Any' }
        LocalAddress='Any'; RemotePort='Any'; Direction=$Direction; Protocol=$Protocol; Profile=$Profile
        Program='Any'; InterfaceAlias='Any'; InterfaceType='Any'
    }
    $events.Add($Name)
}
function Remove-NetFirewallRule($Name) { $fakeRules.Remove($Name) }
function Get-NetFirewallPortFilter { process { $_ } }
function Get-NetFirewallAddressFilter { process { $_ } }
function Get-NetFirewallServiceFilter { process { $_ } }
function Get-NetFirewallApplicationFilter { process { $_ } }
function Get-NetFirewallInterfaceTypeFilter { process { $_ } }
function Get-NetFirewallInterfaceFilter { process { $_ } }
function Set-Service($Name, $StartupType) { $fakeService.StartType = $StartupType }
function Start-Service($Name) { $fakeService.Status = 'Running'; $events.Add('Start') }
function Stop-Service($Name) { $fakeService.Status = 'Stopped'; $events.Add('Stop') }
function Get-WSManInstance {
    param($ResourceURI, [switch]$Enumerate)
    switch ($ResourceURI) {
        'winrm/config/service/auth' { [pscustomobject]@{ Basic='false'; Negotiate='true' } }
        'winrm/config/service' { [pscustomobject]@{ AllowUnencrypted='false' } }
        'winrm/config/winrs' { [pscustomobject]@{ AllowRemoteShellAccess='true' } }
        'winrm/config/Listener' {
            if ($scope.Existing) {
                [pscustomobject]@{ Transport='HTTP'; Port='5985'; Enabled='true' }
            }
        }
    }
}
function New-WSManInstance { $events.Add('NewListener') }
function Test-WSMan { if ($scope.Reject) { throw 'Simulated listener failure' } }

$result = & $helper -PassThru
if ($result.Status -ne 'ExistingListener' -or $events.Count) {
    throw 'The regular installer must keep its observation-only behavior for an existing listener.'
}

$result = & $helper -EnsureAccess -PassThru
$expected = 'ExamLab-WinRM-ServiceBlock,ExamLab-WinRM-Block,ExamLab-WinRM-Allow,Start'
if ($result.Status -ne 'ExistingListenerReady' -or ($events -join ',') -ne $expected) {
    throw 'The existing listener must start after source restrictions are active.'
}

$events.Clear()
$result = & $helper -EnsureAccess -PassThru
if ($result.Status -ne 'ExistingListenerReady' -or $events.Count) {
    throw 'A repeat must reuse the listener and rules.'
}

$events.Clear()
$fakeRules.Clear()
$fakeService.Status = 'Stopped'
$fakeService.StartType = 'Manual'
$scope.Reject = $true
$result = & $helper -EnsureAccess -PassThru
if ($result.Status -ne 'ReviewRequired' -or $fakeService.Status -ne 'Stopped' -or
    $fakeService.StartType -ne 'Manual' -or $fakeRules.Count -or $events[-1] -ne 'Stop') {
    throw 'A failed start must restore the service and remove the rules created by this attempt.'
}

$scope.Existing = $false
$scope.Reject = $false
$events.Clear()
$result = & $helper -EnsureAccess -PassThru
$expected = 'ExamLab-WinRM-Block,ExamLab-WinRM-Allow,Start,NewListener'
if ($result.Status -ne 'Configured' -or ($events -join ',') -ne $expected) {
    throw 'A clean PC must create only the scoped listener and rules.'
}
'PASS: existing listener repair, repeat, rollback, and fresh configuration (mock Windows cmdlets).'
