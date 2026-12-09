$ErrorActionPreference = 'Stop'
$action = $env:EXAMLAB_ACCESS_ACTION
if ($action -and $action -ine 'disable') { throw 'Supported argument: disable' }

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Right-click this file and select Run as administrator.'
}

$diagnostics = Join-Path $PSScriptRoot 'Set-ExamLabDiagnosticAccess.ps1'
if ($action -ieq 'disable') {
    & $diagnostics -Action Disable
    exit 0
}

$vm = [ipaddress]'10.135.250.231'
$route = Find-NetRoute -RemoteIPAddress $vm.IPAddressToString | Where-Object IPAddress
if (-not $route) { throw 'No IPv4 route to the ExamLab VM.' }
$random = [byte[]]::new(18)
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($random) }
finally { $rng.Dispose() }
$displayPassword = 'Ed7!' + [Convert]::ToBase64String($random)
$password = ConvertTo-SecureString $displayPassword -AsPlainText -Force
try {
    $winrm = & (Join-Path $PSScriptRoot '../winrm/Prepare-ExamLabWinRM.ps1') -EnsureAccess -PassThru
    if ($winrm.Status -eq 'ReviewRequired') { throw $winrm.Error }
    $access = & $diagnostics -Action Enable -SourceIPv4 $vm -Password $password
    Write-Host "Computer: $env:COMPUTERNAME"
    Write-Host "IPv4: $($route.IPAddress -join ', ')"
    Write-Host "Account: $($access.Account)"
    Write-Host "Access expires (UTC): $($access.ExpiresUtc)"
    Write-Host "Temporary password: $displayPassword"
    Write-Host 'Send the computer name and IPv4 to the ExamLab operator. Share the temporary password separately.'
} finally {
    $password.Dispose()
    [Array]::Clear($random, 0, $random.Length)
}

exit 0
