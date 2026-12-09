#requires -Version 7.6
#requires -RunAsAdministrator
[CmdletBinding()]
param([string]$PublicKey, [string]$AdministratorName,
    [ValidateSet('Prepare','Uninstall')][string]$Action='Prepare')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'modules/Keys.ps1')
. (Join-Path $PSScriptRoot 'modules/Ownership.ps1')
. (Join-Path $PSScriptRoot 'modules/Firewall.ps1')
. (Join-Path $PSScriptRoot 'modules/Service.ps1')
. (Join-Path $PSScriptRoot 'modules/Preparation.ps1')

$mutex = [Threading.Mutex]::new($false, 'Global\ExamLab-RecoverySSH-Install')
$locked = $false
try {
    try { $locked = $mutex.WaitOne([TimeSpan]::FromSeconds(10)) }
    catch [Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { throw 'Уже выполняется другая настройка OpenSSH ExamLab.' }
    if ($Action -ceq 'Uninstall') { Remove-ExamLabManagedSsh; return }
    if (-not $PublicKey -or -not $AdministratorName) { throw 'Для подготовки нужны открытый ключ оператора и имя администратора.' }
    $fingerprint = Invoke-ExamLabOpenSshPreparation $PublicKey $AdministratorName
    [pscustomobject]@{ Port = 22; HostKeyFingerprint = $fingerprint; AdministratorName=$AdministratorName }
} finally {
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
