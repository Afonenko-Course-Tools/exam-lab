#requires -Version 7.6
[CmdletBinding(DefaultParameterSetName='Prepare')]
param(
    [Parameter(Mandatory, ParameterSetName='Prepare')]
    [Parameter(Mandatory, ParameterSetName='Install')]
    [ValidatePattern('\A[A-Za-z0-9._-]{1,64}\z')][string]$ExamId,
    [Parameter(Mandatory, ParameterSetName='Prepare')]
    [Parameter(Mandatory, ParameterSetName='Install')]
    [ValidatePattern('\A[a-f0-9]{64}\z')][string]$GuestSessionId,
    [Parameter(Mandatory, ParameterSetName='Install')][string]$CertificatePath,
    [Parameter(Mandatory, ParameterSetName='Install')][string]$IssuerPath,
    [Parameter(Mandatory, ParameterSetName='Install')]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$IssuerSha256,
    [Parameter(Mandatory, ParameterSetName='Install')][string]$ProofOrigin,
    [Parameter(Mandatory, ParameterSetName='Remove')][switch]$Remove
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not $IsWindows -or -not [Environment]::Is64BitProcess) { throw 'Нужна Windows и PowerShell 7 x64.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    if (-not $identity.IsSystem) { throw 'Проба требует локального запуска от SYSTEM.' }
} finally { $identity.Dispose() }

$code = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ExamLab'
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ExamLab'
$core = Join-Path $code 'ExamLabMaintenance.Core.ps1'
$localAccounts = Join-Path $code 'ExamLab.LocalAccounts.ps1'
foreach ($path in $code, $PSCommandPath, $core, $localAccounts) {
    if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Reparse point: $path"
    }
}
$localAccountsSource = [IO.File]::ReadAllText($localAccounts).Replace("`r`n", "`n")
$localAccountsHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($localAccountsSource)))
if ($localAccountsHash -cne '878916593CF413CC26E8053D70932476892895E790E4D82B059D06F22B89D7E2') {
    throw 'Не подтверждён SHA-256 установленного ExamLab.LocalAccounts.ps1.'
}
. ([ScriptBlock]::Create($localAccountsSource))
. $core
Assert-ExamLabProtectedPath $code -Readable
Assert-ExamLabProtectedPath $PSCommandPath -Readable
Assert-ExamLabProtectedPath $core -Readable
Assert-ExamLabProtectedPath $data
$certificateHelper = Join-Path $PSScriptRoot 'ExamLab.LtiCertificate.ps1'
$controllerHelper = Join-Path $code 'ExamLab.Controller.psm1'
Assert-ExamLabProtectedPath $PSScriptRoot -Readable
Assert-ExamLabProtectedPath $certificateHelper -Readable
Assert-ExamLabProtectedPath $controllerHelper -Readable
. $certificateHelper
Import-Module $controllerHelper -Scope Local
$lockPath = Join-Path $data 'operation.lock'
Assert-ExamLabProtectedPath $lockPath
$statePath = Join-Path $data 'lti-key-pilot.json'
$controllerStatePath = Join-Path $data 'controller-state.json'
$policyPath = 'Software\Policies\Microsoft\Edge\AutoSelectCertificateForUrls'
$provider = [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
$openOptions = [Security.Cryptography.CngKeyOpenOptions]::MachineKey -bor [Security.Cryptography.CngKeyOpenOptions]::Silent
$lock = [IO.File]::Open($lockPath, 'Open', 'ReadWrite', 'None')
try {
    $state = if (Test-Path -LiteralPath $statePath) { Read-ExamLabProtectedJson $statePath }
    if ($state -and ($state.Schema -ne 1 -or $state.KeyName -cnotmatch '\AExamLab-LtiPilot-[a-f0-9]{32}\z' -or
        $state.GuestSid -cnotmatch '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\z' -or
        ($state.CertificateSha256 -and $state.CertificateSha256 -cnotmatch '\A[A-F0-9]{64}\z'))) {
        throw 'Учёт ключа пробы LTI недостоверен.'
    }
    if ($Remove) {
        if ($state) { Remove-LtiPilotProof $state $policyPath $statePath $provider $openOptions }
        return
    }
    $module = Join-Path $code 'ExamLab.psm1'
    Assert-ExamLabProtectedPath $module -Readable
    Import-Module $module -Force
    $guest = Get-LtiPilotGuest $controllerStatePath
    Assert-LtiPilotGuest $guest $ExamId $GuestSessionId
    Initialize-LtiPilotNative
    if ($PSCmdlet.ParameterSetName -ceq 'Install') {
        if (-not $state -or $state.GuestSessionId -cne $guest.GuestSessionId -or $state.GuestSid -cne $guest.GuestSid -or
            $state.ExamId -cne $guest.ExamId -or $state.DeviceId -cne $guest.DeviceId -or
            $state.Revision -ne $guest.Revision -or $state.BootUtc -cne $guest.BootUtc) {
            throw 'Ключ пробы не относится к текущему подтверждённому Guest.'
        }
        $origin = Get-LtiPilotProofOrigin $ProofOrigin
        Assert-ExamLabProtectedPath $CertificatePath
        Assert-ExamLabProtectedPath $IssuerPath
        $certificate = [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificateFromFile($CertificatePath)
        try {
            $issuer = [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificateFromFile($IssuerPath)
            try {
                Assert-LtiPilotCertificate $certificate $issuer $IssuerSha256 'ExamLab Guest'
                $mutationStarted = $false
                try {
                    $installInputs = @($state, $guest, $certificate, $issuer, $origin, $policyPath, $statePath, $provider, $openOptions)
                    Install-LtiPilotGuestCertificate @installInputs -MutationStarted ([ref]$mutationStarted)
                    Assert-LtiPilotGuest (Get-LtiPilotGuest $controllerStatePath) $ExamId $GuestSessionId
                } catch {
                    $failure = $_
                    if ($mutationStarted) {
                        try { Remove-LtiPilotProof $state $policyPath $statePath $provider $openOptions }
                        catch { Write-Warning "Неполная очистка пробы LTI. $($_.Exception.Message)" }
                    }
                    throw $failure
                }
                [pscustomobject]@{ certId=$IssuerSha256.ToLowerInvariant() + ':' + $certificate.SerialNumber; origin=$origin }
            } finally { $issuer.Dispose() }
        } finally { $certificate.Dispose() }
        return
    }
    if ($state) { throw 'Сначала удалите существующий ключ пробы LTI из защищённого учёта.' }

    $keyName = 'ExamLab-LtiPilot-' + [Guid]::NewGuid().ToString('N')
    if ([Security.Cryptography.CngKey]::Exists($keyName, $provider, $openOptions)) {
        throw 'Имя контейнера пробы LTI уже занято.'
    }
    $state = [ordered]@{
        Schema=1; KeyName=$keyName; GuestSid=$guest.GuestSid; ExamId=$guest.ExamId; DeviceId=$guest.DeviceId
        Revision=$guest.Revision; BootUtc=$guest.BootUtc; GuestSessionId=$guest.GuestSessionId
        CertificateSha256=$null; PolicyValue=$null
    }
    Write-ExamLabMaintenanceJson $statePath $state
    $key = New-LtiMachineKey $keyName $provider
    try {
        $csr = New-LtiCertificateRequest $key
        Assert-LtiPilotGuest (Get-LtiPilotGuest $controllerStatePath) $ExamId $GuestSessionId
        Set-LtiPilotKeyAccess $key $guest.GuestSid
        Assert-LtiPilotGuest (Get-LtiPilotGuest $controllerStatePath) $ExamId $GuestSessionId
    } catch {
        $key.Delete()
        [IO.File]::Delete($statePath)
        throw
    } finally { $key.Dispose() }
    [pscustomobject]@{
        examId=$guest.ExamId; deviceId=$guest.DeviceId; revision=$guest.Revision
        bootUtc=$guest.BootUtc; guestSessionId=$guest.GuestSessionId; csr=$csr
    }
} finally { $lock.Dispose() }
