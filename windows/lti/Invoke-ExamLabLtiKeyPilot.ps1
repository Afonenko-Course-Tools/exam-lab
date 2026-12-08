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

function Assert-LtiPilotGuest($Guest, [string]$Exam, [string]$SessionId) {
    if (-not $Guest -or $Exam -clike 'file-trace-*' -or
        $Guest.ExamId -cne $Exam -or $Guest.GuestSessionId -cne $SessionId -or
        $Guest.GuestSid -cnotmatch '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\z') {
        throw 'Точный текущий сеанс Shared PC Guest для этой пробы не подтверждён.'
    }
}

function Assert-LtiPilotKey($Key) {
    if (-not $Key.IsMachineKey -or $Key.IsEphemeral -or
        $Key.Provider -ne [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider -or
        $Key.Algorithm -ne [Security.Cryptography.CngAlgorithm]::Rsa -or $Key.KeySize -lt 2048 -or
        $Key.ExportPolicy -ne [Security.Cryptography.CngExportPolicies]::None -or
        $Key.KeyUsage -ne [Security.Cryptography.CngKeyUsages]::Signing) {
        throw 'Параметры собственного ключа пробы LTI не подтверждены.'
    }
}

function Initialize-LtiPilotNative {
    if (-not ('ExamLabLtiKeyPilot' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;

public static class ExamLabLtiKeyPilot {
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int NCryptSetProperty(SafeNCryptKeyHandle key, string property,
        byte[] value, int valueSize, uint flags);

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr CertOpenStore(IntPtr provider, uint encoding,
        IntPtr cryptProvider, uint flags, string store);

    [DllImport("crypt32.dll", ExactSpelling = true)]
    private static extern bool CertCloseStore(IntPtr store, uint flags);

    public static X509Store OpenGuestPersonalStore(string sid) {
        // CERT_STORE_PROV_SYSTEM_W and CERT_SYSTEM_STORE_USERS.
        IntPtr store = CertOpenStore((IntPtr)10, 0, IntPtr.Zero, 0x00060000, sid + "\\MY");
        if (store == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try { return new X509Store(store); }
        finally { CertCloseStore(store, 0); }
    }
}
'@
    }
}

function Set-LtiPilotKeyAccess($Key, [string]$GuestSid) {
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;$GuestSid)")
    $encoded = [byte[]]::new($descriptor.BinaryLength)
    $descriptor.GetBinaryForm($encoded, 0)
    $handle = $Key.Handle
    try {
        # DACL_SECURITY_INFORMATION | NCRYPT_PERSIST_FLAG
        $status = [ExamLabLtiKeyPilot]::NCryptSetProperty($handle, 'Security Descr', $encoded, $encoded.Length, [uint32]2147483652)
        if ($status -ne 0) { throw ('CNG не сохранил DACL своего ключа (0x{0:X8}).' -f $status) }
    } finally { $handle.Dispose() }
}

function Get-LtiPilotCertificateHash($Certificate) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Certificate.RawData))
}

function Assert-LtiPilotCertificate($Certificate, $Issuer, [string]$Pin, [string]$Subject) {
    if ((Get-LtiPilotCertificateHash $Issuer) -ine $Pin -or $Certificate.HasPrivateKey -or
        $Certificate.Subject -cne "CN=$Subject" -or $Certificate.SerialNumber -cnotmatch '\A(?:[A-F0-9]{2}){1,20}\z' -or
        ($Certificate.NotAfter - $Certificate.NotBefore).TotalMinutes -gt 31) {
        throw 'Сертификат пробы, издатель или срок действия не подтверждены.'
    }
    $clientAuth = '1.3.6.1.5.5.7.3.2'
    $eku = $Certificate.Extensions['2.5.29.37']
    $usage = $Certificate.Extensions['2.5.29.15']
    if (-not $eku -or @($eku.EnhancedKeyUsages).Count -ne 1 -or $eku.EnhancedKeyUsages[0].Value -cne $clientAuth -or
        -not $usage -or $usage.KeyUsages -ne [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature) {
        throw 'Сертификат пробы должен разрешать только клиентскую подпись TLS.'
    }
    $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
    try {
        $chain.ChainPolicy.TrustMode = 'CustomRootTrust'
        $chain.ChainPolicy.RevocationMode = 'NoCheck'
        $chain.ChainPolicy.DisableCertificateDownloads = $true
        $null = $chain.ChainPolicy.CustomTrustStore.Add($Issuer)
        $null = $chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new($clientAuth))
        if (-not $chain.Build($Certificate) -or $chain.ChainElements.Count -ne 2 -or
            (Get-LtiPilotCertificateHash $chain.ChainElements[1].Certificate) -ine $Pin) {
            throw 'Короткоживущий сертификат не проверен выделенной CA пробы.'
        }
    } finally { $chain.Dispose() }
}

function Get-LtiPilotProofOrigin([string]$Origin) {
    if ($Origin -cnotmatch '\Ahttps://[a-z0-9][a-z0-9.-]*:[1-9][0-9]{0,4}\z') {
        throw 'Нужен точный HTTPS origin пробы с отдельным портом.'
    }
    $uri = [Uri]::new($Origin, [UriKind]::Absolute)
    if ($uri.IsDefaultPort -or $uri.HostNameType -notin 'Dns','IPv4' -or
        $Origin -cne $uri.GetLeftPart([UriPartial]::Authority)) {
        throw 'Нужен точный HTTPS origin пробы с отдельным портом.'
    }
    $Origin
}

function Get-LtiPilotGuest([string]$ControllerStatePath) {
    $guest = Get-ExamLabControllerGuestBinding
    if (-not $guest) { return }
    $assignment = (Read-ExamLabProtectedJson $ControllerStatePath).Assignment
    if (-not $assignment -or $assignment.mode -cne 'exam' -or $assignment.revision -ne $guest.Revision) { return }
    [pscustomobject]@{
        ExamId=$assignment.examId; DeviceId=$assignment.deviceId; Revision=$guest.Revision
        BootUtc=$guest.BootUtc; GuestSessionId=$guest.GuestSessionId; GuestSid=$guest.GuestSid
    }
}

function Install-LtiPilotGuestCertificate($State, $Guest, $Certificate, $Issuer, [string]$Origin,
    [string]$PolicyPath, [string]$StatePath, $Provider, $OpenOptions, [ref]$MutationStarted) {
    $machinePolicy = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($PolicyPath)
    if ($machinePolicy) {
        try {
            if ($machinePolicy.ValueCount) { throw 'Присутствует машинная политика выбора сертификатов Edge.' }
        } finally { $machinePolicy.Dispose() }
    }
    $hive = [Microsoft.Win32.Registry]::Users.OpenSubKey($Guest.GuestSid, $true)
    if (-not $hive) { throw 'Профиль подтверждённого Guest не загружен.' }
    $store = $null
    try {
        $issuerName = $Issuer.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
        if (-not $issuerName) { throw 'Не подтверждено имя выделенной CA для фильтра Edge.' }
        $policyValue = [ordered]@{
            pattern=$Origin; filter=[ordered]@{ ISSUER=@{ CN=$issuerName }; SUBJECT=@{ CN='ExamLab Guest' } }
        } | ConvertTo-Json -Compress -Depth 4
        $hash = Get-LtiPilotCertificateHash $Certificate
        $store = [ExamLabLtiKeyPilot]::OpenGuestPersonalStore($Guest.GuestSid)
        foreach ($candidate in $store.Certificates) {
            try {
                $nameType = [Security.Cryptography.X509Certificates.X509NameType]::SimpleName
                if ($candidate.GetNameInfo($nameType, $true) -ieq $issuerName -and
                    $candidate.GetNameInfo($nameType, $false) -ieq 'ExamLab Guest' -and
                    (-not $State.CertificateSha256 -or (Get-LtiPilotCertificateHash $candidate) -cne $State.CertificateSha256)) {
                    throw 'В профиле Guest есть другой сертификат, подходящий под фильтр пробы Edge.'
                }
            } finally { $candidate.Dispose() }
        }
        $policy = $hive.OpenSubKey($PolicyPath)
        if ($policy) {
            try {
                if ($policy.ValueCount -and ($policy.ValueCount -ne 1 -or -not $State.PolicyValue -or
                    $policy.GetValue('1') -cne $State.PolicyValue)) { throw 'В профиле Guest есть другая политика Edge.' }
            } finally { $policy.Dispose() }
        }
        if ($State.CertificateSha256 -and ($State.CertificateSha256 -cne $hash -or $State.PolicyValue -cne $policyValue)) {
            throw 'В пробе уже записан другой сертификат или адрес Edge.'
        }
        $key = [Security.Cryptography.CngKey]::Open($State.KeyName, $Provider, $OpenOptions)
        try {
            Assert-LtiPilotKey $key
            $rsa = [Security.Cryptography.RSACng]::new($key)
            try {
                $associated = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($Certificate, $rsa)
                try {
                    $State.CertificateSha256 = $hash
                    $State.PolicyValue = $policyValue
                    Write-ExamLabMaintenanceJson $StatePath $State
                    $MutationStarted.Value = $true
                    $store.Add($associated)
                    $stored = $store.Certificates.Find('FindByThumbprint', $associated.Thumbprint, $false)
                    try {
                        if ($stored.Count -ne 1 -or -not $stored[0].HasPrivateKey) {
                            throw 'В личном хранилище Guest не подтверждён установленный сертификат с ключом.'
                        }
                        $readback = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($stored[0])
                        try {
                            if ($readback -isnot [Security.Cryptography.RSACng] -or $readback.Key.KeyName -cne $State.KeyName) {
                                throw 'Сертификат Guest не ссылается на записанный машинный ключ.'
                            }
                        } finally { if ($readback) { $readback.Dispose() } }
                    } finally { foreach ($entry in $stored) { $entry.Dispose() } }
                    $policy = $hive.CreateSubKey($PolicyPath)
                    try {
                        $policy.SetValue('1', $policyValue, 'String')
                        if ($policy.GetValue('1') -cne $policyValue) { throw 'Пользовательская политика Edge не подтверждена.' }
                    } finally { $policy.Dispose() }
                } finally { $associated.Dispose() }
            } finally { $rsa.Dispose() }
        } finally { $key.Dispose() }
    } finally {
        if ($store) { $store.Dispose() }
        $hive.Dispose()
    }
}

function Remove-LtiPilotGuestCertificate($State, [string]$PolicyPath) {
    if (-not $State.CertificateSha256) { return }
    $hive = [Microsoft.Win32.Registry]::Users.OpenSubKey($State.GuestSid)
    if (-not $hive) {
        $profile = Get-CimInstance Win32_UserProfile -Filter "SID='$($State.GuestSid)'" -OperationTimeoutSec 10
        if ($profile) { throw 'Ключ отозван. Для удаления публичного сертификата и пробного правила нужен загруженный профиль.' }
        return
    }
    $hive.Dispose()
    $store = [ExamLabLtiKeyPilot]::OpenGuestPersonalStore($State.GuestSid)
    try {
        foreach ($candidate in $store.Certificates) {
            try {
                if ((Get-LtiPilotCertificateHash $candidate) -ceq $State.CertificateSha256) { $store.Remove($candidate) }
            } finally { $candidate.Dispose() }
        }
    } finally { $store.Dispose() }
    $policy = [Microsoft.Win32.Registry]::Users.OpenSubKey("$($State.GuestSid)\$PolicyPath", $true)
    if ($policy) {
        try {
            if ($policy.GetValue('1') -ceq $State.PolicyValue) { $policy.DeleteValue('1', $false) }
        } finally { $policy.Dispose() }
    }
}

function Remove-LtiPilotProof($State, [string]$PolicyPath, [string]$StatePath, $Provider, $OpenOptions) {
    if ([Security.Cryptography.CngKey]::Exists($State.KeyName, $Provider, $OpenOptions)) {
        $key = [Security.Cryptography.CngKey]::Open($State.KeyName, $Provider, $OpenOptions)
        try {
            Assert-LtiPilotKey $key
            $key.Delete()
        } finally { $key.Dispose() }
    }
    if ($State.CertificateSha256) {
        Initialize-LtiPilotNative
        Remove-LtiPilotGuestCertificate $State $PolicyPath
    }
    [IO.File]::Delete($StatePath)
}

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
    $parameters = [Security.Cryptography.CngKeyCreationParameters]::new()
    $parameters.Provider = $provider
    $parameters.KeyCreationOptions = [Security.Cryptography.CngKeyCreationOptions]::MachineKey
    $parameters.KeyUsage = [Security.Cryptography.CngKeyUsages]::Signing
    $parameters.ExportPolicy = [Security.Cryptography.CngExportPolicies]::None
    $parameters.Parameters.Add([Security.Cryptography.CngProperty]::new(
        'Length', [BitConverter]::GetBytes([int]2048), [Security.Cryptography.CngPropertyOptions]::None))
    $key = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::Rsa, $keyName, $parameters)
    try {
        Assert-LtiPilotKey $key
        $rsa = [Security.Cryptography.RSACng]::new($key)
        try {
            $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
                'CN=ExamLab Guest', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256,
                [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $usages = [Security.Cryptography.OidCollection]::new()
            $null = $usages.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.2'))
            $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new(
                $usages, $true))
            $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
                [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true))
            $csr = $request.CreateSigningRequestPem()
        } finally { $rsa.Dispose() }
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
