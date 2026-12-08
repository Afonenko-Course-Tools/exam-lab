#requires -Version 7.6
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ([Environment]::UserName -cnotmatch '\Ashpctac[a-f0-9]{5}\z') { exit 0 }

function Test-ExamLabBrowserCertificate([string]$Origin, $Issuer) {
    $policy = Get-ItemPropertyValue `
        -LiteralPath 'HKCU:\Software\Policies\Microsoft\Edge\AutoSelectCertificateForUrls' `
        -Name '1' -ErrorAction SilentlyContinue
    if (-not $policy) { return $false }
    $selection = $policy | ConvertFrom-Json
    $nameType = [Security.Cryptography.X509Certificates.X509NameType]::SimpleName
    $issuerName = $Issuer.GetNameInfo($nameType, $false)
    if ($selection.pattern -cne $Origin -or $selection.filter.SUBJECT.CN -cne 'ExamLab Guest' -or
        $selection.filter.ISSUER.CN -cne $issuerName) { return $false }

    $store = [Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')
    try {
        $store.Open('ReadOnly')
        $certificates = $store.Certificates
        try {
            $now = [DateTime]::Now
            $eligibleCount = 0
            foreach ($certificate in $certificates) {
                if (-not $certificate.HasPrivateKey -or $certificate.NotBefore -gt $now -or $certificate.NotAfter -le $now -or
                    $certificate.GetNameInfo($nameType, $false) -cne 'ExamLab Guest' -or
                    $certificate.GetNameInfo($nameType, $true) -ine $issuerName) { continue }
                $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
                try {
                    $chain.ChainPolicy.TrustMode = 'CustomRootTrust'
                    $chain.ChainPolicy.RevocationMode = 'NoCheck'
                    $chain.ChainPolicy.DisableCertificateDownloads = $true
                    $null = $chain.ChainPolicy.CustomTrustStore.Add($Issuer)
                    $null = $chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.2'))
                    if (-not $chain.Build($certificate) -or $chain.ChainElements.Count -ne 2) { continue }
                } finally { $chain.Dispose() }
                try {
                    $key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate)
                    if (-not $key) { continue }
                    try {
                        if ($key -isnot [Security.Cryptography.RSACng] -or -not $key.Key.IsMachineKey -or
                            $key.Key.KeyName -cnotmatch '\AExamLab-Lti-[a-f0-9]{32}\z' -or
                            $key.Key.ExportPolicy -ne [Security.Cryptography.CngExportPolicies]::None) { continue }
                        $challenge = [Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
                        $null = $key.SignData($challenge, [Security.Cryptography.HashAlgorithmName]::SHA256,
                            [Security.Cryptography.RSASignaturePadding]::Pkcs1)
                        $eligibleCount++
                    } finally { $key.Dispose() }
                } catch [Security.Cryptography.CryptographicException] { continue }
            }
            return $eligibleCount -eq 1
        } finally { foreach ($certificate in $certificates) { $certificate.Dispose() } }
    } finally { $store.Dispose() }
    return $false
}

try {
    $configuration = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'lti-client.json') -Raw | ConvertFrom-Json
    $issuerBytes = [IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'lti-client-ca.cer'))
    $issuerHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($issuerBytes))
    if ($configuration -and $configuration.proofOrigin -is [string] -and $configuration.issuerSha256 -ieq $issuerHash) {
        $issuer = [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificate($issuerBytes)
        try {
            $clock = [Diagnostics.Stopwatch]::StartNew()
            do {
                try { if (Test-ExamLabBrowserCertificate $configuration.proofOrigin $issuer) { exit 0 } }
                catch { }
                Start-Sleep -Milliseconds 500
            } while ($clock.Elapsed.TotalSeconds -lt 30)
        } finally { $issuer.Dispose() }
    }
} catch { }

$message = 'Рабочее место ещё не подтвердило вход Guest. Повторите запуск ярлыка или сообщите преподавателю.'
try { $null = (New-Object -ComObject WScript.Shell).Popup($message, 12, 'ExamLab', 48) }
catch { Write-Host $message }
exit 1
