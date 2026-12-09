
Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$path = Join-Path $PSScriptRoot '../../../windows/lti/ExamLab.LtiCertificate.ps1'
$errors = $null
$source = (Get-ExamLabTestAst ($path) ([ref]$null) ([ref]$errors))
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($name in 'Assert-LtiPilotGuest','Assert-LtiPilotKey','Get-LtiPilotProofOrigin',
    'Get-LtiPilotCertificateHash','Assert-LtiPilotCertificate') {
    $definition = $source.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
    }, $true)
    . ([ScriptBlock]::Create($definition.Extent.Text))
}
$guest = [pscustomobject]@{
    ExamId='trial-1'; GuestSessionId=('a' * 64); GuestSid='S-1-5-21-1-2-3-1001'
}
Assert-LtiPilotGuest $guest 'trial-1' ('a' * 64)
foreach ($target in @(
    @($null, 'trial-1', ('a' * 64)),
    @($guest, 'trial-2', ('a' * 64)),
    @($guest, 'trial-1', ('b' * 64)),
    @($guest, 'file-trace-trial', ('a' * 64))
)) {
    $refused = $false
    try { Assert-LtiPilotGuest @target }
    catch { $refused = $_.Exception.Message -like '*сеанс Shared PC Guest*не подтверждён*' }
    if (-not $refused) { throw 'Проба приняла неподтверждённое назначение или сеанс.' }
}

$key = [pscustomobject]@{
    IsMachineKey=$true; IsEphemeral=$false
    Algorithm=[Security.Cryptography.CngAlgorithm]::Rsa; KeySize=2048
    Provider=[Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
    ExportPolicy=[Security.Cryptography.CngExportPolicies]::None
    KeyUsage=[Security.Cryptography.CngKeyUsages]::Signing
}
Assert-LtiPilotKey $key
$key.ExportPolicy = [Security.Cryptography.CngExportPolicies]::AllowExport
$refused = $false
try { Assert-LtiPilotKey $key }
catch { $refused = $_.Exception.Message -like '*Параметры собственного ключа*не подтверждены*' }
if (-not $refused) { throw 'Проба приняла экспортируемый ключ.' }

$origin = 'https://10.135.250.231:21655'
if ((Get-LtiPilotProofOrigin $origin) -cne $origin) { throw 'Пробный HTTPS origin изменился.' }
foreach ($invalid in 'https://10.135.250.231', 'https://10.135.250.231:443', 'https://10.135.250.231:21655/proof',
    'http://10.135.250.231:21655', 'https://*.example.org:21655') {
    $refused = $false
    try { $null = Get-LtiPilotProofOrigin $invalid }
    catch { $refused = $_.Exception.Message -like 'Нужен точный HTTPS origin*' }
    if (-not $refused) { throw "Проба приняла неоднозначный origin $invalid." }
}

$caKey = [Security.Cryptography.RSA]::Create(2048)
$leafKey = [Security.Cryptography.RSA]::Create(2048)
try {
    $hashAlgorithm = [Security.Cryptography.HashAlgorithmName]::SHA256
    $padding = [Security.Cryptography.RSASignaturePadding]::Pkcs1
    $caRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=ExamLab test CA', $caKey, $hashAlgorithm, $padding)
    $caRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $now = [DateTimeOffset]::UtcNow
    $issuer = $caRequest.CreateSelfSigned($now.AddHours(-1), $now.AddHours(1))
    try {
        $leafRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=ExamLab Guest', $leafKey, $hashAlgorithm, $padding)
        $eku = [Security.Cryptography.OidCollection]::new()
        $null = $eku.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.2'))
        $leafRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($eku, $true))
        $leafRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
            [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true))
        $leaf = $leafRequest.Create($issuer, $now.AddMinutes(-1), $now.AddMinutes(15), [byte[]]@(17))
        try {
            $pin = Get-LtiPilotCertificateHash $issuer
            if (@(Assert-LtiPilotCertificate $leaf $issuer $pin 'ExamLab Guest').Count) {
                throw 'Сверка цепочки не должна дописывать значения в ответ установки.'
            }
            $refused = $false
            try { Assert-LtiPilotCertificate $leaf $issuer ('0' * 64) 'ExamLab Guest' }
            catch { $refused = $_.Exception.Message -like 'Сертификат пробы, издатель*не подтверждены*' }
            if (-not $refused) { throw 'Проба приняла сертификат от незакреплённой CA.' }
        } finally { $leaf.Dispose() }
    } finally { $issuer.Dispose() }
} finally {
    $leafKey.Dispose()
    $caKey.Dispose()
}

$native = $source.Find({
    param($node)
    $node -is [Management.Automation.Language.StringConstantExpressionAst] -and
        $node.StringConstantType -eq 'SingleQuotedHereString' -and $node.Value.Contains('NCryptSetProperty')
}, $true)
Add-Type -TypeDefinition $native.Value
'PASS: сверка назначения и Guest, параметры ключа, pin CA, точный origin и компиляция CNG-вызова. Windows API не вызывались.'
