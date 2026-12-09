#requires -Version 7.6
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Import-Module (Join-Path $PSScriptRoot '../windows/ExamLab.Controller.psm1') -Force
. (Join-Path $PSScriptRoot '../windows/lti/ExamLab.LtiClient.ps1')
Add-Type -TypeDefinition @'
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

public sealed class LtiTestTransport : HttpMessageHandler {
    public HttpStatusCode Status = HttpStatusCode.OK;
    public string Body = "{\"leaf\":\"AQI=\",\"issuer\":\"AwQ=\"}";
    public string Destination;
    public string Method;
    public string Authorization;
    public string Content;

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) {
        Destination = request.RequestUri.AbsoluteUri;
        Method = request.Method.Method;
        Authorization = request.Headers.Authorization.ToString();
        Content = await request.Content.ReadAsStringAsync(token);
        return new HttpResponseMessage(Status) { Content = new StringContent(Body, Encoding.UTF8, "application/json") };
    }
}
'@

$configuration = [pscustomobject]@{url='https://controller.example.test:21650/exam/v1/poll'; deviceId='seat-1'; token='synthetic'}
$proof = [pscustomobject]@{
    DeviceId='seat-1'; ExamId='trial-1'; Revision=8; BootUtc='2026-12-08T06:00:00.001Z'
    GuestSessionId=('a' * 64); GuestSid='S-1-5-21-1-2-3-1001'; Csr="-----BEGIN CERTIFICATE REQUEST-----`nZGF0YQ==`n-----END CERTIFICATE REQUEST-----"
}
$guest = $proof.PSObject.Copy()
if (-not (Test-ExamLabLtiProofOwner $proof $guest)) { throw 'Точный владелец запроса не подтверждён.' }
foreach ($name in 'DeviceId', 'ExamId', 'Revision', 'BootUtc', 'GuestSessionId', 'GuestSid') {
    $different = $guest.PSObject.Copy()
    $different.$name = 'other'
    if (Test-ExamLabLtiProofOwner $proof $different) { throw "Параметр владельца $name проигнорирован." }
}

$transport = [LtiTestTransport]::new()
$client = [Net.Http.HttpClient]::new($transport)
try {
    $issued = Invoke-ControllerLtiCertificate $client $configuration $proof
    $request = $transport.Content | ConvertFrom-Json -AsHashtable -DateKind String
    if ($transport.Destination -cne 'https://controller.example.test:21650/exam/v1/lti-certificate' -or
        $transport.Method -cne 'POST' -or $transport.Authorization -cne 'Bearer synthetic' -or
        $request.Count -ne 6 -or $request.deviceId -cne $configuration.deviceId -or $request.examId -cne $proof.ExamId -or
        $request.revision -ne $proof.Revision -or $request.bootUtc -cne $proof.BootUtc -or
        $request.guestSessionId -cne $proof.GuestSessionId -or $request.csr -cne $proof.Csr -or
        [Convert]::ToHexString($issued.Leaf) -cne '0102' -or [Convert]::ToHexString($issued.Issuer) -cne '0304') {
        throw 'HTTP-обмен сертификатом не сохранил точный защищённый контракт.'
    }
    foreach ($body in '{"leaf":"AQI=","leaf":"AA==","issuer":"AwQ="}', '{"leaf":"AQI=","issuer":"AwQ=","origin":"https://elsewhere.test"}',
        '{"leaf":"AQI=","issuer":["AwQ="]}', '{"leaf":"AQI","issuer":"AwQ="}') {
        $transport.Body = $body
        $failure = $null
        try { $null = Invoke-ControllerLtiCertificate $client $configuration $proof }
        catch { $failure = $_.Exception.Message }
        if ($failure -cne 'lti-invalid-certificate-response') { throw 'Принят неоднозначный ответ выдачи.' }
    }
    foreach ($status in 404,409) {
        $transport.Status = [Net.HttpStatusCode]$status
        $failure = $null
        try { $null = Invoke-ControllerLtiCertificate $client $configuration $proof }
        catch { $failure = $_.Exception.Message }
        if ($failure -cne "lti-http-$status") { throw 'Состояние HTTP выдачи потеряно.' }
    }
} finally { $client.Dispose() }

function Test-ExistingFile([string]$Path) { [IO.File]::Exists($Path) }
function Assert-SafePath([string]$Path) { if (-not [IO.File]::Exists($Path)) { throw 'Mock: missing proof.' } }
function Test-LtiMachineKey([string]$KeyName, $Provider, $OpenOptions) { $KeyName -ceq ('ExamLab-Lti-' + ('b' * 32)) }
$temporary = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($temporary)
try {
    $path = Join-Path $temporary "lti-proof-$($proof.GuestSessionId).json"
    foreach ($entry in ([ordered]@{
        Schema=1; KeyName=('ExamLab-Lti-' + ('b' * 32)); RetryUtc=$null; ExpiresUtc=$null
        CertificateSha256=$null; PolicyValue=$null; Installed=$false; Retired=$false
    }).GetEnumerator()) {
        $proof | Add-Member -NotePropertyName $entry.Key -NotePropertyValue $entry.Value
    }
    Write-ControllerJson $path $proof
    $retry = Get-ExamLabLtiProofRequest $guest $path $null $null
    if ($retry.KeyName -cne $proof.KeyName -or $retry.Csr -cne $proof.Csr -or -not $retry.RetryUtc) {
        throw 'Повтор потерял исходный ключ или CSR.'
    }
    if (Get-ExamLabLtiProofRequest $guest $path $null $null) { throw 'Повтор не ограничен по времени.' }
    $retry.Installed = $true
    $retry.RetryUtc = $null
    $retry.ExpiresUtc = [DateTimeOffset]::UtcNow.AddMinutes(10).ToString('o')
    Write-ControllerJson $path $retry
    if (Get-ExamLabLtiProofRequest $guest $path $null $null) { throw 'Слишком раннее обновление сертификата.' }
    $retry.ExpiresUtc = [DateTimeOffset]::UtcNow.AddMinutes(2).ToString('o')
    Write-ControllerJson $path $retry
    $renewal = Get-ExamLabLtiProofRequest $guest $path $null $null
    if (-not $renewal -or $renewal.Installed -or $renewal.Retired -or
        $renewal.KeyName -cne $proof.KeyName -or $renewal.Csr -cne $proof.Csr) {
        throw 'Обновление должно сохранить ключ, CSR и владельца активного Guest.'
    }
    if (Get-ExamLabLtiProofRequest $guest $path $null $null) { throw 'Обновление обошло ограничение повторов.' }
    $retry.RetryUtc = $null
    $retry.Retired = $true
    Write-ControllerJson $path $retry
    if (Get-ExamLabLtiProofRequest $guest $path $null $null) { throw 'Запущена выдача для отозванного владельца.' }
} finally { [IO.Directory]::Delete($temporary, $true) }

'PASS: HTTPS-контракт выдачи, точный владелец, повтор исходного CSR и отказ от повторной выдачи после отзыва.'
