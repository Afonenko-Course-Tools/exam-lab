#requires -Version 7.6
Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Import-Module (Join-Path $PSScriptRoot '../../../windows/controller/ExamLab.Controller.psm1') -Force
. ([ScriptBlock]::Create((Read-ExamLabTestSource (Join-Path $PSScriptRoot '../../../setup/accounts/ExamLabRecoveryAccount.ps1'))))
$temporary = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($temporary)
$rsa = [Security.Cryptography.RSA]::Create(3072)
$config = [pscustomobject]@{
    deviceId='test-seat'; url='https://controller.example.test:21650/exam/v1/poll'; token=('T' * 43)
}

function Assert-ExamLabRecoveryHost { }
function Assert-ExamLabProtectedPath([string]$Path, [switch]$Readable) {
    if (-not (Test-Path -LiteralPath $Path)) { throw 'Mock: missing protected path.' }
}
function New-ExamLabPrivateDirectory([string]$Path) { [void][IO.Directory]::CreateDirectory($Path) }
function Read-ExamLabProtectedJson([string]$Path) { [IO.File]::ReadAllText($Path) | ConvertFrom-Json -DateKind String }
function Write-ExamLabMaintenanceJson([string]$Path, $State) {
    if ($script:interruptComplete -and $State.PSObject.Properties['Stage'] -and $State.Stage -ceq 'Complete') {
        $script:interruptComplete=$false
        throw 'Подставное прерывание после включения.'
    }
    Write-ControllerJson $Path $State
}
function Protect-ExamLabRecoveryPassword([byte[]]$Bytes, [string]$IdentityId) {
    if ($Bytes.Length -ne 40 -or $IdentityId -cnotmatch '\A[a-f0-9]{32}\z') { throw 'Mock: unbound pending password.' }
    'cHJvdGVjdGVk'
}
function Get-ExamLabRecoveryLocalAccount { $script:account }
function Test-ExamLabRecoveryAdministrator($Account) { $script:admin }
function Add-ExamLabRecoveryAdministrator($Account) {
    if (-not $script:exempt -or -not $script:confirmed -or $Account.Enabled) { throw 'Преждевременная выдача прав.' }
    $script:admin=$true
}
function Enable-ExamLabRecoveryLocalAccount($Account) {
    if (-not $script:admin -or -not $script:confirmed -or -not $script:exempt) { throw 'Преждевременное включение учётной записи.' }
    $Account.Enabled=$true
}
function Get-ExamLabRecoveryExemption([string]$Sid, [switch]$Create) {
    if ($Sid -cne $script:account.SID.Value) { throw 'Неподтверждённое исключение.' }
    if ($Create) { $script:exempt=$true }
    $script:exempt
}
function New-ExamLabRecoveryLocalAccount($Identity, $Transaction) {
    if ($script:account -or $Identity.sid -or -not $Transaction.ProtectedPassword -or $script:confirmed) {
        throw 'Повторное создание учётной записи.'
    }
    $script:creates++
    $script:account = [pscustomobject]@{
        Name='ExamLab-Recovery'; PrincipalSource='Local'; Enabled=$false
        Description="ExamLabRecovery:$($Identity.id)"; SID=[pscustomobject]@{Value='S-1-5-21-1-2-3-1001'}
    }
    if ($script:interruptCreate) { $script:interruptCreate=$false; throw 'Подставное прерывание после SAM.' }
    $script:account
}
function Send-ExamLabRecoveryEscrow($Configuration, $Transaction) {
    if (-not $script:account -or $script:account.Enabled -or $script:admin -or $Transaction.ProtectedPassword) {
        throw 'Запрос не ограничен созданной, отключённой учётной записью.'
    }
    $script:requests.Add($Transaction.Encrypted)
    if ($script:failFirst) { $script:failFirst=$false; throw 'Подставной отказ HTTP.' }
    $script:confirmed=$true
}
function Reset-Fixture([string]$Case) {
    $script:examLabStatePath = Join-Path $temporary "$Case-state"
    $script:examLabReportsPath = Join-Path $temporary "$Case-reports"
    New-ExamLabPrivateDirectory $script:examLabStatePath
    New-ExamLabPrivateDirectory $script:examLabReportsPath
    $script:account = $null; $script:admin = $false; $script:exempt = $false; $script:confirmed = $false
    $script:failFirst = $false; $script:interruptCreate = $false; $script:creates = 0
    $script:interruptComplete = $false
    $script:requests = [Collections.Generic.List[string]]::new()
}
function Invoke-Provision {
    Initialize-ExamLabRecoveryAccount -Configuration $config -PublicKeyPath $der -ExpectedKeyId $keyId
}
function Assert-Throws([scriptblock]$Action, [string]$Message) {
    try { & $Action | Out-Null }
    catch { if ($_.Exception.Message -like $Message) { return }; throw }
    throw 'Ожидался безопасный отказ.'
}
function Read-PendingTransaction { Read-ExamLabProtectedJson (Join-Path $script:examLabReportsPath 'Recovery/account.json') }

try {
    $der = Join-Path $temporary 'public.cer'
    $bytes = $rsa.ExportSubjectPublicKeyInfo()
    [IO.File]::WriteAllBytes($der, $bytes)
    $keyId = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
    Assert-Throws { Open-ExamLabRecoveryPublicKey $der ('0' * 64) } 'Контрольная сумма*'
    $imported = Open-ExamLabRecoveryPublicKey $der $keyId
    try {
        $identityId = 'c' * 32
        $one = New-ExamLabRecoveryTransaction $config 'PC-A' $identityId $keyId $imported
        $two = New-ExamLabRecoveryTransaction $config 'PC-B' $identityId $keyId $imported
        $raw = $rsa.Decrypt([Convert]::FromBase64String($one.Encrypted), [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
        $rawOther = $rsa.Decrypt([Convert]::FromBase64String($two.Encrypted), [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
        try {
            $payload = [Text.Encoding]::UTF8.GetString($raw) | ConvertFrom-Json -AsHashtable
            $other = [Text.Encoding]::UTF8.GetString($rawOther) | ConvertFrom-Json -AsHashtable
            if ($payload.Count -ne 4 -or $payload.deviceId -cne $config.deviceId -or $payload.computerName -cne 'PC-A' -or
                $payload.accountName -cne 'ExamLab-Recovery' -or $payload.password.Length -ne 40 -or
                $payload.password -cnotmatch '[A-Z]' -or $payload.password -cnotmatch '[a-z]' -or
                $payload.password -cnotmatch '[0-9]' -or $payload.password -cnotmatch '[!@#%+=_-]' -or
                $payload.password -ceq $other.password -or $one.Encrypted.Length -ne 512 -or
                ($one | ConvertTo-Json -Compress).Contains($payload.password)) { throw 'Неверный защищённый конверт.' }
        } finally { [Array]::Clear($raw); [Array]::Clear($rawOther) }
        $request = New-ExamLabRecoveryEscrowRequest $config $one
        try {
            $body = $request.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json -AsHashtable
            if ($request.Method.Method -cne 'POST' -or $request.RequestUri.AbsoluteUri -cne 'https://controller.example.test:21650/install/recovery-key' -or
                $request.Headers.Authorization.Scheme -cne 'Bearer' -or $request.Headers.Authorization.Parameter -cne $config.token -or
                $body.Count -ne 3 -or $body.deviceId -cne $config.deviceId -or $body.keyId -cne $keyId -or $body.encrypted -cne $one.Encrypted) {
                throw 'Неверный запрос хранилища.'
            }
        } finally { $request.Dispose() }
    } finally { $imported.Dispose() }

    Reset-Fixture 'http-retry'
    $script:failFirst=$true
    Assert-Throws { Invoke-Provision } 'Подставной отказ HTTP.'
    $pending = Read-PendingTransaction
    if ($script:account.Enabled -or $script:admin -or $script:exempt -or $script:creates -ne 1 -or
        $pending.Stage -cne 'Pending' -or $pending.ProtectedPassword -or $pending.Encrypted -cne $script:requests[0]) {
        throw 'После отказа потерян точный отложенный запрос или выданы права.'
    }
    Assert-Throws {
        Initialize-ExamLabRecoveryAccount -Configuration $config -PublicKeyPath $der -ExpectedKeyId ('0' * 64)
    } 'Ожидающая заявка восстановления относится*'
    if ((Invoke-Provision) -cne 'Ready' -or (Invoke-Provision) -cne 'Ready' -or $script:creates -ne 1 -or
        $script:requests.Count -ne 2 -or $script:requests[0] -cne $script:requests[1] -or -not $script:account.Enabled -or
        (Read-PendingTransaction).Encrypted -or (Read-PendingTransaction).Stage -cne 'Complete') {
        throw 'Повтор изменил пароль, конверт или готовую учётную запись.'
    }
    $script:account.SID.Value='S-1-5-21-1-2-3-2001'
    Assert-Throws { Invoke-Provision } 'Принадлежность аварийной учётной записи*'

    Reset-Fixture 'sam-retry'
    $script:interruptCreate=$true
    Assert-Throws { Invoke-Provision } 'Подставное прерывание после SAM.'
    $identity = Read-ExamLabProtectedJson (Join-Path $script:examLabStatePath 'recovery-identity.json')
    if ($identity.sid -or -not (Read-PendingTransaction).ProtectedPassword -or
        (Invoke-Provision) -cne 'Ready' -or $script:creates -ne 1 -or $script:requests.Count -ne 1) {
        throw 'Повтор после SAM создал новую учётную запись или потерял конверт.'
    }

    Reset-Fixture 'enable-retry'
    $script:interruptComplete=$true
    Assert-Throws { Invoke-Provision } 'Подставное прерывание после включения.'
    if (-not $script:account.Enabled -or (Read-PendingTransaction).Stage -cne 'Escrowed' -or
        (Invoke-Provision) -cne 'Ready' -or $script:creates -ne 1 -or $script:requests.Count -ne 1) {
        throw 'Повтор после включения потерял подтверждение выдачи или создал новую учётную запись.'
    }

    Reset-Fixture 'foreign'
    $script:account = [pscustomobject]@{ Name='ExamLab-Recovery' }
    Assert-Throws { Invoke-Provision } 'Существующая аварийная учётная запись*'
    if ($script:creates -or $script:requests.Count -or (Test-Path (Join-Path $script:examLabStatePath 'recovery-identity.json'))) {
        throw 'Чужая учётная запись вызвала изменения.'
    }
} finally {
    $rsa.Dispose()
    [IO.Directory]::Delete($temporary, $true)
}

'PASS: RSA-3072/OAEP-SHA256, точный HTTPS-запрос, защищённый повтор после HTTP и SAM, отказ чужим SID.'
