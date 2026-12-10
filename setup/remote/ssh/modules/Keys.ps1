# Библиотека функций подсистемы ssh; подключается в области видимости владельца.

function Get-ExamLabSshOperatorKey([string]$Key) {
    if ($Key.Length -gt 1024 -or $Key -cnotmatch '\Assh-ed25519 ([A-Za-z0-9+/]{68})(?: [ -~]*)?\z') {
        throw 'Требуется ровно одна строка открытого ключа ssh-ed25519.'
    }
    $base64 = $Matches[1]
    $blob = [Convert]::FromBase64String($base64)
    $prefix = [byte[]]@(0,0,0,11,115,115,104,45,101,100,50,53,53,49,57,0,0,0,32)
    if ($blob.Length -ne 51 -or
        [Convert]::ToBase64String([byte[]]$blob[0..18]) -cne [Convert]::ToBase64String($prefix)) {
        throw 'Открытый ключ не содержит стандартную запись Ed25519.'
    }
    "ssh-ed25519 $base64"
}

function Get-ExamLabSshAccountName([string]$Name) {
    if ($Name -cnotmatch '\A[\p{L}\p{Nd}_.-]{1,64}\z') {
        throw 'Имя администратора не поддерживается безопасной конфигурацией OpenSSH.'
    }
    $Name.ToLowerInvariant()
}

function Get-ExamLabSshConfiguration([string]$AccountName, [switch]$Legacy) {
    $account = Get-ExamLabSshAccountName $AccountName
    $configuration = (@'
# Управляется ExamLab Recovery SSH.
Port 22
AddressFamily inet
ListenAddress 0.0.0.0
HostKey __PROGRAMDATA__/ssh/ssh_host_ed25519_key
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys
AllowUsers __ACCOUNT__@10.135.250.231
DisableForwarding yes
Subsystem sftp sftp-server.exe
'@).Replace('__ACCOUNT__', $account)
    if ($Legacy) { return $configuration }
    # Windows OpenSSH 7.7 uses the legacy spelling to disable this method.
    $configuration.Replace('KbdInteractiveAuthentication no', "KbdInteractiveAuthentication no`nChallengeResponseAuthentication no")
}

function Read-ExamLabSshBinaryString([IO.BinaryReader]$Reader) {
    $bytes = $Reader.ReadBytes(4)
    if ($bytes.Length -ne 4) { throw [IO.InvalidDataException]::new('Truncated length.') }
    $length = [uint64]$bytes[0]*16777216 + [uint64]$bytes[1]*65536 + [uint64]$bytes[2]*256 + $bytes[3]
    if ($length -gt ($Reader.BaseStream.Length - $Reader.BaseStream.Position)) {
        throw [IO.InvalidDataException]::new('Truncated field.')
    }
    ,$Reader.ReadBytes([int]$length)
}

function Test-ExamLabSshPrivateStructureDamaged([byte[]]$Bytes) {
    # This proves malformed *unencrypted OpenSSH* bytes, not a network, ACL,
    # executable, encrypted-key or password failure. Unknown formats are kept.
    $text = [Text.Encoding]::ASCII.GetString($Bytes)
    if ($text -match '-----BEGIN (?!OPENSSH PRIVATE KEY)[A-Z ]+-----') { return $false }
    if ($text -notmatch '\A-----BEGIN OPENSSH PRIVATE KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END OPENSSH PRIVATE KEY-----\r?\n?\z') { return $true }
    try { $decoded = [Convert]::FromBase64String($Matches[1]) }
    catch [FormatException] { return $true }
    $stream = [IO.MemoryStream]::new($decoded, $false)
    $reader = [IO.BinaryReader]::new($stream)
    $privateReader = $null
    try {
        if ([Text.Encoding]::ASCII.GetString($reader.ReadBytes(15)) -cne "openssh-key-v1`0") { return $true }
        $cipher = [Text.Encoding]::ASCII.GetString((Read-ExamLabSshBinaryString $reader))
        $kdf = [Text.Encoding]::ASCII.GetString((Read-ExamLabSshBinaryString $reader))
        $options = Read-ExamLabSshBinaryString $reader
        if ($cipher -cne 'none' -or $kdf -cne 'none') { return $false }
        if ($options.Length -ne 0) { return $true }
        $count = $reader.ReadBytes(4)
        if ($count.Length -ne 4 -or [Convert]::ToHexString($count) -cne '00000001') { return $true }
        $null = Read-ExamLabSshBinaryString $reader
        $private = Read-ExamLabSshBinaryString $reader
        if ($stream.Position -ne $stream.Length -or $private.Length % 8 -ne 0) { return $true }
        $privateReader = [IO.BinaryReader]::new([IO.MemoryStream]::new($private, $false))
        $checks = $privateReader.ReadBytes(8)
        if ($checks.Length -ne 8 -or [Convert]::ToHexString($checks[0..3]) -cne [Convert]::ToHexString($checks[4..7])) { return $true }
        $type = [Text.Encoding]::ASCII.GetString((Read-ExamLabSshBinaryString $privateReader))
        if ($type -cne 'ssh-ed25519') { return $false }
        $public = Read-ExamLabSshBinaryString $privateReader
        $secret = Read-ExamLabSshBinaryString $privateReader
        $null = Read-ExamLabSshBinaryString $privateReader
        if ($public.Length -ne 32 -or $secret.Length -ne 64) { return $true }
        $padding = $privateReader.ReadBytes(8)
        if ($padding.Length -lt 1 -or $padding.Length -gt 8) { return $true }
        for ($index=0; $index -lt $padding.Length; $index++) {
            if ($padding[$index] -ne $index + 1) { return $true }
        }
        return $false
    } catch [IO.InvalidDataException] { return $true }
    finally { if ($privateReader) { $privateReader.Dispose() }; $reader.Dispose() }
}

function Test-ExamLabSshOwnedPrivateDamaged([string]$Directory) {
    $path = Join-Path $Directory 'ssh_host_ed25519_key'
    Assert-ExamLabSshPrivatePath $path
    $journal = Join-Path $Directory 'examlab-recovery.resources.json'
    if (-not (Test-Path -LiteralPath $journal)) { return $false }
    Assert-ExamLabSshPrivatePath $journal
    $record = [IO.File]::ReadAllText($journal) | ConvertFrom-Json
    if ($record.Schema -ne 1 -or $record.FileHashes -isnot [pscustomobject]) { return $false }
    $ownedHash = $record.FileHashes.PSObject.Properties['ssh_host_ed25519_key']
    if (-not $ownedHash -or $ownedHash.Value -cnotmatch '\A[A-F0-9]{64}\z' -or
        (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $ownedHash.Value) { return $false }
    Test-ExamLabSshPrivateStructureDamaged ([IO.File]::ReadAllBytes($path))
}

function Repair-ExamLabSshHostPublicKey([string]$Keygen, [string]$Directory) {
    # Derive only from the owned private key. Network/configuration failures never rotate it.
    $normalized = Get-ExamLabSshHostPublicKey $Keygen $Directory
    $path = Join-Path $Directory 'ssh_host_ed25519_key.pub'
    $expected = $normalized + [Environment]::NewLine
    if (Test-Path -LiteralPath $path) {
        Protect-ExamLabSshPublicKey $path
        Assert-ExamLabSshPrivatePath $path
        if ([IO.File]::ReadAllText($path) -ceq $expected) { return }
    }
    Write-ExamLabSshPrivateFile $path $expected
}

function Protect-ExamLabSshPublicKey([string]$Path) {
    if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Недопустимый путь открытого ключа хоста.'
    }
    # ssh-keygen creates .pub with inherited ACL even in our protected directory.
    Set-Acl -LiteralPath $Path -AclObject (Get-ExamLabSshSecurity $false)
}

function Get-ExamLabSshHostFingerprint([string]$Keygen, [string]$Directory) {
    $normalized = Get-ExamLabSshHostPublicKey $Keygen $Directory
    $blob = [Convert]::FromBase64String($normalized.Substring(12))
    $hash = [Security.Cryptography.SHA256]::Create()
    try { 'SHA256:' + [Convert]::ToBase64String($hash.ComputeHash($blob)).TrimEnd('=') }
    finally { $hash.Dispose() }
}
