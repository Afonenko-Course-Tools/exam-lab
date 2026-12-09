# Вызывается проверенным установщиком после установки Windows в normal.
$script:ExamLabRecoveryAccountName = 'ExamLab-Recovery'

function New-ExamLabRecoveryPassword {
    $sets = @('ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!@#%+=_-')
    $alphabet = $sets -join ''
    $bytes = [byte[]]::new(40)
    for ($index = 0; $index -lt $bytes.Length; $index++) {
        $selection = if ($index -lt $sets.Count) { $sets[$index] } else { $alphabet }
        $bytes[$index] = [byte]$selection[[Security.Cryptography.RandomNumberGenerator]::GetInt32($selection.Length)]
    }
    for ($index = $bytes.Length - 1; $index -gt 0; $index--) {
        $other = [Security.Cryptography.RandomNumberGenerator]::GetInt32($index + 1)
        $bytes[$index], $bytes[$other] = $bytes[$other], $bytes[$index]
    }
    return ,$bytes
}

function Open-ExamLabRecoveryPublicKey([string]$Path, [string]$KeyId) {
    Assert-ExamLabProtectedPath $Path -Readable
    $file = Get-Item -LiteralPath $Path -Force
    if ($file -isnot [IO.FileInfo] -or $file.Length -lt 256 -or $file.Length -gt 512) {
        throw 'Некорректный файл открытого ключа восстановления ExamLab.'
    }
    $der = [IO.File]::ReadAllBytes($Path)
    if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($der)).ToLowerInvariant() -cne $KeyId) {
        throw 'Контрольная сумма открытого ключа восстановления ExamLab не совпадает.'
    }
    $rsa = [Security.Cryptography.RSA]::Create()
    try {
        $consumed = 0
        $rsa.ImportSubjectPublicKeyInfo($der, [ref]$consumed)
        if ($rsa.KeySize -ne 3072 -or $consumed -ne $der.Length) { throw 'Требуется открытый ключ RSA‑3072 в DER SPKI.' }
        return $rsa
    } catch { $rsa.Dispose(); throw }
}

function Protect-ExamLabRecoveryPassword([byte[]]$Bytes, [string]$IdentityId) {
    Add-Type -AssemblyName System.Security.Cryptography.ProtectedData
    $entropy = [Text.Encoding]::ASCII.GetBytes("ExamLabRecovery:$IdentityId")
    $protected = [Security.Cryptography.ProtectedData]::Protect($Bytes, $entropy, 'LocalMachine')
    [Convert]::ToBase64String($protected)
}

function Open-ExamLabRecoveryPassword($Transaction) {
    Add-Type -AssemblyName System.Security.Cryptography.ProtectedData
    $entropy = [Text.Encoding]::ASCII.GetBytes("ExamLabRecovery:$($Transaction.IdentityId)")
    $bytes = [Security.Cryptography.ProtectedData]::Unprotect(
        [Convert]::FromBase64String($Transaction.ProtectedPassword), $entropy, 'LocalMachine')
    try {
        if ($bytes.Length -ne 40 -or @($bytes | Where-Object { $_ -lt 33 -or $_ -gt 126 }).Count) {
            throw 'Защищённый пароль ожидающей операции ExamLab недостоверен.'
        }
        $password = [Security.SecureString]::new()
        try {
            foreach ($value in $bytes) { $password.AppendChar([char]$value) }
            $password.MakeReadOnly()
            return $password
        } catch { $password.Dispose(); throw }
    } finally { [Array]::Clear($bytes) }
}

function New-ExamLabRecoveryTransaction($Configuration, [string]$ComputerName, [string]$IdentityId, [string]$KeyId, $Rsa) {
    $password = New-ExamLabRecoveryPassword
    try {
        $payload = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress -InputObject ([ordered]@{
            deviceId=$Configuration.deviceId; computerName=$ComputerName; accountName=$script:ExamLabRecoveryAccountName
            password=[Text.Encoding]::ASCII.GetString($password)
        })))
        try { $encrypted = $Rsa.Encrypt($payload, [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256) }
        finally { [Array]::Clear($payload) }
        if ($encrypted.Length -ne 384) { throw 'Неверный размер конверта восстановления ExamLab.' }
        [pscustomobject][ordered]@{
            Schema=1; IdentityId=$IdentityId; DeviceId=$Configuration.deviceId; ComputerName=$ComputerName
            ControllerUrl=$Configuration.url; KeyId=$KeyId; Encrypted=[Convert]::ToBase64String($encrypted)
            ProtectedPassword=(Protect-ExamLabRecoveryPassword $password $IdentityId)
            Stage='Pending'; ExemptionOwned=$false
        }
    } finally { [Array]::Clear($password) }
}

function New-ExamLabRecoveryEscrowRequest($Configuration, $Transaction) {
    $uri = [Uri]::new([Uri]$Configuration.url, '/install/recovery-key')
    $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post, $uri)
    $request.Headers.Authorization = [Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $Configuration.token)
    $request.Headers.ConnectionClose = $true
    $body = ConvertTo-Json -InputObject ([ordered]@{
        deviceId=$Transaction.DeviceId; keyId=$Transaction.KeyId; encrypted=$Transaction.Encrypted
    }) -Compress
    $request.Content = [Net.Http.StringContent]::new($body, [Text.Encoding]::UTF8, 'application/json')
    return $request
}

function Send-ExamLabRecoveryEscrow($Configuration, $Transaction) {
    $client = New-ExamLabHttpClient
    $client.Timeout = [TimeSpan]::FromSeconds(15)
    try {
        $request = New-ExamLabRecoveryEscrowRequest $Configuration $Transaction
        try {
            try { $response = $client.Send($request) }
            catch { throw 'Сервис хранения ключа восстановления ExamLab недоступен. Повторите установку.' }
            try {
                if ([int]$response.StatusCode -ne 204) {
                    throw ('Сервис хранения ключа восстановления ExamLab вернул HTTP {0}.' -f [int]$response.StatusCode)
                }
            } finally { $response.Dispose() }
        } finally { $request.Dispose() }
    } finally { $client.Dispose() }
}

function Assert-ExamLabRecoveryHost {
    if (-not $IsWindows -or -not [Environment]::Is64BitProcess) { throw 'Нужна Windows и 64-битный PowerShell.' }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        if (-not [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Для подготовки аварийной учётной записи нужны права администратора Windows.'
        }
    } finally { $identity.Dispose() }
    Assert-ExamLabInactive
}

function Get-ExamLabRecoveryLocalAccount {
    $accounts = @(Get-LocalUser -ErrorAction Stop | Where-Object Name -IEQ $script:ExamLabRecoveryAccountName)
    if ($accounts.Count -gt 1) { throw 'Аварийная учётная запись ExamLab неоднозначна.' }
    $accounts
}

function Assert-ExamLabRecoveryLocalAccount($Account, $Identity) {
    if (-not $Account -or $Account.Name -cne $script:ExamLabRecoveryAccountName -or
        [string]$Account.PrincipalSource -cne 'Local' -or $Account.Description -cne "ExamLabRecovery:$($Identity.id)" -or
        $Account.SID.Value -cnotmatch '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\z' -or
        ($Identity.sid -and $Identity.sid -cne $Account.SID.Value)) {
        throw 'Принадлежность аварийной учётной записи ExamLab не подтверждена.'
    }
}

function New-ExamLabRecoveryLocalAccount($Identity, $Transaction) {
    $password = Open-ExamLabRecoveryPassword $Transaction
    try {
        New-LocalUser -Name $script:ExamLabRecoveryAccountName -Password $password -Disabled -AccountNeverExpires `
            -PasswordNeverExpires -Description "ExamLabRecovery:$($Identity.id)" -ErrorAction Stop
    } catch { throw 'Не удалось создать отключённую аварийную учётную запись Windows.' }
    finally { $password.Dispose() }
}

function Assert-ExamLabRecoveryRegistryKey($Key, [string[]]$Trusted) {
    $acl = [Microsoft.Win32.RegistryAclExtensions]::GetAccessControl($Key)
    $writes = [Security.AccessControl.RegistryRights]::SetValue -bor [Security.AccessControl.RegistryRights]::CreateSubKey -bor
        [Security.AccessControl.RegistryRights]::Delete -bor [Security.AccessControl.RegistryRights]::ChangePermissions -bor
        [Security.AccessControl.RegistryRights]::TakeOwnership
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $Trusted -or
        @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
            $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $Trusted -and
            ($_.IdentityReference.Value -ne 'S-1-3-0' -or -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) -and
            ($_.RegistryRights -band $writes)
        }).Count) { throw 'Раздел исключений Shared PC допускает неподтверждённое изменение.' }
}

function Get-ExamLabRecoveryExemption([string]$Sid, [switch]$Create) {
    $parent = 'SOFTWARE\Microsoft\Windows\CurrentVersion'
    $trusted = @(Get-ExamLabAdministratorSids -IncludeBuiltIn) + 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    foreach ($path in $parent, "$parent\SharedPC", "$parent\SharedPC\Exemptions") {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($path)
        if (-not $key) {
            if ($path -ceq $parent) { throw 'Системный раздел Shared PC недоступен.' }
            continue
        }
        try { Assert-ExamLabRecoveryRegistryKey $key $trusted } finally { $key.Dispose() }
    }
    $target = "$parent\SharedPC\Exemptions\$Sid"
    $key = if ($Create) { [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($target) }
        else { [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($target) }
    if (-not $key) { return $false }
    try {
        Assert-ExamLabRecoveryRegistryKey $key $trusted
        if ($key.ValueCount -or $key.SubKeyCount) { throw 'Исключение Shared PC для аварийной учётной записи имеет неизвестные параметры.' }
        return $true
    } finally { $key.Dispose() }
}

function Test-ExamLabRecoveryAdministrator($Account) {
    $Account.SID.Value -cin @(Get-ExamLabAdministratorSids)
}

function Add-ExamLabRecoveryAdministrator($Account) {
    $group = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    Add-LocalGroupMember -SID $group -Member $Account -ErrorAction Stop
}

function Enable-ExamLabRecoveryLocalAccount($Account) {
    Enable-LocalUser -SID $Account.SID -ErrorAction Stop
}

function Initialize-ExamLabRecoveryAccount {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Configuration,
        [Parameter(Mandatory)][string]$PublicKeyPath,
        [Parameter(Mandatory)][ValidatePattern('\A[a-f0-9]{64}\z')][string]$ExpectedKeyId
    )
    Assert-ExamLabRecoveryHost
    $computerName = [Environment]::MachineName
    if ($computerName -cnotmatch '\A[A-Za-z0-9._-]{1,64}\z' -or $Configuration.deviceId -cnotmatch '\A[A-Za-z0-9._-]{1,64}\z' -or
        $Configuration.url -cnotmatch '\Ahttps://[^/?#@\s\\]+/exam/v1/poll\z' -or
        $Configuration.token -cnotmatch '\A[A-Za-z0-9_-]{43}\z') { throw 'Регистрация ПК для восстановления ExamLab недостоверна.' }
    Assert-ExamLabProtectedPath $examLabStatePath
    Assert-ExamLabProtectedPath $examLabReportsPath
    $directory = Join-Path $examLabReportsPath 'Recovery'
    if (-not (Test-Path -LiteralPath $directory)) { New-ExamLabPrivateDirectory $directory }
    Assert-ExamLabProtectedPath $directory
    $identityPath = Join-Path $examLabStatePath 'recovery-identity.json'
    $transactionPath = Join-Path $directory 'account.json'
    $lockPath = Join-Path $directory 'operation.lock'
    if (Test-Path -LiteralPath $lockPath) { Assert-ExamLabProtectedPath $lockPath }
    $lock = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None')
    try {
        $identity = if (Test-Path -LiteralPath $identityPath) { Read-ExamLabProtectedJson $identityPath }
        $transaction = if (Test-Path -LiteralPath $transactionPath) { Read-ExamLabProtectedJson $transactionPath }
        $account = Get-ExamLabRecoveryLocalAccount
        if (-not $identity) {
            if ($account -or $transaction) { throw 'Существующая аварийная учётная запись ExamLab не имеет подтверждённого владельца.' }
            $identity = [pscustomobject][ordered]@{ schema=1; id=[Guid]::NewGuid().ToString('N'); sid=$null }
            Write-ExamLabMaintenanceJson $identityPath $identity
        } elseif (@($identity.PSObject.Properties).Count -ne 3 -or $identity.schema -ne 1 -or
            $identity.id -cnotmatch '\A[a-f0-9]{32}\z' -or
            ($null -ne $identity.sid -and $identity.sid -cnotmatch '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\z')) {
            throw 'Защищённая запись владельца аварийной учётной записи недостоверна.'
        }
        if ($account) { Assert-ExamLabRecoveryLocalAccount $account $identity }
        if ($identity.sid -and -not $account) { throw 'Ранее созданная аварийная учётная запись отсутствует.' }
        if (-not $transaction) {
            if ($account -or $identity.sid) { throw 'Для принадлежащей ExamLab учётной записи нет записи выдачи пароля.' }
            $rsa = Open-ExamLabRecoveryPublicKey $PublicKeyPath $ExpectedKeyId
            try { $transaction = New-ExamLabRecoveryTransaction $Configuration $computerName $identity.id $ExpectedKeyId $rsa }
            finally { $rsa.Dispose() }
            Write-ExamLabMaintenanceJson $transactionPath $transaction
        }
        if (@($transaction.PSObject.Properties).Count -ne 10 -or $transaction.Schema -ne 1 -or $transaction.IdentityId -cne $identity.id -or
            $transaction.DeviceId -cne $Configuration.deviceId -or $transaction.ComputerName -cne $computerName -or
            $transaction.ControllerUrl -cne $Configuration.url -or $transaction.Stage -cnotin 'Pending','Escrowed','Complete' -or
            $transaction.KeyId -cnotmatch '\A[a-f0-9]{64}\z' -or $transaction.ExemptionOwned -isnot [bool] -or
            ($transaction.Stage -cne 'Pending' -and $null -ne $transaction.ProtectedPassword) -or
            ($transaction.Stage -ceq 'Complete' -and $null -ne $transaction.Encrypted) -or
            ($transaction.Stage -cne 'Complete' -and ($transaction.KeyId -cne $ExpectedKeyId -or
                $transaction.Encrypted -cnotmatch '\A[A-Za-z0-9+/]{512}\z'))) {
            throw 'Ожидающая заявка восстановления относится к другому ПК, ключу или серверу.'
        }
        if ($transaction.Stage -ceq 'Complete') {
            if (-not $identity.sid -or -not $account.Enabled -or -not $transaction.ExemptionOwned -or
                -not (Test-ExamLabRecoveryAdministrator $account) -or -not (Get-ExamLabRecoveryExemption $identity.sid)) {
                throw 'Состояние уже выданной аварийной учётной записи ExamLab изменилось.'
            }
            return 'Ready'
        }
        if (-not $identity.sid) {
            if ($transaction.Stage -cne 'Pending') { throw 'Для ожидающей выдачи не подтверждён SID Windows.' }
            if (-not $account) {
                if ($transaction.ProtectedPassword -isnot [string] -or -not $transaction.ProtectedPassword) {
                    throw 'Не подтверждён защищённый пароль ожидающей операции ExamLab.'
                }
                $account = New-ExamLabRecoveryLocalAccount $identity $transaction
            }
            Assert-ExamLabRecoveryLocalAccount $account $identity
            if ($account.Enabled -or (Test-ExamLabRecoveryAdministrator $account)) { throw 'Ожидающая учётная запись уже была изменена.' }
            $identity.sid = $account.SID.Value
            Write-ExamLabMaintenanceJson $identityPath $identity
        }
        if ($transaction.Stage -ceq 'Pending') {
            if ($account.Enabled) { throw 'Ожидающая учётная запись включена до подтверждения выдачи.' }
            if ($transaction.ProtectedPassword) {
                $transaction.ProtectedPassword = $null
                Write-ExamLabMaintenanceJson $transactionPath $transaction
            }
            Send-ExamLabRecoveryEscrow $Configuration $transaction
            $transaction.Stage = 'Escrowed'
            Write-ExamLabMaintenanceJson $transactionPath $transaction
        }
        $exempt = Get-ExamLabRecoveryExemption $identity.sid
        if (-not $transaction.ExemptionOwned) {
            if ($exempt -or $account.Enabled) { throw 'Уже существует исключение Shared PC с неизвестным владельцем.' }
            $transaction.ExemptionOwned = $true
            Write-ExamLabMaintenanceJson $transactionPath $transaction
        }
        if ($account.Enabled -and (-not $exempt -or -not (Test-ExamLabRecoveryAdministrator $account))) {
            throw 'Включённая аварийная учётная запись изменилась во время установки.'
        }
        if (-not $exempt -and -not (Get-ExamLabRecoveryExemption $identity.sid -Create)) { throw 'Исключение Shared PC не подтверждено.' }
        if (-not (Test-ExamLabRecoveryAdministrator $account)) { Add-ExamLabRecoveryAdministrator $account }
        $account = Get-ExamLabRecoveryLocalAccount
        Assert-ExamLabRecoveryLocalAccount $account $identity
        if (-not (Test-ExamLabRecoveryAdministrator $account)) { throw 'Членство аварийной учётной записи в Administrators не подтверждено.' }
        if (-not $account.Enabled) { Enable-ExamLabRecoveryLocalAccount $account }
        $account = Get-ExamLabRecoveryLocalAccount
        Assert-ExamLabRecoveryLocalAccount $account $identity
        if (-not $account.Enabled) { throw 'Включение аварийной учётной записи не подтверждено.' }
        $transaction.Stage = 'Complete'
        $transaction.Encrypted = $null
        Write-ExamLabMaintenanceJson $transactionPath $transaction
        'Ready'
    } finally { $lock.Dispose() }
}
