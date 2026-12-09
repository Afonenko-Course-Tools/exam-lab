# Библиотека функций подсистемы ssh; подключается в области видимости владельца.

function Get-ExamLabSshService([string]$Sshd) {
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='sshd'"
    if (-not $service -or $service.StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM') -or
        [string]$service.PathName -notin @($Sshd, ('"' + $Sshd + '"'))) {
        throw 'Служба sshd использует чужую конфигурацию или учётную запись.'
    }
    $service
}

function Assert-ExamLabSshListener([string]$Sshd) {
    $service = Get-ExamLabSshService $Sshd
    $listeners = @(Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq 22)
    if ($service.State -ne 'Running' -or $service.StartMode -ne 'Auto' -or $listeners.Count -ne 1 -or
        $listeners[0].OwningProcess -ne $service.ProcessId -or $listeners[0].LocalAddress -ne '0.0.0.0') {
        throw 'Не подтверждён единственный IPv4-слушатель штатной службы sshd на TCP 22.'
    }
}

function Assert-ExamLabSshEffectiveConfig([string]$Sshd, [string]$Config, [string]$AccountName) {
    $account = Get-ExamLabSshAccountName $AccountName
    $null = & $Sshd -t -f $Config 2>&1
    if ($LASTEXITCODE -ne 0) { throw 'Синтаксис или ключ хоста OpenSSH отклонён.' }
    $effective = @(& $Sshd -T -f $Config -C "user=$account,host=exam-lab-controller,addr=10.135.250.231" 2>&1)
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось прочитать действующую конфигурацию OpenSSH.' }
    foreach ($line in @(
        'port 22','addressfamily inet','authenticationmethods publickey','pubkeyauthentication yes',
        'passwordauthentication no','kbdinteractiveauthentication no','permitemptypasswords no',
        "allowusers $account@10.135.250.231",'disableforwarding yes'
    )) {
        if (@($effective | Where-Object { "$_" -ieq $line }).Count -ne 1) {
            throw "Не подтверждён параметр OpenSSH: $line."
        }
    }
    $paths = @($effective | Where-Object { "$_" -match '^authorizedkeysfile\s+' })
    if ($paths.Count -ne 1) { throw 'Не подтверждён единственный файл ключей OpenSSH.' }
    $configured = ($paths[0] -split '\s+', 2)[1].Trim('"').Replace('\', '/')
    $expected = (Join-Path (Split-Path -Parent $Config) 'administrators_authorized_keys').Replace('\', '/')
    if ($configured -notin @('__PROGRAMDATA__/ssh/administrators_authorized_keys', $expected)) {
        throw 'Служба OpenSSH использует чужой файл авторизации.'
    }
}

function Get-ExamLabSshHostPublicKey([string]$Keygen, [string]$Directory) {
    $hostKey = Join-Path $Directory 'ssh_host_ed25519_key'
    $public = @(& $Keygen -y -P '' -f $hostKey 2>&1)
    if ($LASTEXITCODE -ne 0 -or $public.Count -ne 1) {
        throw 'Не подтверждён отпечаток ключа хоста Ed25519.'
    }
    $fields = $public[0] -split ' ', 3
    if ($fields.Count -lt 2) { throw 'Не подтверждён открытый ключ хоста Ed25519.' }
    Get-ExamLabSshOperatorKey ($fields[0..1] -join ' ')
}
