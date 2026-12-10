# Библиотека функций подсистемы ssh; подключается в области видимости владельца.

function Assert-ExamLabSshAdministrator([string]$Name) {
    $null = Get-ExamLabSshAccountName $Name
    $account = Get-LocalUser -Name $Name
    $administrators = Get-LocalGroupMember -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    if (-not $account.Enabled -or $account.SID.Value -notin @($administrators | ForEach-Object { $_.SID.Value })) {
        throw 'Существующая локальная учётная запись должна быть включённым администратором.'
    }
}

function Assert-ExamLabSshFreshHost($Capability, $Service, [string[]]$RuleNames) {
    if ($Service -or $Capability.State -ne 'NotPresent' -or
        @(Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq 22).Count) {
        throw 'Найдена существующая служба OpenSSH или другой процесс на порту 22.'
    }
    if (Get-LocalUser -ErrorAction Stop | Where-Object Name -ieq 'sshd') {
        throw 'Существующая локальная учётная запись sshd не принадлежит ExamLab.'
    }
    foreach ($name in $RuleNames) {
        if (@(Get-ExamLabSshFirewallRule $name 'PersistentStore').Count -or
            @(Get-ExamLabSshFirewallRule $name 'ActiveStore').Count) {
            throw "Обнаружено чужое правило OpenSSH: $name."
        }
    }
}

function Invoke-ExamLabOpenSshPreparation([string]$Key, [string]$AccountName) {
    $operatorKey = Get-ExamLabSshOperatorKey $Key
    $root = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ssh'
    $windows = [Environment]::GetFolderPath('Windows')
    $marker = Join-Path $root 'examlab-recovery.owner'
    $config = Join-Path $root 'sshd_config'
    $authorized = Join-Path $root 'administrators_authorized_keys'
    $hostKey = Join-Path $root 'ssh_host_ed25519_key'
    $sshd = Join-Path $windows 'System32\OpenSSH\sshd.exe'
    $keygen = Join-Path $windows 'System32\OpenSSH\ssh-keygen.exe'
    $capabilityName = 'OpenSSH.Server~~~~0.0.1.0'
    $defaultRuleName = 'OpenSSH-Server-In-TCP'
    $rules = @(Get-ExamLabSshRules)
    $guard = $rules[0]
    $authLine = 'from="10.135.250.231" ' + $operatorKey + [Environment]::NewLine
    $configuration = (Get-ExamLabSshConfiguration $AccountName) + [Environment]::NewLine
    $ownedConfigurations = @(
        $configuration
        ((Get-ExamLabSshConfiguration $AccountName -Legacy) + [Environment]::NewLine)
        ((Get-ExamLabSshConfiguration 'examlab-recovery' -Legacy) + [Environment]::NewLine)
    )
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $keyId = [Convert]::ToBase64String($hash.ComputeHash([Text.Encoding]::ASCII.GetBytes($operatorKey))) }
    finally { $hash.Dispose() }
    $pending = "ExamLab-RecoverySSH:1:pending:$keyId"
    $readyPrefix = "ExamLab-RecoverySSH:1:ready:${keyId}:"
    $recordedFingerprint = $null
    $resumingMigration = $false

    Assert-ExamLabSshAdministrator $AccountName
    Assert-ExamLabSshFirewallReady
    $capability = Get-WindowsCapability -Online -Name $capabilityName
    $service = Get-Service -Name sshd -ErrorAction SilentlyContinue
    $intent = $null
    if (Test-Path -LiteralPath $root) {
        Assert-ExamLabSshPrivatePath $root -RootDirectory
        if (-not (Test-Path -LiteralPath $marker)) {
            Assert-ExamLabSshFreshHost $capability $service (@($defaultRuleName) + @($rules.Name))
            if (@(Get-ChildItem -LiteralPath $root -Force).Count) { throw 'Непустой каталог OpenSSH не принадлежит ExamLab.' }
            # Keep the existing directory and every original ACE unchanged.
            Write-ExamLabSshPrivateFile $marker $pending
            Save-ExamLabSshDirectoryOwnership $root $false
        }
        Assert-ExamLabSshPrivatePath $marker
        $intent = [IO.File]::ReadAllText($marker)
        if ($intent.StartsWith(($pending + ':'), [StringComparison]::Ordinal)) {
            $recordedFingerprint = $intent.Substring($pending.Length + 1)
            if ($recordedFingerprint -cnotmatch '\ASHA256:[A-Za-z0-9+/]{43}\z') { throw 'Повреждён записанный отпечаток OpenSSH.' }
            $resumingMigration = $true
        } elseif ($intent -cne $pending) {
            if (-not $intent.StartsWith($readyPrefix, [StringComparison]::Ordinal)) {
                throw 'Найден другой владелец или открытый ключ OpenSSH.'
            }
            $recordedFingerprint = $intent.Substring($readyPrefix.Length)
            if ($recordedFingerprint -cnotmatch '\ASHA256:[A-Za-z0-9+/]{43}\z') {
                throw 'Повреждён записанный отпечаток OpenSSH.'
            }
        }
    } else {
        Assert-ExamLabSshFreshHost $capability $service (@($defaultRuleName) + @($rules.Name))
        New-ExamLabSshPrivateDirectory $root
        Write-ExamLabSshPrivateFile $marker $pending
        Save-ExamLabSshDirectoryOwnership $root $true
    }

    $damagedOwnedKey = $false
    if ($recordedFingerprint -and (Test-Path -LiteralPath $hostKey)) {
        $damagedOwnedKey = Test-ExamLabSshOwnedPrivateDamaged $root
    }
    if ($recordedFingerprint -and ($damagedOwnedKey -or -not (Test-Path -LiteralPath $hostKey))) {
        foreach ($file in @($config,$authorized)) { Assert-ExamLabSshPrivatePath $file }
        if ([IO.File]::ReadAllText($config) -cnotin $ownedConfigurations -or
            [IO.File]::ReadAllText($authorized) -cne $authLine -or $capability.State -ne 'Installed') {
            throw 'Защищённая конфигурация OpenSSH изменилась; замена отсутствующего ключа запрещена.'
        }
        # A missing key is a distinct, locally provable condition. The owned
        # pending state makes an interrupted replacement resumable. The new
        # fingerprint still requires authenticated confirmation on the VM.
        Write-ExamLabSshPrivateFile $marker ($pending + ':' + $recordedFingerprint)
        if ($damagedOwnedKey) {
            # Only exact saved bytes proven structurally unusable may be removed.
            Enable-ExamLabSshFirewallRule $guard
            $null = Get-ExamLabSshService $sshd
            Set-Service -Name sshd -StartupType Disabled
            if ((Get-Service -Name sshd).Status -ne 'Stopped') { Stop-Service -Name sshd }
            [IO.File]::Delete($hostKey)
            # The public part is derived again after generating the replacement.
        }
        Write-ExamLabSshPrivateFile $marker $pending
        $recordedFingerprint = $null
    }
    if ($recordedFingerprint) {
        foreach ($file in @($config,$authorized,$hostKey)) { Assert-ExamLabSshPrivatePath $file }
        $existingConfiguration = [IO.File]::ReadAllText($config)
        if ($existingConfiguration -cnotin $ownedConfigurations -or [IO.File]::ReadAllText($authorized) -cne $authLine -or
            $capability.State -ne 'Installed') { throw 'Защищённая конфигурация OpenSSH изменилась.' }
        foreach ($rule in $rules[1..2]) { Assert-ExamLabSshEffectiveRule $rule }
        $activeGuard = @(Get-ExamLabSshFirewallRule $guard.Name 'ActiveStore')
        if (($activeGuard.Count -and -not $resumingMigration) -or
            @(Get-ExamLabSshFirewallRule $defaultRuleName 'ActiveStore' | Where-Object Enabled -eq 'True').Count) {
            throw 'Действует непредусмотренное правило для OpenSSH.'
        }
        if ($activeGuard.Count) { Assert-ExamLabSshEffectiveRule $guard }
        if ($resumingMigration) { $null = Get-ExamLabSshService $sshd }
        else { Assert-ExamLabSshListener $sshd }
        $fingerprint = Get-ExamLabSshHostFingerprint $keygen $root
        if ($fingerprint -cne $recordedFingerprint) { throw 'Ключ хоста OpenSSH изменился.' }
        Repair-ExamLabSshHostPublicKey $keygen $root
        if ($existingConfiguration -cne $configuration -or $resumingMigration) {
            # Migrate only the exact configuration previously written by ExamLab.
            Write-ExamLabSshPrivateFile $marker ($pending + ':' + $fingerprint)
            Enable-ExamLabSshFirewallRule $guard
            Write-ExamLabSshPrivateFile $config $configuration
            Assert-ExamLabSshEffectiveConfig $sshd $config $AccountName
            Restart-Service -Name sshd
            $deadline = (Get-Date).AddSeconds(10)
            do {
                try { Assert-ExamLabSshListener $sshd; break }
                catch {
                    if ((Get-Date) -ge $deadline) { throw }
                    Start-Sleep -Milliseconds 250
                }
            } while ($true)
            Remove-NetFirewallRule -PolicyStore PersistentStore -Name $guard.Name
            if (@(Get-ExamLabSshFirewallRule $guard.Name 'ActiveStore').Count) {
                throw 'Не удалось снять временную блокировку установки OpenSSH.'
            }
            Write-ExamLabSshPrivateFile $marker ($readyPrefix + $fingerprint)
        }
        Assert-ExamLabSshEffectiveConfig $sshd $config $AccountName
        foreach ($file in @($config,$authorized,$hostKey,($hostKey + '.pub'))) {
            Save-ExamLabSshFileOwnership $file ([Convert]::FromHexString((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash))
        }
        return $fingerprint
    }

    if ($service) { $null = Get-ExamLabSshService $sshd }
    # Keep inbound TCP 22 blocked throughout preparation, including after a partial capability install.
    Enable-ExamLabSshFirewallRule $guard
    $ownedService = $false
    try {
        if ($capability.State -eq 'NotPresent') {
            $installed = Add-WindowsCapability -Online -Name $capabilityName
            if ($installed.RestartNeeded) { throw 'Компонент OpenSSH требует перезагрузки. Повторите настройку после неё.' }
        } elseif ($capability.State -ne 'Installed') {
            throw 'Компонент OpenSSH находится в промежуточном состоянии.'
        }
        $null = Get-ExamLabSshService $sshd
        $ownedService = $true
        Save-ExamLabSshServiceAccount $root
        Set-Service -Name sshd -StartupType Disabled
        if ((Get-Service -Name sshd).Status -ne 'Stopped') { Stop-Service -Name sshd }

        $defaultRule = @(Get-ExamLabSshFirewallRule $defaultRuleName 'PersistentStore')
        if ($defaultRule.Count -gt 1) { throw 'Обнаружены дубли штатного правила OpenSSH.' }
        if ($defaultRule.Count) {
            $defaultPort = $defaultRule[0] | Get-NetFirewallPortFilter
            if ($defaultRule[0].Direction -ne 'Inbound' -or $defaultRule[0].Action -ne 'Allow' -or
                $defaultPort.Protocol -notin @('TCP','6') -or $defaultPort.LocalPort -ne '22') {
                throw 'Существующее штатное правило OpenSSH изменено.'
            }
            Disable-NetFirewallRule -PolicyStore PersistentStore -Name $defaultRuleName | Out-Null
        }
        if (@(Get-ExamLabSshFirewallRule $defaultRuleName 'ActiveStore' | Where-Object Enabled -eq 'True').Count) {
            throw 'Широкое штатное разрешение OpenSSH всё ещё действует.'
        }

        Assert-ExamLabSshPrivatePath $root -RootDirectory
        if (-not (Test-Path -LiteralPath $hostKey)) {
            # A stock root may allow read-only access. Generate the secret inside
            # an exclusively SYSTEM/Admin directory, then move its protected file.
            $keyDirectory = Join-Path $root ('.examlab-key-' + [Guid]::NewGuid().ToString('N'))
            New-ExamLabSshPrivateDirectory $keyDirectory
            $generated = Join-Path $keyDirectory 'key'
            try {
                $null = & $keygen -q -t ed25519 -N '' -f $generated 2>&1
                if ($LASTEXITCODE -ne 0) { throw 'Не удалось создать ключ хоста OpenSSH.' }
                Set-Acl -LiteralPath $generated -AclObject (Get-ExamLabSshSecurity $false)
                Assert-ExamLabSshPrivatePath $generated
                [IO.File]::Move($generated, $hostKey)
            } finally {
                foreach ($temporary in @($generated, ($generated + '.pub'))) {
                    if (Test-Path -LiteralPath $temporary) { [IO.File]::Delete($temporary) }
                }
                [IO.Directory]::Delete($keyDirectory)
            }
        }
        if ((Get-Item -LiteralPath $hostKey -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Недопустимый путь закрытого ключа хоста.'
        }
        Set-Acl -LiteralPath $hostKey -AclObject (Get-ExamLabSshSecurity $false)
        Assert-ExamLabSshPrivatePath $hostKey
        Save-ExamLabSshFileOwnership $hostKey ([Convert]::FromHexString((Get-FileHash -LiteralPath $hostKey -Algorithm SHA256).Hash))
        Write-ExamLabSshPrivateFile $config $configuration
        Write-ExamLabSshPrivateFile $authorized $authLine
        Repair-ExamLabSshHostPublicKey $keygen $root
        Assert-ExamLabSshEffectiveConfig $sshd $config $AccountName
        $fingerprint = Get-ExamLabSshHostFingerprint $keygen $root
        foreach ($rule in $rules[1..2]) { Enable-ExamLabSshFirewallRule $rule }
        Assert-ExamLabSshFirewallReady
        Set-Service -Name sshd -StartupType Automatic
        Start-Service -Name sshd
        $deadline = (Get-Date).AddSeconds(10)
        do {
            try { Assert-ExamLabSshListener $sshd; break }
            catch {
                if ((Get-Date) -ge $deadline) { throw }
                Start-Sleep -Milliseconds 250
            }
        } while ($true)
        Save-ExamLabSshServiceAccount $root
        Remove-NetFirewallRule -PolicyStore PersistentStore -Name $guard.Name
        if (@(Get-ExamLabSshFirewallRule $guard.Name 'ActiveStore').Count) {
            throw 'Не удалось снять временную блокировку установки OpenSSH.'
        }
        Write-ExamLabSshPrivateFile $marker ($readyPrefix + $fingerprint)
        return $fingerprint
    } catch {
        if ($ownedService) {
            try {
                Set-Service -Name sshd -StartupType Disabled
                Stop-Service -Name sshd
            } catch {
                Write-Warning 'Не удалось остановить управляемый sshd. Проверьте блокировку порта 22.'
            }
        }
        try { Enable-ExamLabSshFirewallRule $guard } catch { Write-Warning 'Не подтверждена временная блокировка OpenSSH.' }
        throw
    }
}
