# Библиотека функций подсистемы wazuh; подключается в области видимости владельца.

function Get-InstalledRunnerBytes([string]$Path) {
    return ,([IO.File]::ReadAllBytes($Path))
}

function Get-RunnerDependencySource([string]$Name) {
    if ($PSScriptRoot -ieq (Join-Path $code 'agents/wazuh/modules')) { return Join-Path $code $Name }
    if ($Name -ceq 'ExamLab.LocalAccounts.ps1' -or $Name.StartsWith('accounts/')) {
        return Join-Path $runnerWindowsSource $Name
    }
    return Join-Path $runnerSourceRoot $Name
}

function Assert-RunnerDependencies {
    foreach ($name in $runnerDependencies.Keys) {
        $path = Get-RunnerDependencySource $name
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $runnerDependencies[$name]) {
            throw "Изменена библиотека Wazuh: $name."
        }
    }
}

function Save-RunnerDependencies($State) {
    $proof = if ($State -and $State.PSObject.Properties['Dependencies']) {
        $State.Dependencies | ConvertFrom-Json
    }
    # Проверяем все прежние файлы до первой записи. После прерывания принимается
    # только исходное или уже доставленное значение, не неизвестное содержимое.
    $manifestTarget = Join-Path $code 'agents/wazuh/release-files.psd1'
    if (Test-Path -LiteralPath $manifestTarget) {
        Assert-AdministrativePath $manifestTarget -Private
        $currentManifest = (Get-FileHash -LiteralPath $manifestTarget -Algorithm SHA256).Hash
        $incomingManifest = (Get-FileHash -LiteralPath $runnerManifest -Algorithm SHA256).Hash
        if ($currentManifest -cne $incomingManifest -and (-not $State -or
            -not $State.PSObject.Properties['ManifestSha256'] -or $State.ManifestSha256 -cne $currentManifest)) {
            throw 'Не подтверждено владение manifest Wazuh.'
        }
    }
    foreach ($name in $runnerDependencies.Keys) {
        $target = Join-Path $code $name
        if (Test-Path -LiteralPath $target) {
            Assert-AdministrativePath $target -Private
            $current = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
            $prior = if ($proof) { $proof.PSObject.Properties[$name] }
            if ($current -cne $runnerDependencies[$name] -and (-not $prior -or $current -cne $prior.Value)) {
                throw "Не подтверждено владение библиотекой Wazuh: $name."
            }
        }
    }
    foreach ($name in $runnerDependencies.Keys) {
        $target = Join-Path $code $name
        $current = $code
        $parts = $name.Split('/')
        if ($parts.Count -gt 1) {
            foreach ($part in $parts[0..($parts.Count - 2)]) {
                $current = Join-Path $current $part
                if (-not (Test-Path -LiteralPath $current)) { [void][IO.Directory]::CreateDirectory($current) }
                Assert-AdministrativePath $current -Private
            }
        }
        $source = Get-RunnerDependencySource $name
        if ((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -cne $runnerDependencies[$name]) {
            throw "Исходная библиотека Wazuh изменилась: $name."
        }
        Set-PreparedFile $target ([IO.File]::ReadAllBytes($source)) $null
    }
    $manifestTarget = Join-Path $code 'agents/wazuh/release-files.psd1'
    Set-PreparedFile $manifestTarget ([IO.File]::ReadAllBytes($runnerManifest)) $null
    Set-ItemProperty -LiteralPath $marker -Name Dependencies -Value ($runnerDependencies | ConvertTo-Json -Compress)
    Set-ItemProperty -LiteralPath $marker -Name ManifestSha256 -Value (Get-FileHash -LiteralPath $runnerManifest -Algorithm SHA256).Hash
}

function Assert-RunnerDirectory {
    Assert-RunnerDependencies
    $allowed = @($runnerDependencies.Keys) + @('agents/wazuh/release-files.psd1')
    $directories = @{}
    foreach ($name in $allowed) {
        $parts = $name.Split('/')
        for ($count = 1; $count -lt $parts.Count; $count++) {
            $directories[($parts[0..($count - 1)] -join '/')] = $true
        }
    }
    $items = @(Get-ChildItem -LiteralPath $code -Recurse -Force)
    foreach ($item in $items) {
        Assert-AdministrativePath $item.FullName -Private
        $relative = $item.FullName.Substring($code.Length + 1).Replace('\', '/')
        if ($item.PSIsContainer) {
            if (-not $directories.ContainsKey($relative)) { throw "Закрытый каталог содержит неизвестный каталог: $relative." }
            continue
        }
        if ($relative -cnotin ($allowed + @('Install-ExamLabWazuh.ps1','service.lock'))) {
            throw "Закрытый каталог содержит неизвестный файл: $relative."
        }
    }
    return $items
}

function Remove-RunnerDependencies {
    $items = @(Assert-RunnerDirectory)
    foreach ($name in @($runnerDependencies.Keys) + @('agents/wazuh/release-files.psd1')) {
        Remove-Item -LiteralPath (Join-Path $code $name)
    }
    foreach ($directory in @($items | Where-Object PSIsContainer | Sort-Object FullName -Descending)) {
        if (-not @(Get-ChildItem -LiteralPath $directory.FullName -Force).Count) { [IO.Directory]::Delete($directory.FullName) }
    }
}

function Assert-NoReparse([string]$Path) {
    for ($item = Get-Item -LiteralPath $Path -Force; $null -ne $item; $item = if ($item -is [IO.DirectoryInfo]) { $item.Parent } else { $item.Directory }) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'В пути собственной установки найдено перенаправление файловой системы.'
        }
    }
}

function Assert-AdministrativePath([string]$Path, [switch]$Private, [switch]$AllowTrustedInstaller) {
    Assert-NoReparse $Path
    $acl = Get-Acl -LiteralPath $Path
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trustedSids) {
        throw "Чужой владелец пути Wazuh: $Path."
    }
    $writeAccess = [Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor
        [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [Security.AccessControl.FileSystemRights]::TakeOwnership
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -in $trustedSids) { continue }
        if ($AllowTrustedInstaller -and $rule.IsInherited -and $rule.IdentityReference.Value -eq $trustedInstallerSid) { continue }
        if ($rule.IdentityReference.Value -eq 'S-1-3-0' -and
            ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
        if ($Private -or ($rule.FileSystemRights -band $writeAccess)) { throw "Небезопасный доступ: $Path." }
    }
}

function Set-PreparedFile([string]$Path, [byte[]]$Bytes, $Acl) {
    $pending = "$Path.examlab-next"
    if (Test-Path -LiteralPath $pending) {
        Assert-AdministrativePath $pending
        Remove-Item -LiteralPath $pending
    }
    [IO.File]::Create($pending).Dispose()
    if ($Acl) { Set-Acl -LiteralPath $pending -AclObject $Acl }
    [IO.File]::WriteAllBytes($pending, $Bytes)
    if (Test-Path -LiteralPath $Path) {
        Assert-AdministrativePath $Path
        if ($Acl) { Set-Acl -LiteralPath $Path -AclObject $Acl }
        [IO.File]::Replace($pending, $Path, [NullString]::Value)
    } else {
        [IO.File]::Move($pending, $Path)
    }
}

function Assert-OwnedInstallation($State, [switch]$CheckCollection, [string]$RunnerSha256) {
    if ($State.InstallState -cne 'Installed') {
        throw 'Подготовка Wazuh прервана. Проверьте состояние MSI и службы перед повтором.'
    }
    $service = Get-AgentService
    Assert-AgentService $service
    if ($State.PSObject.Properties['ProductCode'] -and -not (Get-RegisteredWazuhProduct $State.ProductCode)) {
        throw 'Регистрация выделенного MSI Wazuh отсутствует.'
    }
    if ($service.StartMode -ne 'Manual') { throw 'Изменён режим запуска WazuhSvc.' }
    if (-not $RunnerSha256) { $RunnerSha256 = $State.SourceSha256 }
    $files = @(
        @{ Path = $installedScript; Hash = $RunnerSha256 },
        @{ Path = $exe; Hash = $State.AgentSha256 }
    )
    Assert-AdministrativePath $agent
    if ($CheckCollection) {
        Assert-AdministrativePath (Split-Path -Parent $response)
        Assert-AdministrativePath $clientKeys -Private
        $files += @(
            @{ Path = $config; Hash = $State.ConfigSha256 },
            @{ Path = $internalOptions; Hash = $State.OptionsSha256 },
            @{ Path = $response; Hash = $State.ResponseSha256 },
            @{ Path = $clientKeys; Hash = $State.ClientKeySha256 }
        )
    }
    foreach ($file in $files) {
        Assert-AdministrativePath $file.Path
        if ((Get-FileHash -LiteralPath $file.Path -Algorithm SHA256).Hash -cne $file.Hash) {
            throw "Изменён файл выделенной установки Wazuh: $($file.Path)."
        }
    }
}

function Update-OwnedRunner($State, [string]$IncomingHash, [byte[]]$RunnerBytes) {
    Assert-AdministrativePath $installedScript -Private
    $installedHash = (Get-FileHash -LiteralPath $installedScript).Hash
    if ($State.SourceSha256 -ceq $IncomingHash -and $installedHash -ceq $IncomingHash) {
        Assert-OwnedInstallation $State -CheckCollection
        return $false
    }
    # Старый маркер и новый файл возможны после прерывания атомарной замены.
    $modularProof = $State.PSObject.Properties['Dependencies'] -and $State.PSObject.Properties['ManifestSha256']
    if (($State.SourceSha256 -cnotin $previousRunnerHashes -and -not $modularProof) -or
        ($installedHash -cne $State.SourceSha256 -and $installedHash -cne $IncomingHash)) {
        throw 'Версия установленного сценария не соответствует поддерживаемому переходу Wazuh.'
    }
    Assert-OwnedInstallation $State -CheckCollection -RunnerSha256 $installedHash
    if ((Get-AgentService).State -ne 'Stopped') { throw 'Обновление сценария требует остановленного WazuhSvc.' }
    Save-RunnerDependencies $State
    if ($installedHash -cne $IncomingHash) {
        Set-PreparedFile $installedScript $RunnerBytes $null
    }
    if ((Get-FileHash -LiteralPath $installedScript).Hash -cne $IncomingHash) { throw 'Не совпал хеш после замены.' }
    Set-ItemProperty -LiteralPath $marker -Name SourceSha256 -Value $IncomingHash
    Assert-OwnedInstallation (Get-ItemProperty -LiteralPath $marker) -CheckCollection
    return $true
}

function Get-AgentKeyLine([string]$Path) {
    try {
        $inputFile = Get-Item -LiteralPath $Path -Force
        if ($inputFile.PSIsContainer -or $inputFile.Length -gt 1024) { throw 'Размер' }
        $encoded = [IO.File]::ReadAllText($inputFile.FullName).Trim()
        $line = [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String($encoded))
        if ($line -cnotmatch '^\d{3,8} [A-Za-z0-9_.-]+ [A-Za-z0-9.:/_-]+ [A-Fa-f0-9]{64}$') { throw 'Формат' }
        $line
    } catch {
        throw 'Не удалось прочитать один ключ, экспортированный менеджером Wazuh.'
    }
}
