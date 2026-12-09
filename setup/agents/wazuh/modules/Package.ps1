# Библиотека функций подсистемы wazuh; подключается в области видимости владельца.

function Assert-WazuhMsiDirectory {
    $paths = @(foreach ($path in 'HKLM:\SOFTWARE\WOW6432Node\Wazuh, Inc.\Wazuh Agent',
        'HKLM:\SOFTWARE\Wazuh, Inc.\Wazuh Agent') {
        if (Test-Path -LiteralPath $path) { Get-ItemPropertyValue -LiteralPath $path -Name 'WazuhInstallDir' }
    })
    if ($paths.Count -ne 1 -or $paths[0] -isnot [string] -or $paths[0].TrimEnd('\') -ine $agent) {
        throw 'Каталог, зарегистрированный Wazuh MSI, отличается от выделенной установки.'
    }
}

function Assert-NoWazuhReparseChildren([IO.DirectoryInfo]$Directory) {
    foreach ($child in $Directory.EnumerateFileSystemInfos()) {
        if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "MSI Wazuh остановлен перед удалением. Найдено перенаправление: $($child.FullName)."
        }
        if ($child -is [IO.DirectoryInfo]) { Assert-NoWazuhReparseChildren $child }
    }
}

function Get-WazuhProductCode([string]$Path) {
    $automation = New-Object -ComObject WindowsInstaller.Installer
    $database = $null
    try {
        $database = $automation.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $automation, @($Path, 0))
        $properties = @{}
        foreach ($name in 'ProductCode','ProductVersion') {
            $view = $record = $null
            try {
                $query = 'SELECT `Value` FROM `Property` WHERE `Property` = ''{0}''' -f $name
                $view = $database.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $database, @($query))
                [void]$view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
                $record = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
                if (-not $record) { throw "В подписанном MSI нет значения $name." }
                $properties[$name] = $record.GetType().InvokeMember('StringData', 'GetProperty', $null, $record, @(1))
            } finally {
                foreach ($object in $record, $view) {
                    if ($null -ne $object) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($object) }
                }
            }
        }
        $productCode = $properties.ProductCode
        if ($properties.ProductVersion -cne '4.14.10') { throw 'Подписанный MSI имеет отличающуюся версию Wazuh.' }
        if ($productCode -cnotmatch '\A\{[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}\z') {
            throw 'В подписанном MSI нет корректного ProductCode.'
        }
        $productCode.ToUpperInvariant()
    } finally {
        foreach ($object in $database, $automation) {
            if ($null -ne $object) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($object) }
        }
    }
}

function Read-WazuhPackage([string]$Path) {
    if (-not $UsePublishedInstallers -and (Get-FileHash -LiteralPath $Path -Algorithm SHA512).Hash -cne $msiHash) {
        throw 'SHA-512 MSI Wazuh 4.14.10-1 не совпадает.'
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.GetNameInfo('SimpleName', $false) -cne 'Wazuh, Inc') {
        throw 'Ожидается действительная подпись Wazuh, Inc на MSI.'
    }
    Get-WazuhProductCode $Path
}

function Get-RegisteredWazuhProduct([string]$ProductCode) {
    if ($ProductCode -cnotmatch '\A\{[0-9A-F]{8}-(?:[0-9A-F]{4}-){3}[0-9A-F]{12}\}\z') {
        throw 'Некорректный ProductCode выделенной установки Wazuh.'
    }
    $products = @(foreach ($root in $uninstallRoots) {
        $path = Join-Path $root $ProductCode
        if (Test-Path -LiteralPath $path) { Get-ItemProperty -LiteralPath $path }
    })
    if ($products.Count -gt 1 -or ($products.Count -eq 1 -and
        (-not $products[0].PSObject.Properties['WindowsInstaller'] -or $products[0].WindowsInstaller -ne 1 -or
         -not $products[0].PSObject.Properties['DisplayName'] -or $products[0].DisplayName -cne 'Wazuh Agent' -or
         -not $products[0].PSObject.Properties['DisplayVersion'] -or $products[0].DisplayVersion -cne '4.14.10'))) {
        throw 'Регистрация MSI не совпадает с выделенным продуктом Wazuh.'
    }
    $products
}

function Invoke-WazuhMsi([string]$Arguments) {
    $arguments = "$Arguments /qn /norestart GENERATE_DUMP=0"
    if ($Action -eq 'Install' -and $UsePublishedInstallers -and $env:EXAMLAB_DIAGNOSTICS_DIR) {
        $logPath = Join-Path $env:EXAMLAB_DIAGNOSTICS_DIR 'wazuh-install.log'
        $arguments += ' /L*v "{0}"' -f $logPath
    }
    $process = Start-Process -FilePath $msiexec -ArgumentList $arguments -Wait -PassThru
    if ($process.ExitCode -notin 0, 3010) { throw "MSI Wazuh завершился кодом $($process.ExitCode)." }
}
