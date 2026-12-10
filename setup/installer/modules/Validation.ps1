# Библиотека функций подсистемы installer; подключается в области видимости владельца.

function Assert-NativeAMD64 {
    # Тот же native API, что в Prepare-ExamLab; x64-эмуляция на ARM64 не подходит.
    $build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
    $product = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions'
    if ($build -lt 19041 -or $product.ProductType -ne 'WinNT') { throw 'Нужен Windows client build19041 или новее.' }
    if (-not ('ExamLabNativePlatform' -as [type])) {
        Add-Type -TypeDefinition ([IO.File]::ReadAllText((Join-Path $PSScriptRoot '../../../windows/shared/native/ExamLabNativePlatform.cs')))
    }
    [UInt16]$processMachine = 0; [UInt16]$nativeMachine = 0
    $currentProcess = [Diagnostics.Process]::GetCurrentProcess()
    try {
        try { $detected = [ExamLabNativePlatform]::IsWow64Process2($currentProcess.Handle,[ref]$processMachine,[ref]$nativeMachine) }
        catch { throw 'Не удалось определить native architecture Windows через IsWow64Process2.' }
        if (-not $detected) { throw ('IsWow64Process2 не определил native architecture; Win32 error ' + [Runtime.InteropServices.Marshal]::GetLastWin32Error()) }
        if ($nativeMachine -ne 0x8664) { throw ('Нужна native AMD64 Windows; NativeMachine=0x{0:X4}' -f $nativeMachine) }
    } finally { $currentProcess.Dispose() }
}

function Assert-NoLegacyState([string]$Path) {
    if (Test-Path -LiteralPath (Join-Path $Path 'state.json')) {
        throw 'Обнаружен legacy state.json: новая установка запрещена. Сохраните старые код и данные для отдельного разбора; новый normal не завершает старый цикл'
    }
}

function Get-ConfigurationHash([string]$Path) {
    $inputFile = [IO.File]::Open($Path,'Open','Read','Read')
    $sources.Add($inputFile)
    $hash = (Get-FileHash -InputStream $inputFile -Algorithm SHA256).Hash
    $inputFile.Position = 0
    $reader = [IO.StreamReader]::new($inputFile,[Text.Encoding]::UTF8,$true,4096,$true)
    try { $configuration = $reader.ReadToEnd() | ConvertFrom-Json -DateKind String } finally { $reader.Dispose() }
    if ($configuration -isnot [pscustomobject] -or @($configuration.PSObject.Properties.Name | Where-Object {$_ -notin @('OrdinaryAccounts','Network')}).Count -or
        $configuration.PSObject.Properties.Name -notcontains 'OrdinaryAccounts' -or
        $configuration.OrdinaryAccounts -isnot [array] -or $configuration.OrdinaryAccounts.Count -eq 0) {
        throw 'pc.json: непустой OrdinaryAccounts и необязательный Network'
    }
    $sids = @{}; $names = @{}
    foreach ($account in $configuration.OrdinaryAccounts) {
        if ($account -isnot [pscustomobject] -or @($account.PSObject.Properties).Count -ne 2 -or
            $account.PSObject.Properties.Name -notcontains 'Sid' -or $account.PSObject.Properties.Name -notcontains 'Name' -or
            $account.Sid -isnot [string] -or $account.Sid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$' -or
            $account.Name -isnot [string] -or [string]::IsNullOrWhiteSpace($account.Name) -or $account.Name.Trim() -cne $account.Name -or
            $account.Name -match '[\\/\x00-\x1f]') {
            throw 'Каждый OrdinaryAccounts должен содержать только явные Sid и Name локального пользователя'
        }
        if ($sids.ContainsKey($account.Sid) -or $names.ContainsKey($account.Name)) { throw 'Повторяющиеся Sid/Name в OrdinaryAccounts недопустимы' }
        $sids[$account.Sid] = $true; $names[$account.Name] = $true
    }
    if ($configuration.PSObject.Properties.Name -contains 'Network') {
        if ($null -eq $configuration.Network) { throw 'Явный Network:null недопустим; удалите необязательный раздел.' }
        Test-ExamNetworkConfig $configuration.Network
    }
    $hash
}

function Assert-ConfigurationRevision([string]$Path, [string]$Hash) {
    foreach ($name in @('usb.json','network-owned.json')) {
        $intentPath=Join-Path $Path $name
        if (Test-Path -LiteralPath $intentPath) {
            $intent=[IO.File]::ReadAllText($intentPath) | ConvertFrom-Json -DateKind String
            if ($intent.ConfigRevision -isnot [string] -or $intent.ConfigRevision -ne $Hash) {
                throw "Конфигурация компонента $name отличается: явная смена pc.json не выполняется установщиком"
            }
        }
    }
    $modePath = Join-Path $Path 'mode.json'
    if (Test-Path -LiteralPath $modePath) {
        $mode = Get-Content -LiteralPath $modePath -Raw | ConvertFrom-Json -DateKind String
        if (-not $mode -or $mode.PSObject.Properties.Name -notcontains 'Revision' -or
            $mode.Revision -isnot [string] -or $mode.Revision -notmatch '^[0-9a-fA-F]{64}$' -or $mode.Revision -ne $Hash) {
            throw 'mode.json относится к другой или неизвестной конфигурации: смена roster требует отдельной административной подготовки'
        }
        $installed = Join-Path $Path 'pc.json'
        if ((Test-Path -LiteralPath $installed) -and (Get-FileHash -LiteralPath $installed -Algorithm SHA256).Hash -ne $Hash) {
            throw 'Прежний pc.json не совпадает с mode.json: roster не заменяется установщиком'
        }
    }
}
