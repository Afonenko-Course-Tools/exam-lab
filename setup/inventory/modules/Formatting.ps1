# Библиотека функций подсистемы inventory; подключается в области видимости владельца.

function Get-InventoryReadFailure($Failure) {
    if ($Failure.CategoryInfo.Category -in 'PermissionDenied', 'SecurityError' -or
        $Failure.Exception -is [UnauthorizedAccessException] -or
        ($Failure.Exception -is [Microsoft.Management.Infrastructure.CimException] -and
            $Failure.Exception.StatusCode -eq 'AccessDenied')) { return 'Отказано в чтении' }
    if ($Failure.Exception -is [Management.Automation.ItemNotFoundException]) { return 'Отсутствует' }
    return 'Ошибка источника'
}

function Read-InventoryData([string]$Name, [scriptblock]$Read) {
    try {
        $data = @(& $Read)
        Export-Clixml -InputObject $data -LiteralPath (Join-Path $raw "$Name.clixml") -Depth 4
        $sourceStatus[$Name] = if ($data.Count) { 'Прочитан' } else { 'Нет данных' }
        $data
    } catch {
        $sourceStatus[$Name] = Get-InventoryReadFailure $_
        $_ | Format-List * -Force | Out-File -LiteralPath (Join-Path $raw "$Name-error.txt") -Encoding UTF8
        throw
    }
}

function Section([string]$Title, [scriptblock]$Read) {
    ''
    "[$Title]"
    try {
        $rows = @(& $Read)
        if ($rows.Count) { $rows } else { 'Нет данных.' }
    } catch { "$(Get-InventoryReadFailure $_). Подробности в архиве." }
}

function Size($Value) {
    if ($null -eq $Value) { return $unknown }
    '{0} байт ({1:N2} ГиБ)' -f [uint64]$Value, ($Value / 1GB)
}

function YesNo($Value) {
    if ($Value -is [bool]) { if ($Value) { 'да' } else { 'нет' } } else { $unknown }
}

function Letter($Value) {
    if ([string]$Value -match '\A([A-Za-z]):?(?:\\|\z)') { return $Matches[1].ToUpperInvariant() + ':' }
    '—'
}

function AssociationDeviceId($Reference) {
    if ($Reference -is [string]) {
        if ($Reference -match 'DeviceID="([^"\r\n]+)"') { $Matches[1] }
    } elseif ($null -ne $Reference -and $Reference.PSObject.Properties['DeviceID']) { $Reference.DeviceID }
}

function Read-InventoryPolicy([string]$Path) {
    try { $null = Get-Item -LiteralPath $Path }
    catch [Management.Automation.ItemNotFoundException] { return }
    Get-ItemProperty -LiteralPath $Path
    foreach ($child in Get-ChildItem -LiteralPath $Path) { Get-ItemProperty -LiteralPath $child.PSPath }
}

function Text($Value) {
    if ($null -eq $Value -or [string]$Value -notmatch '\A[\p{L}\p{N} ()+.,_/@-]{1,90}\z') { return $unknown }
    [string]$Value
}

function Code($Value, $Names) {
    if ($null -eq $Value) { return $unknown }
    if ($Names.ContainsKey([int]$Value)) { return $Names[[int]$Value] }
    "код $([int]$Value)"
}

function Read-Report([string]$Name) {
    $path = Join-Path $report $Name
    if ([IO.File]::Exists($path)) { Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json }
}

function Read-PolicyConsole([string]$Name, [string]$Executable, [string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    & (Join-Path ([Environment]::GetFolderPath('System')) $Executable) @Arguments 2>&1 |
        Out-File -LiteralPath (Join-Path $raw "$Name.txt") -Encoding UTF8 -ErrorAction Stop
    $code = $LASTEXITCODE
    "ExitCode=$code" | Set-Content -LiteralPath (Join-Path $raw "$Name-exit.txt") -Encoding UTF8 -ErrorAction Stop
    if ($code -eq 0) { return 'Прочитан' }
    if ($code -in 5, -2147024891) { return 'Отказано в чтении' }
    'Ошибка источника'
}
