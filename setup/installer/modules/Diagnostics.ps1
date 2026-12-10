# Фазы установки и сохранение отчётов SYSTEM-задач.
# Загружается в области видимости основной точки входа.

function Add-InstallPhase([string]$Phase) {
    try {
        [IO.File]::AppendAllText((Join-Path $diagnosticReport 'install-phase.txt'),
            "$([DateTime]::UtcNow.ToString('o')) $Phase`r`n")
    } catch { Write-Warning 'Installation phase log unavailable.' }
}

function Save-InstallReport([string]$Name, $Value) {
    ConvertTo-Json -InputObject $Value -Depth 14 |
        Set-Content -LiteralPath (Join-Path $diagnosticReport $Name) -Encoding utf8
}

function Copy-CurrentTaskReport([string]$Name, [DateTime]$Before) {
    $source = Join-Path $examLabStatePath "$Name.log"
    try {
        if ([IO.File]::GetLastWriteTimeUtc($source) -gt $Before) {
            Assert-ExamLabProtectedPath $source
            [IO.File]::Copy($source, (Join-Path $diagnosticReport "system-$Name.log"))
        }
    } catch { Write-Warning "Could not preserve the $Name task report: $_" }
}
