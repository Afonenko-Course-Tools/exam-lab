# Установка и привязка файловой тревоги Wazuh.
# Загружается в области видимости основной точки входа.

function Set-UpAlert {
    $alertRoot = Join-Path $programFiles 'ExamLabAlert'
    $alertKey = 'HKLM:\SOFTWARE\ExamLabAlertPilot'
    $alertSource = Join-Path $package 'windows\alert'
    $accountsFile = 'ExamLab.LocalAccounts.ps1'
    $files = @($accountsFile, 'ExamLabAlert.ps1', 'Show-ExamLabAlert.ps1', 'Test-ExamLabFileReadAudit.ps1', 'Wait-ExamLabFileRead.ps1',
        'modules/Screen.ps1', 'modules/State.ps1', 'native/DesktopVisibility.cs', 'accounts/native/ExamLabLocalGroup.cs')
    $legacyHashes = @{
        'ExamLabAlert.ps1' = @('311EDA1DA36F26BC7A981174C89E3408A249FF803411399422BBC63E9A17C110',
            'B314885A1629D6BD477357A4BFC632E0BDA02F90F91ABC7BE0DDD67F3D1D39EE')
        'Show-ExamLabAlert.ps1' = '09F809888C03D3A7BDF286118257537C77B4CE51025D7DEE12BA482523A08098'
    }
    $defined = (Test-Path -LiteralPath $alertKey) -and
        (Test-Path -LiteralPath (Join-Path $alertRoot 'Private') -PathType Container) -and
        [Diagnostics.EventLog]::SourceExists('ExamLab-Alert')
    if (-not (Test-Path -LiteralPath $alertRoot)) {
        if ((Test-Path -LiteralPath $alertKey) -or [Diagnostics.EventLog]::SourceExists('ExamLab-Alert')) {
            throw 'An existing ExamLabAlert registry key or event source requires administrator review.'
        }
        New-SetupDirectory $alertRoot -ReadOnlyForUsers
    } elseif (-not $defined -and -not (Test-ExamLabOwnedResource $ownership $alertRoot)) {
        throw 'An incomplete ExamLabAlert installation requires administrator review.'
    }
    Assert-ExamLabProtectedPath $alertRoot -Readable
    foreach ($name in $files) {
        $source = if ($name -eq $accountsFile -or $name -ceq 'accounts/native/ExamLabLocalGroup.cs') { Join-Path $package "windows\$name" }
            else { Join-Path $alertSource $name }
        $target = Join-Path $alertRoot $name
        $directory = Split-Path -Parent $target
        if (-not (Test-Path -LiteralPath $directory)) { New-SetupDirectory $directory -ReadOnlyForUsers }
        Assert-ExamLabProtectedPath $directory -Readable
        if (Test-Path -LiteralPath $target) {
            Assert-ExamLabProtectedPath $target -Readable
            $installedHash = (Get-FileHash -LiteralPath $target).Hash
            if ($installedHash -ceq (Get-FileHash -LiteralPath $source).Hash) { continue }
            $legacy = $defined -and $legacyHashes[$name] -ccontains $installedHash
            if (-not $legacy -and -not (Test-ExamLabOwnedResource $ownership $alertRoot)) {
                throw "The prior ExamLabAlert file differs: $name."
            }
        }
        Copy-ExamLabFileAtomically $source $target
    }
    if (-not $defined) {
        $arguments = @('-Action', 'Initialize')
        if (Test-ExamLabOwnedResource $ownership $alertRoot) { $arguments += '-ResumeInitialize' }
        $PSNativeCommandUseErrorActionPreference = $false
        & $examLabPowerShell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $alertRoot 'ExamLabAlert.ps1') @arguments
        if ($LASTEXITCODE -ne 0) { throw "ExamLabAlert initialization failed with exit code $LASTEXITCODE." }
    }
}
