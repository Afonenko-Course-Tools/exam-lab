# Учёт и очистка закреплённых загрузок.
# Загружается в области видимости основной точки входа.

function Save-ExamLabCachedDownloads($Artifacts) {
    $path = Join-Path $examLabReportsPath 'downloads-owned.json'
    $known = @()
    if (Test-Path -LiteralPath $path) { $known = @(Read-ExamLabProtectedJson $path) }
    foreach ($artifact in $Artifacts) {
        if ($artifact.Name -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._-]+\z' -or
            $artifact.SHA256 -notmatch '\A[0-9a-fA-F]{64}\z' -or [long]$artifact.Bytes -le 0) {
            throw 'Invalid pinned download.'
        }
        $known = @($known | Where-Object { $_.Name -cne $artifact.Name -or $_.SHA256 -cne $artifact.SHA256 })
        $known += [pscustomobject]@{Name=$artifact.Name;SHA256=$artifact.SHA256;Bytes=[long]$artifact.Bytes}
    }
    Write-ExamLabMaintenanceJson $path @($known)
}

function Remove-ExamLabCachedDownloads {
    $path = Join-Path $examLabReportsPath 'downloads-owned.json'
    if (-not (Test-Path -LiteralPath $path)) { return }
    $cache = Join-Path $examLabReportsPath 'Downloads'
    $records = foreach ($artifact in @(Read-ExamLabProtectedJson $path)) {
        if ($artifact.Name -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._-]+\z' -or $artifact.SHA256 -notmatch '\A[0-9a-fA-F]{64}\z') { throw 'Invalid download ownership record.' }
        foreach ($name in $artifact.Name, "$($artifact.Name).$($artifact.SHA256).partial") {
            $target = Join-Path $cache $name
            $status='Absent'; $errorText=$null
            try {
                if (Test-Path -LiteralPath $target) {
                    Assert-ExamLabProtectedPath $cache
                    Assert-ExamLabProtectedPath $target
                    $item = Get-Item -LiteralPath $target -Force
                    if ($item.PSIsContainer -or $item.Length -gt [long]$artifact.Bytes) { throw 'Unexpected download shape or size.' }
                    if ($name -ceq $artifact.Name -and ($item.Length -ne [long]$artifact.Bytes -or
                        (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ine $artifact.SHA256)) { throw 'Pinned download changed.' }
                    [IO.File]::Delete($target)
                    $status='Removed'
                }
            } catch { $status='Retained';$errorText=$_.Exception.Message;Write-Warning "Download retained: $target ($errorText)" }
            [pscustomobject]@{Path=$target;Status=$status;Error=$errorText}
        }
    }
    Write-ExamLabMaintenanceJson (Join-Path $examLabReportsPath 'uninstall-downloads.json') @($records)
    if (Test-Path -LiteralPath $cache) {
        foreach ($item in Get-ChildItem -LiteralPath $cache -Force) { Write-Warning "Download residue requires review: $($item.FullName)" }
    }
}
