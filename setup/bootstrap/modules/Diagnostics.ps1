# Архив диагностики, квитанции и адресная повторная отправка.
# Загружается в области видимости основной точки входа.

function Complete-DiagnosticArchive([string]$Directory) {
    $archive = Join-Path $Directory 'diagnostics.zip'
    if ([IO.File]::Exists($archive)) { return }
    $temporary = "$archive.partial"
    if ($admin -and (Test-Path -LiteralPath $temporary)) { Assert-ExamLabProtectedPath $temporary }
    [IO.File]::Delete($temporary)
    try {
        [IO.Compression.ZipFile]::CreateFromDirectory((Join-Path $Directory 'report'), $temporary)
        [IO.File]::Move($temporary, $archive)
    } finally { [IO.File]::Delete($temporary) }
}

function Complete-InterruptedDiagnostics([string]$Directory) {
    if ([IO.File]::Exists((Join-Path $Directory 'diagnostics.zip'))) { return }
    $startFile = Join-Path $Directory 'attempt-start.json'
    $receiverFile = Join-Path $Directory 'delivery-target.txt'
    $attemptLockPath = Join-Path $Directory 'attempt.lock'
    if (-not ([IO.File]::Exists($startFile) -and [IO.File]::Exists($receiverFile) -and
        [IO.File]::Exists($attemptLockPath))) { return }
    if ($admin) {
        foreach ($candidate in $startFile, $receiverFile, $attemptLockPath) { Assert-ExamLabProtectedPath $candidate }
    }
    if ([IO.File]::ReadAllText($receiverFile) -cne $receiver) { return }
    $previousLock = $null
    $childLock = $null
    try {
        try {
            $previousLock = [IO.File]::Open($attemptLockPath, 'Open', 'ReadWrite', 'None')
            $childLockPath = Join-Path $Directory 'child.lock'
            if ([IO.File]::Exists($childLockPath)) {
                if ($admin) { Assert-ExamLabProtectedPath $childLockPath }
                $childLock = [IO.File]::Open($childLockPath, 'Open', 'ReadWrite', 'None')
            }
        } catch [IO.IOException] { return }
        $previousReport = Join-Path $Directory 'report'
        if ($admin) { Assert-ExamLabProtectedPath $previousReport }
        $summary = Join-Path $previousReport 'attempt.json'
        if (-not [IO.File]::Exists($summary)) {
            $start = [IO.File]::ReadAllText($startFile) | ConvertFrom-Json
            [ordered]@{
                Attempt=$start.Attempt; Release=$start.Release; Action=$start.Action; StartedUtc=$start.StartedUtc
                Interrupted=$true; RecoveredUtc=[DateTime]::UtcNow
            } | ConvertTo-Json | Set-Content -LiteralPath $summary -Encoding UTF8
        }
        Complete-DiagnosticArchive $Directory
    } finally {
        if ($childLock) { $childLock.Dispose() }
        if ($previousLock) { $previousLock.Dispose() }
    }
}

function Send-Diagnostics([string]$Directory) {
    $archive = Join-Path $Directory 'diagnostics.zip'
    $receipt = Join-Path $Directory 'upload-result.json'
    $receiverFile = Join-Path $Directory 'delivery-target.txt'
    if ($offline -or -not (Test-Path -LiteralPath $archive -PathType Leaf) -or
        -not (Test-Path -LiteralPath $receiverFile -PathType Leaf)) { return }
    if ($admin) {
        Assert-ExamLabProtectedPath $archive
        Assert-ExamLabProtectedPath $receiverFile
    }
    if (-not $admin) {
        foreach ($candidate in $archive, $receiverFile) {
            if ((Get-Item -LiteralPath $candidate -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
        }
    }
    if ([IO.File]::ReadAllText($receiverFile) -cne $receiver) { return }
    $archiveStream = [IO.File]::Open($archive, 'Open', 'Read', 'Read')
    try {
        $length = $archiveStream.Length
        if ($length -gt 8MB) { throw 'Размер ZIP превышает лимит приёмника 8 МиБ.' }
        $archiveSha256 = (Get-FileHash -InputStream $archiveStream -Algorithm SHA256).Hash.ToLowerInvariant()
        $archiveStream.Position = 0
        if (Test-Path -LiteralPath $receipt -PathType Leaf) {
            if ($admin) { Assert-ExamLabProtectedPath $receipt }
            try {
                $saved = [IO.File]::ReadAllText($receipt) | ConvertFrom-Json
                if ($saved.reportId -is [string] -and $saved.reportId -cmatch '\A[0-9a-f]{32}\z') {
                    # Legacy receipts carry only the opaque server ID.
                    if (-not $saved.PSObject.Properties['archiveSha256'] -or
                        ($saved.archiveSha256 -is [string] -and $saved.archiveSha256 -ceq $archiveSha256)) {
                        return $saved.reportId
                    }
                }
            } catch { }
            Write-Warning "Invalid diagnostics receipt in $Directory. Sending the local ZIP."
        }
        Start-BootstrapTransport
        $request = $transport.Request("$baseUrl/diagnostics")
        $request.Method = 'POST'
        $request.ContentType = 'application/zip'
        $request.AllowWriteStreamBuffering = $false
        $request.ServicePoint.Expect100Continue = $false
        $request.ContentLength = $length
        $output = $request.GetRequestStream()
        try { $archiveStream.CopyTo($output) } finally { $output.Dispose() }
        $response = $request.GetResponse()
        try {
            if ([int]$response.StatusCode -ne 201) { throw "Unexpected diagnostics status $([int]$response.StatusCode)." }
            $reader = [IO.StreamReader]::new($response.GetResponseStream())
            try {
                $content = $reader.ReadToEnd()
                $id = ($content | ConvertFrom-Json).reportId
                if ($id -isnot [string] -or $id -cnotmatch '\A[0-9a-f]{32}\z') {
                    throw 'В ответе приёмника нет номера принятого архива.'
                }
            } finally { $reader.Dispose() }
        } finally { $response.Dispose() }
        $temporary = "$receipt.$([Guid]::NewGuid().ToString('N')).tmp"
        try {
            $localReceipt = [ordered]@{ reportId=$id; archiveSha256=$archiveSha256 } | ConvertTo-Json -Compress
            [IO.File]::WriteAllText($temporary, $localReceipt)
            if ([IO.File]::Exists($receipt)) { [IO.File]::Replace($temporary, $receipt, [NullString]::Value) }
            else { [IO.File]::Move($temporary, $receipt) }
        } finally { [IO.File]::Delete($temporary) }
        Write-Host "Diagnostics accepted: $id"
        return $id
    } finally { $archiveStream.Dispose() }
}

function Save-ExamLabSecurityDiagnostics {
    $since = (Get-Date).AddHours(-12)
    $names = @('ExamLab', 'LGPO.exe', 'PowerShell\7\pwsh.exe', $runtime.Name) + @($tools | ForEach-Object { $_.Name })
    $relevant = ($names | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $sources = [ordered]@{
        'Microsoft-Windows-Windows Defender/Operational' = @(1116, 1117, 1118, 1121, 1122, 1123, 1124)
        'Microsoft-Windows-CodeIntegrity/Operational' = @(3033, 3034, 3076, 3077)
        'Microsoft-Windows-AppLocker/EXE and DLL' = @(8003, 8004)
        'Microsoft-Windows-AppLocker/MSI and Script' = @(8006, 8007, 8028, 8029)
    }
    $channels = foreach ($source in $sources.GetEnumerator()) {
        $status = 'Read'
        $reason = $null
        $events = [Collections.Generic.List[object]]::new()
        try {
            $log = Get-WinEvent -ListLog $source.Key -ErrorAction Stop
            if (-not $log.IsEnabled) { $status = 'Disabled' }
            Get-WinEvent -FilterHashtable @{ LogName=$source.Key; Id=$source.Value; StartTime=$since } -MaxEvents 500 -ErrorAction Stop |
                ForEach-Object {
                    try {
                        $xml = $_.ToXml()
                        if ($xml -match $relevant) {
                            $events.Add([pscustomobject]@{ Id=$_.Id; TimeUtc=$_.TimeCreated.ToUniversalTime(); Xml=$xml })
                        }
                    } finally { $_.Dispose() }
                }
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') {
                $status = 'Unavailable'
                $reason = $_.Exception.Message
            }
        }
        [pscustomobject]@{ Channel=$source.Key; Status=$status; Reason=$reason; Events=$events.ToArray() }
    }
    $products = @()
    $productError = $null
    try {
        $products = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -OperationTimeoutSec 10 |
            Select-Object DisplayName, ProductState)
    } catch { $productError = $_.Exception.Message }
    [ordered]@{ SinceUtc=$since.ToUniversalTime(); Channels=@($channels); Antivirus=$products; AntivirusError=$productError } |
        ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $report 'windows-security-events.json') -Encoding UTF8
}
