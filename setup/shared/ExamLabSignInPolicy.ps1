function Get-ExamLabSignInPolicy {
    $path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $name = 'DontDisplayLastUserName'
    $result = [ordered]@{
        Name=$name; Status='Unknown'; Value=$null; ValueKind=$null; Error=$null
    }
    try {
        $key = Get-Item -LiteralPath $path -ErrorAction Stop
        try {
            if ($name -notin $key.GetValueNames()) {
                $result.Status = 'NotConfigured'
            } else {
                $result.Value = $key.GetValue($name)
                $result.ValueKind = [string]$key.GetValueKind($name)
                $result.Status = if ($result.ValueKind -ne 'DWord') { 'Unexpected' }
                    elseif ($result.Value -eq 1) { 'Hidden' }
                    elseif ($result.Value -eq 0) { 'Shown' }
                    else { 'Unexpected' }
            }
        } finally { $key.Dispose() }
    } catch { $result.Error = $_.Exception.Message }
    [pscustomobject]$result
}
