# Библиотека функций подсистемы alert; подключается в области видимости владельца.

function Save-State($Value) {
    Set-ItemProperty -LiteralPath $registryPath -Name Status -Value ($Value | ConvertTo-Json -Compress -Depth 3)
}

function ConvertFrom-AlertState([string]$Json) {
    if (-not $Json) { return }
    $value = ConvertFrom-Json -DateKind String -InputObject $Json
    if ($null -eq $value) { return }
    foreach ($name in 'Revision','BootUtc','OpaqueGuestSessionId','AuthenticationId','SecurityReadRecordId',
        'SignalIssued','Reason','ShownUtc','AcknowledgementId','AcknowledgementAcceptedUtc','ScreenClosedUtc','LastAcknowledgement') {
        if (-not $value.PSObject.Properties[$name]) {
            Add-Member -InputObject $value -NotePropertyName $name -NotePropertyValue $null
        }
    }
    $value
}

function Get-Acknowledgement($Value) {
    if ($null -eq $Value) { return }
    if (-not $Value.AcknowledgedUtc) { return $Value.LastAcknowledgement }
    $Value | Select-Object RunId, GuestSid, SessionId, Revision, BootUtc, OpaqueGuestSessionId,
        AcknowledgedUtc, AcknowledgedBy, AcknowledgedBySid, AcknowledgementId, ScreenClosedUtc
}

function Get-AlertUtc([DateTime]$Utc = [DateTime]::UtcNow) {
    $Utc.ToString("yyyy-MM-ddTHH:mm:ss.fff'Z'", [Globalization.CultureInfo]::InvariantCulture)
}

function Get-AlertGuestBinding {
    $examLab = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ExamLab\ExamLab.psm1'
    Import-Module $examLab -Scope Local -ErrorAction Stop
    Get-ExamLabControllerGuestBinding
}

function Test-AlertGuestBinding($State, $Binding) {
    return ($null -ne $Binding -and $State.Revision -eq $Binding.Revision -and
        $State.BootUtc -ceq $Binding.BootUtc -and $State.OpaqueGuestSessionId -ceq $Binding.GuestSessionId -and
        $State.GuestSid -ceq $Binding.GuestSid -and $State.SessionId -eq $Binding.SessionId -and
        $State.AuthenticationId -eq $Binding.AuthenticationId)
}

function Update-AlertShown($State) {
    if ($State.ShownUtc -or $State.Phase -cne 'Pending') { return }
    $shown = $null
    $rights = [Security.AccessControl.EventWaitHandleRights]'Synchronize, ReadPermissions'
    try {
        if ([Threading.EventWaitHandleAcl]::TryOpenExisting("Global\ExamLab-Alert-Shown-$($State.RunId)", $rights, [ref]$shown) -and
            ([Threading.ThreadingAclExtensions]::GetAccessControl($shown)).GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $State.GuestSid -and
            $shown.WaitOne(0)) {
            $task = Find-AlertScreen (Get-AlertTaskFolder) $State.RunId
            if ($task -and $task.GetInstances(0).Count -gt 0) {
                $State.ShownUtc = Get-AlertUtc
                Save-State $State
            }
        }
    } catch [UnauthorizedAccessException] {
        # Объект без ожидаемых прав не подтверждает показ.
    } finally { if ($shown) { $shown.Dispose() } }
}

function Get-ControllerAlert($State, [switch]$AsJson) {
    $phase = if ($State.Phase -ceq 'Acknowledged') { 'acknowledged' } elseif ($State.ShownUtc) { 'shown' } else { 'received' }
    $result = [pscustomobject]@{
        alertId = $State.RunId
        revision = $State.Revision
        bootUtc = $State.BootUtc
        guestSessionId = $State.OpaqueGuestSessionId
        reason = $State.Reason
        phase = $phase
        receivedUtc = $State.ReceivedUtc
        shownUtc = $State.ShownUtc
        acknowledgedUtc = $State.AcknowledgedUtc
        acknowledgedBy = $State.AcknowledgedBy
        acknowledgementId = $State.AcknowledgementId
    }
    if ($AsJson) { $result | ConvertTo-Json -Depth 3 -Compress } else { $result }
}

function Start-Acknowledgement($State, [string]$Name, $Sid, $Id, [DateTimeOffset]$Expiry = [DateTimeOffset]::MaxValue) {
    if ($State.Revision) { Update-AlertShown $State }
    $accepted = [DateTimeOffset]::UtcNow
    if ($accepted -ge $Expiry) { throw 'Срок удалённого подтверждения истёк.' }
    $State.Phase = 'Closing'
    $State.AcknowledgedBy = $Name
    $State.AcknowledgedBySid = $Sid
    $State | Add-Member -NotePropertyName AcknowledgementId -NotePropertyValue $Id -Force
    $State | Add-Member -NotePropertyName AcknowledgementAcceptedUtc -NotePropertyValue (Get-AlertUtc $accepted.UtcDateTime) -Force
    Save-State $State
    Complete-Acknowledgement $State
}

function Complete-Acknowledgement($State) {
    Remove-AlertScreen $State
    $State.Phase = 'Acknowledged'
    $closed = Get-AlertUtc
    $State.AcknowledgedUtc = if ($State.AcknowledgementAcceptedUtc) { $State.AcknowledgementAcceptedUtc } else { $closed }
    $State | Add-Member -NotePropertyName ScreenClosedUtc -NotePropertyValue $closed -Force
    $State | Add-Member -NotePropertyName LastAcknowledgement -NotePropertyValue (Get-Acknowledgement $State) -Force
    Save-State $State
}
