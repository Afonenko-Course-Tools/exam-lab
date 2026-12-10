# Закреплённые артефакты и транспорт загрузчика Windows PowerShell 5.1.
# Загружается в области видимости основной точки входа.

function Initialize-BootstrapTypes {
    if ($script:bootstrapTypesLoaded) { return }
    $previousTemp = $env:TEMP
    $previousTmp = $env:TMP
    try {
        $env:TEMP = $env:TMP = $work
        Add-Type -TypeDefinition $bootstrapNativeSource
    } finally {
        $env:TEMP = $previousTemp
        $env:TMP = $previousTmp
    }
    $script:bootstrapTypesLoaded = $true
}

function Start-BootstrapTransport {
    if ($script:transportStarted) { return }
    Initialize-BootstrapTypes
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $script:transport = [ExamLabBootstrapTransport]::new($controllerCa)
    $script:transportStarted = $true
}

function Test-Artifact([string]$Path, $Artifact) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    (Get-Item -LiteralPath $Path -Force).Length -eq $Artifact.Bytes -and
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ieq $Artifact.SHA256
}

function Get-SuppliedArtifact($Artifact) {
    $folders = if ($Artifact.Tool) { 'tools', $toolPath.Replace('/', '\') } else { '.' }
    foreach ($folder in $folders) {
        $supplied = Join-Path (Join-Path $sourceDirectory $folder) $Artifact.Name
        if (Test-Path -LiteralPath $supplied -PathType Leaf) { return $supplied }
    }
}

function Receive-Artifact($Artifact, [string]$Partial) {
    Start-BootstrapTransport
    $relative = if ($Artifact.Tool) { "$toolPath/$($Artifact.Name)" } else { $Artifact.Name }
    $request = $transport.Request("$baseUrl/$relative")
    $offset = 0L
    if (Test-Path -LiteralPath $Partial) {
        Assert-ExamLabProtectedPath $Partial
        $offset = (Get-Item -LiteralPath $Partial -Force).Length
        if ($offset -ge $Artifact.Bytes) { $offset = 0L }
    }
    if ($offset) { $request.AddRange($offset) }
    $response = $null
    $source = $null
    $target = $null
    $activity = 'Downloading ' + $Artifact.Name
    try {
        try { $response = $request.GetResponse() }
        catch [Net.WebException] {
            if ($_.Exception.Response) {
                try {
                    if ($offset -and [int]$_.Exception.Response.StatusCode -eq 416) {
                        [IO.File]::Delete($Partial)
                        return Receive-Artifact $Artifact $Partial
                    }
                } finally { $_.Exception.Response.Dispose() }
            }
            throw
        }
        if ($response.StatusCode -eq [Net.HttpStatusCode]::OK) {
            $offset = 0L
        } elseif ($response.StatusCode -eq [Net.HttpStatusCode]::PartialContent -and $offset) {
            if ($response.Headers['Content-Range'] -cne "bytes $offset-$($Artifact.Bytes - 1)/$($Artifact.Bytes)") {
                throw "Unexpected Content-Range for $($Artifact.Name)."
            }
        } else { throw "Unexpected HTTP status $([int]$response.StatusCode) for $($Artifact.Name)." }
        if ($response.ContentLength -ge 0 -and $response.ContentLength -ne $Artifact.Bytes - $offset) {
            throw "Unexpected Content-Length for $($Artifact.Name)."
        }
        $mode = if ($offset) { [IO.FileMode]::Append } else { [IO.FileMode]::Create }
        $target = [IO.File]::Open($Partial, $mode, 'Write', 'None')
        $source = $response.GetResponseStream()
        $buffer = [byte[]]::new(256KB)
        $received = $offset
        $progress = [Diagnostics.Stopwatch]::StartNew()
        $lastDisplayed = -1L
        $lastLogged = -30L
        Write-Host "$activity ($offset / $($Artifact.Bytes) bytes)."
        while (($read = $source.Read($buffer, 0, $buffer.Length)) -gt 0) {
            if ($progress.Elapsed.TotalHours -ge 4) { throw 'The download exceeded four hours.' }
            $received += $read
            if ($received -gt $Artifact.Bytes) { throw "Unexpected extra bytes for $($Artifact.Name)." }
            $target.Write($buffer, 0, $read)
            $seconds = [long][Math]::Floor($progress.Elapsed.TotalSeconds)
            if ($seconds -ne $lastDisplayed) {
                Write-Progress -Activity $activity -Status "$received / $($Artifact.Bytes) bytes" `
                    -PercentComplete ([Math]::Floor(100.0 * $received / $Artifact.Bytes))
                $lastDisplayed = $seconds
            }
            if ($seconds -ge $lastLogged + 30) {
                Write-Host "$activity ($received / $($Artifact.Bytes) bytes)."
                $lastLogged = $seconds
            }
        }
        $target.Flush($true)
        if ($received -ne $Artifact.Bytes) { throw "Incomplete download: $received / $($Artifact.Bytes) bytes." }
        Write-Host "$activity ($received / $($Artifact.Bytes) bytes)."
    } finally {
        if ($target) { $target.Dispose() }
        if ($source) { $source.Dispose() }
        if ($response) { $response.Dispose() }
        Write-Progress -Activity $activity -Completed
    }
}

function Invoke-ArtifactCacheCommit([scriptblock]$Commit) {
    $retryDelayMs = @(250, 500, 1000, 2000, 4000, 8000, 8000, 8000)
    for ($attempt = 0; ; $attempt++) {
        try {
            & $Commit
            return
        } catch [IO.IOException] {
            $cause = $_.Exception.GetBaseException()
            # ERROR_SHARING_VIOLATION or ERROR_LOCK_VIOLATION.
            if ($attempt -ge $retryDelayMs.Count -or $cause.HResult -notin 0x80070020, 0x80070021) { throw }
            if ($attempt -eq 0) { Write-Host 'The verified package is temporarily locked while saving it to the cache. Retrying.' }
            Start-Sleep -Milliseconds $retryDelayMs[$attempt]
        }
    }
}

function Save-Artifact($Artifact) {
    $target = Join-Path $cache $Artifact.Name
    if (Test-Path -LiteralPath $target) {
        Assert-ExamLabProtectedPath $target
        if (Test-Artifact $target $Artifact) {
            Write-Host "Verified cache: $($Artifact.Name)."
            return
        }
    }
    $partial = "$target.$($Artifact.SHA256).partial"
    if (Test-Path -LiteralPath $partial) { Assert-ExamLabProtectedPath $partial }
    if (-not (Test-Artifact $partial $Artifact)) {
        $supplied = Get-SuppliedArtifact $Artifact
        if ($supplied) {
            if (Test-Path -LiteralPath $partial) { (Get-Item -LiteralPath $partial -Force).IsReadOnly = $false }
            [IO.File]::Copy($supplied, $partial, $true)
            (Get-Item -LiteralPath $partial -Force).IsReadOnly = $false
            Write-Host "Imported $($Artifact.Name) from the supplied directory."
        } elseif ($offline) {
            throw "The offline cache is missing $($Artifact.Name)."
        } else {
            Receive-Artifact $Artifact $partial
        }
    }
    if (-not (Test-Artifact $partial $Artifact)) {
        [IO.File]::Delete($partial)
        throw "Package size or SHA-256 does not match: $($Artifact.Name)."
    }
    Invoke-ArtifactCacheCommit {
        if ([IO.File]::Exists($target)) { [IO.File]::Replace($partial, $target, [NullString]::Value) }
        else { [IO.File]::Move($partial, $target) }
    }
}
