# Журнал изменений установки, откат и восстановление после прерывания.
# Загружается в области видимости основной точки входа.

function Open-ExamLabInstallWorkerLock {
    Assert-ExamLabProtectedPath $examLabReportsPath
    $path = Join-Path $examLabReportsPath 'installation-worker.lock'
    if (Test-Path -LiteralPath $path) { Assert-ExamLabProtectedPath $path }
    try { [IO.File]::Open($path, 'OpenOrCreate', 'ReadWrite', 'None') }
    catch { throw 'An ExamLab local installation worker is still running.' }
}

function Read-ExamLabInstallChanges {
    if (-not (Test-Path -LiteralPath $examLabInstallChangesPath)) { return }
    $journal = Read-ExamLabProtectedJson $examLabInstallChangesPath
    if ($journal.Schema -ne 1 -or $journal.Id -cnotmatch '\A[0-9a-f]{32}\z' -or
        $journal.Committed -isnot [bool] -or $journal.Changes -isnot [array]) {
        throw 'Invalid pending ExamLab installation record.'
    }
    $journal
}

function Start-ExamLabInstallChanges {
    if (Read-ExamLabInstallChanges) { throw 'Recover the previous ExamLab installation before applying changes.' }
    Write-ExamLabMaintenanceJson $examLabInstallChangesPath ([ordered]@{
        Schema = 1; Id = [Guid]::NewGuid().ToString('N'); Committed = $false; Changes = @()
    })
}

function Add-ExamLabInstallChange($Change) {
    $journal = Read-ExamLabInstallChanges
    if (-not $journal -or $journal.Committed) { throw 'No open ExamLab installation attempt.' }
    $journal.Changes += $Change
    Write-ExamLabMaintenanceJson $examLabInstallChangesPath $journal
}

function Add-ExamLabInstallResidual([string]$Target, [string]$Reason) {
    Add-ExamLabInstallChange ([ordered]@{ Kind = 'Residual'; Target = $Target; Reason = $Reason })
}

function Save-ExamLabInstallTemporaryFile([string]$Path, [bool]$Readable) {
    if (Test-Path -LiteralPath $Path) { throw "A temporary installation file already exists at $Path." }
    Add-ExamLabInstallChange ([ordered]@{ Kind = 'TemporaryFile'; Target = $Path; Readable = $Readable })
}

function Remove-ExamLabInstallTemporaryFile($Change) {
    if (-not (Test-Path -LiteralPath $Change.Target)) { return }
    Assert-ExamLabProtectedPath $Change.Target -Readable:$Change.Readable
    if (-not [IO.File]::Exists($Change.Target)) { throw "Expected a temporary file at $($Change.Target)." }
    [IO.File]::Delete($Change.Target)
}

function Get-ExamLabProtectedFileHash([string]$Path, [bool]$Readable) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    Assert-ExamLabProtectedPath $Path -Readable:$Readable
    if (-not [IO.File]::Exists($Path)) { throw "Expected a protected file at $Path." }
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function Set-ExamLabInstallFile([string]$Staged, [string]$Target, [switch]$Readable, [string]$ExpectedPriorHash) {
    $prior = Get-ExamLabProtectedFileHash $Target $Readable
    if ($PSBoundParameters.ContainsKey('ExpectedPriorHash') -and "$prior" -cne "$ExpectedPriorHash") {
        throw "The file changed before installation: $Target."
    }
    $next = Get-ExamLabProtectedFileHash $Staged $Readable
    if (-not $next) { throw "Missing staged installation file $Staged." }
    if ($prior -ceq $next) { return }
    $backup = $Target + '.' + [Guid]::NewGuid().ToString('N') + '.previous'
    Add-ExamLabInstallChange ([ordered]@{
        Kind = 'File'; Target = $Target; Staged = $Staged; Backup = $backup
        Prior = $prior; Applied = $next; Readable = [bool]$Readable
    })
    if ($prior) { [IO.File]::Replace($Staged, $Target, $backup) }
    else { [IO.File]::Move($Staged, $Target) }
}

function Remove-ExamLabInstallFile([string]$Target) {
    $prior = Get-ExamLabProtectedFileHash $Target $false
    if (-not $prior) { return }
    $backup = $Target + '.' + [Guid]::NewGuid().ToString('N') + '.previous'
    Add-ExamLabInstallChange ([ordered]@{
        Kind = 'File'; Target = $Target; Staged = $null; Backup = $backup
        Prior = $prior; Applied = $null; Readable = $false
    })
    [IO.File]::Move($Target, $backup)
}

function Save-ExamLabTaskEnabledChange($Check) {
    if (-not (Test-Path -LiteralPath $examLabInstallChangesPath)) { return }
    if (-not $Check.Owned) { throw "Cannot change an unconfirmed task: $($Check.Name)." }
    Add-ExamLabInstallChange ([ordered]@{
        Kind = 'TaskEnabled'; Target = $Check.Name; Source = $Check.Source; Prior = $Check.Enabled
    })
}

function Add-ExamLabInstallTask([string]$Name) {
    $journal = Read-ExamLabInstallChanges
    if (-not $journal) { throw 'No open ExamLab installation attempt.' }
    $source = 'ExamLab/' + $journal.Id
    Add-ExamLabInstallChange ([ordered]@{ Kind = 'TaskCreated'; Target = $Name; Source = $source })
    New-ExamLabScheduledTask $Name $source
    $source
}

function Remove-ExamLabInstallFileStaging($Change) {
    foreach ($entry in @(@{ Path = $Change.Staged; Hash = $Change.Applied }, @{ Path = $Change.Backup; Hash = $Change.Prior })) {
        if (-not $entry.Path) { continue }
        $hash = Get-ExamLabProtectedFileHash $entry.Path $Change.Readable
        if (-not $hash) { continue }
        if ($hash -cne $entry.Hash) { throw "File changed during installation: $($entry.Path)." }
        [IO.File]::Delete($entry.Path)
    }
}

function Undo-ExamLabInstallChange($Change) {
    switch ($Change.Kind) {
        'TemporaryFile' { Remove-ExamLabInstallTemporaryFile $Change }
        'File' {
            $current = Get-ExamLabProtectedFileHash $Change.Target $Change.Readable
            if ($current -cne $Change.Prior) {
                if ($current -cne $Change.Applied) { throw "File changed during installation: $($Change.Target)." }
                if ($Change.Prior) {
                    $backup = Get-ExamLabProtectedFileHash $Change.Backup $Change.Readable
                    if ($backup -cne $Change.Prior) { throw "The previous file version cannot be verified: $($Change.Target)." }
                    if ($current) { [IO.File]::Replace($Change.Backup, $Change.Target, [NullString]::Value) }
                    else { [IO.File]::Move($Change.Backup, $Change.Target) }
                } else { [IO.File]::Delete($Change.Target) }
            }
            Remove-ExamLabInstallFileStaging $Change
        }
        'TaskCreated' {
            $check = Get-ExamLabTaskCheck $Change.Target
            if (-not $check.Exists) { return }
            if ($check.Source -cne $Change.Source) { throw "Scheduled task ownership changed: $($Change.Target)." }
            Assert-ExamLabTaskCheck $check
            $folder = Get-ExamLabTaskFolder
            $task = Get-ExamLabRegisteredTask $Change.Target $folder
            $task.Enabled = $false
            if ($task.GetInstances(0).Count) { $task.Stop(0) }
            if ($task.GetInstances(0).Count) { throw "Scheduled task is still running: $($Change.Target)." }
            $folder.DeleteTask($Change.Target, 0)
        }
        'TaskEnabled' {
            $check = Get-ExamLabTaskCheck $Change.Target
            Assert-ExamLabTaskCheck $check -RequireOwnership
            if (-not $check.Exists -or $check.Source -cne $Change.Source) {
                throw "Scheduled task ownership changed: $($Change.Target)."
            }
            $task = Get-ExamLabRegisteredTask $Change.Target
            if ($check.Enabled -ne $Change.Prior) { $task.Enabled = $Change.Prior }
            if (-not $Change.Prior -and $task.GetInstances(0).Count) { $task.Stop(0) }
            elseif ($Change.Prior -and $Change.Target -ceq $examLabPollTask) { Start-ExamLabPolling }
        }
        'Directory' {
            if (-not (Test-Path -LiteralPath $Change.Target)) { return }
            Assert-ExamLabProtectedPath $Change.Target -Readable
            if (-not [IO.Directory]::Exists($Change.Target) -or @(Get-ChildItem -LiteralPath $Change.Target -Force).Count) {
                throw "The installation directory is no longer empty: $($Change.Target)."
            }
            [IO.Directory]::Delete($Change.Target)
        }
        'Arp' { Undo-ExamLabArpChange $Change }
        'Root' {
            $store = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
            try {
                $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite -bor [Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
                foreach ($certificate in $store.Certificates.Find('FindByThumbprint', $Change.Target, $false)) {
                    $sha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($certificate.RawData))
                    if ($sha256 -cne $Change.Sha256) { throw "Certificate with changed content: $($Change.Target)." }
                    $store.Remove($certificate)
                }
            } finally { $store.Dispose() }
        }
        default { throw "Unknown ExamLab installation change: $($Change.Kind)." }
    }
}

function Undo-ExamLabInstallChanges {
    if (-not (Test-Path -LiteralPath $examLabInstallChangesPath)) { return }
    $results = [Collections.Generic.List[object]]::new()
    $operation = $null
    $worker = Open-ExamLabInstallWorkerLock
    try {
        $journal = Read-ExamLabInstallChanges
        if (-not $journal) { return }
        if (-not $journal.Committed -and (Test-Path -LiteralPath $examLabStatePath)) {
            Assert-ExamLabProtectedPath $examLabStatePath
            $path = Join-Path $examLabStatePath 'operation.lock'
            if (Test-Path -LiteralPath $path) { Assert-ExamLabProtectedPath $path }
            $operation = [IO.File]::Open($path, 'OpenOrCreate', 'ReadWrite', 'None')
            Assert-ExamLabInactive
        }
        while ($journal.Changes.Count) {
            $count = $journal.Changes.Count
            $change = $journal.Changes[$count - 1]
            try {
                if ($journal.Committed) {
                    if ($change.Kind -ceq 'File') { Remove-ExamLabInstallFileStaging $change }
                    elseif ($change.Kind -ceq 'TemporaryFile') { Remove-ExamLabInstallTemporaryFile $change }
                } elseif ($change.Kind -ceq 'Residual') {
                    $results.Add([pscustomobject]@{
                        Kind = $change.Kind; Target = $change.Target; Status = 'ReviewRequired'; Reason = $change.Reason
                    })
                } else {
                    Undo-ExamLabInstallChange $change
                    $results.Add([pscustomobject]@{ Kind = $change.Kind; Target = $change.Target; Status = 'RolledBack' })
                }
                $journal.Changes = @($journal.Changes | Select-Object -First ($count - 1))
                Write-ExamLabMaintenanceJson $examLabInstallChangesPath $journal
            } catch {
                $results.Add([pscustomobject]@{
                    Kind = $change.Kind; Target = $change.Target; Status = 'Conflict'; Error = $_.Exception.Message
                })
                break
            }
        }
        if (-not $journal.Changes.Count -and -not @($results | Where-Object Status -eq 'Conflict').Count) {
            [IO.File]::Delete($examLabInstallChangesPath)
        }
    } finally {
        if ($operation) { $operation.Dispose() }
        $worker.Dispose()
    }
    $results
}

function Invoke-ExamLabInstallRecovery {
    if (Test-Path -LiteralPath $examLabInstallChangesPath) {
        $pending=Read-ExamLabInstallChanges
        if ($pending -and -not $pending.Committed) { $null=Invoke-ExamLabPreRollbackCleanup }
    }
    $results = @(Undo-ExamLabInstallChanges)
    $results
    if (@($results | Where-Object Status -eq 'Conflict').Count) {
        throw "The previous ExamLab installation has unresolved changes. See $examLabInstallChangesPath."
    }
    Assert-ExamLabInactive
}

function Complete-ExamLabInstallChanges {
    $journal = Read-ExamLabInstallChanges
    if (-not $journal) { return }
    $journal.Committed = $true
    Write-ExamLabMaintenanceJson $examLabInstallChangesPath $journal
    $cleanup = @(Undo-ExamLabInstallChanges)
    foreach ($item in $cleanup) { Write-Warning "Installation backup cleanup deferred for $($item.Target): $($item.Error)" }
}
