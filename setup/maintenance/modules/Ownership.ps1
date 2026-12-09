# Учёт только собственных файлов, сертификатов и регистраций.
# Загружается в области видимости основной точки входа.

function Read-ExamLabOwnership {
    if (Test-Path -LiteralPath $examLabOwnershipPath) {
        $state = Read-ExamLabProtectedJson $examLabOwnershipPath
        if (-not $state -or $state.Schema -ne 1 -or $state.Disabled -isnot [bool] -or
            $state.Resources -isnot [pscustomobject] -or $state.Trees -isnot [pscustomobject] -or
            $state.Roots -isnot [pscustomobject] -or $state.TasksVerified -isnot [pscustomobject]) { throw 'Invalid ExamLab ownership record.' }
        return $state
    }
    [pscustomobject]@{
        Schema = 1; Disabled = $false; Version = $null; RebootBootUtc = $null; Removing = $false
        Resources = [pscustomobject]@{}; Trees = [pscustomobject]@{}; Roots = [pscustomobject]@{}; TasksVerified = [pscustomobject]@{}
    }
}

function Save-ExamLabOwnership($Ownership) {
    Write-ExamLabMaintenanceJson $examLabOwnershipPath $Ownership -InstallChange
}

function Register-ExamLabResource($Ownership, [string]$Name, [bool]$Exists) {
    $record = $Ownership.Resources.PSObject.Properties[$Name]
    if (-not $record -or (-not $Exists -and $record.Value -cne 'Created')) {
        $kind = if ($Exists) { 'Reused' } else { 'Created' }
        Add-Member -InputObject $Ownership.Resources -NotePropertyName $Name -NotePropertyValue $kind -Force
        Save-ExamLabOwnership $Ownership
    }
    if (-not $Exists -and ($Ownership.Trees.PSObject.Properties[$Name] -or $Ownership.TasksVerified.PSObject.Properties[$Name])) {
        $Ownership.Trees.PSObject.Properties.Remove($Name)
        $Ownership.TasksVerified.PSObject.Properties.Remove($Name)
        Save-ExamLabOwnership $Ownership
    }
}

function Test-ExamLabOwnedResource($Ownership, [string]$Name) {
    $record = $Ownership.Resources.PSObject.Properties[$Name]
    return ($record -and $record.Value -ceq 'Created')
}

function Set-ExamLabRootTrust($Ownership, $Certificates, [switch]$BootstrapAddedFirstRoot, [switch]$PassThru) {
    $store = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
    try {
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite -bor [Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
        $bootstrapRoot = if ($BootstrapAddedFirstRoot) { $Certificates[0].Thumbprint }
        foreach ($certificate in $Certificates) {
            $sha256 = Get-CertificateSha256 $certificate.RawData
            $present = @($store.Certificates.Find('FindByThumbprint', $certificate.Thumbprint, $false))
            if (@($present | Where-Object { (Get-CertificateSha256 $_.RawData) -cne $sha256 }).Count) {
                throw 'An existing root certificate conflicts with this release.'
            }
            $bootstrapCreated = $bootstrapRoot -and $certificate.Thumbprint -ceq $bootstrapRoot
            if ($bootstrapCreated -and -not $present.Count) { throw 'The verified bootstrap root is absent.' }
            if (-not $Ownership.Roots.PSObject.Properties[$sha256]) {
                $kind = if ($present.Count -and -not $bootstrapCreated) { 'Reused' } else { 'Created' }
                Add-Member -InputObject $Ownership.Roots -NotePropertyName $sha256 -NotePropertyValue $kind
                Save-ExamLabOwnership $Ownership
            }
            if (-not $present.Count) {
                if (Test-Path -LiteralPath $examLabInstallChangesPath) {
                    Add-ExamLabInstallChange ([ordered]@{ Kind = 'Root'; Target = $certificate.Thumbprint; Sha256 = $sha256 })
                }
                $store.Add($certificate)
            }
            $verified = @($store.Certificates.Find('FindByThumbprint', $certificate.Thumbprint, $false) |
                Where-Object { (Get-CertificateSha256 $_.RawData) -ceq $sha256 })
            if (-not $verified.Count) { throw 'Windows Root store readback failed.' }
            if ($PassThru) {
                [pscustomobject]@{ Subject = $certificate.Subject; Added = (-not $present.Count); SHA256 = $sha256 }
            } else { Write-Host "ExamLab verified root certificate: $sha256" }
        }
    } finally { $store.Dispose() }
}

function Get-ExamLabProtectedTreeItems([string]$Path) {
    Assert-ExamLabProtectedPath $Path -Readable
    foreach ($item in Get-ChildItem -LiteralPath $Path -Force) {
        Assert-ExamLabProtectedPath $item.FullName -Readable
        $item
        if ($item.PSIsContainer) { Get-ExamLabProtectedTreeItems $item.FullName }
    }
}

function Save-ExamLabOwnedTree($Ownership, [string]$Path, [string[]]$VerifiedFiles) {
    if (-not (Test-ExamLabOwnedResource $Ownership $Path) -or -not (Test-Path -LiteralPath $Path)) { return }
    $previous = $Ownership.Trees.PSObject.Properties[$Path]
    $verifiedOnly = $PSBoundParameters.ContainsKey('VerifiedFiles')
    $hashes = [ordered]@{}
    foreach ($item in Get-ExamLabProtectedTreeItems $Path) {
        $name = $item.FullName.Substring($Path.Length + 1)
        $prior = if ($previous) { $previous.Value.PSObject.Properties[$name] } else { $null }
        $listed = $verifiedOnly -and ($item.FullName -in $VerifiedFiles -or ($item.PSIsContainer -and
            @($VerifiedFiles | Where-Object {
                $_ -and $_.StartsWith($item.FullName + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)
            }).Count))
        if ($prior -and -not $listed) {
            $hashes[$name] = $prior.Value
        } elseif ($listed -or (-not $previous -and -not $verifiedOnly)) {
            $hashes[$name] = if ($item.PSIsContainer) { 'Directory' } else { (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash }
        }
    }
    Add-Member -InputObject $Ownership.Trees -NotePropertyName $Path -NotePropertyValue ([pscustomobject]$hashes) -Force
    Save-ExamLabOwnership $Ownership
}

function Save-ExamLabOwnedFile($Ownership, [string]$Path) {
    if (-not (Test-ExamLabOwnedResource $Ownership $Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "File is a reparse point: $Path." }
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    $record = $Ownership.Trees.PSObject.Properties[$Path]
    if (-not $record -or $record.Value -cne $hash) {
        Add-Member -InputObject $Ownership.Trees -NotePropertyName $Path -NotePropertyValue $hash -Force
        Save-ExamLabOwnership $Ownership
    }
}

function Complete-ExamLabInstallation($Ownership, [string]$Version) {
    $path = Join-Path $examLabStatePath 'operation.lock'
    if (Test-Path -LiteralPath $path) { Assert-ExamLabProtectedPath $path }
    $operation = [IO.File]::Open($path, 'OpenOrCreate', 'ReadWrite', 'None')
    try {
        Assert-ExamLabInactive
        try {
            $check = Get-ExamLabTaskCheck $examLabPollTask
            Assert-ExamLabTaskCheck $check -RequireOwnership
            if ($check.Exists -and -not $check.Enabled) { Save-ExamLabTaskEnabledChange $check }
            Start-ExamLabPolling
            Publish-ExamLabInstallation $Ownership $Version
        } catch {
            $failure = $_
            try {
                $task = Get-ExamLabTask $examLabPollTask -RequireOwnership
                if ($task -and $task.State -ne 'Disabled') {
                    Disable-ScheduledTask -InputObject $task | Out-Null
                    if ($task.State -in @('Running', 'Queued')) { Stop-ScheduledTask -InputObject $task }
                }
            } catch { Write-Warning "Could not stop the poll task after installation failed: $_" }
            throw $failure
        }
    } finally { $operation.Dispose() }
}

function Copy-ExamLabFileAtomically([string]$Source, [string]$Target) {
    $temporary = $Target + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
    try {
        [IO.File]::Copy($Source, $temporary)
        if ([IO.File]::Exists($Target)) { [IO.File]::Replace($temporary, $Target, [NullString]::Value) }
        else { [IO.File]::Move($temporary, $Target) }
    } finally { [IO.File]::Delete($temporary) }
}

function Get-ExamLabRegistryFingerprint([string]$Path, [string[]]$MutableNames) {
    $key = Get-Item -LiteralPath $Path
    try {
        $values = [ordered]@{}
        foreach ($name in $key.GetValueNames() | Sort-Object) {
            if ($name -in $MutableNames) { continue }
            $values[$name] = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        }
        $sections = [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group -bor
            [Security.AccessControl.AccessControlSections]::Access
        $acl = ([Microsoft.Win32.RegistryAclExtensions]::GetAccessControl($key, $sections)).GetSecurityDescriptorSddlForm($sections)
        $data = [Text.Encoding]::UTF8.GetBytes(([ordered]@{
            acl = $acl; names = $values; subKeys = @($key.GetSubKeyNames() | Sort-Object)
        } | ConvertTo-Json -Compress -Depth 6))
    } finally { $key.Dispose() }
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($algorithm.ComputeHash($data)).Replace('-', '') }
    finally { $algorithm.Dispose() }
}

function Save-ExamLabAlertRegistration($Ownership) {
    $alertKey = 'HKLM:\SOFTWARE\ExamLabAlertPilot'
    $sourceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\ExamLab-Alert'
    foreach ($resource in @($alertKey, 'ExamLab-Alert event source')) {
        if (-not (Test-ExamLabOwnedResource $Ownership $resource) -or $Ownership.Trees.PSObject.Properties[$resource]) { continue }
        $path = if ($resource -eq $alertKey) { $alertKey } else { $sourceKey }
        $mutable = if ($resource -eq $alertKey) { @('Status') } else { @() }
        Add-Member -InputObject $Ownership.Trees -NotePropertyName $resource -NotePropertyValue (Get-ExamLabRegistryFingerprint $path $mutable)
    }
    Save-ExamLabOwnership $Ownership
}
