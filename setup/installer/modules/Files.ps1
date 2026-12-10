# Библиотека функций подсистемы installer; подключается в области видимости владельца.

function Assert-SafeDirectory([string]$Path, [switch]$Readable, [switch]$TrackCreation) {
    if (-not (Test-Path -LiteralPath $Path)) {
        if ($TrackCreation) { Add-ExamLabInstallChange ([ordered]@{ Kind = 'Directory'; Target = $Path }) }
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true,$false)
        foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
            $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
                (New-Object Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit,ObjectInherit','None','Allow')))
        }
        if ($Readable) {
            $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
                (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-545')), 'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow')))
        }
        [void][IO.FileSystemAclExtensions]::CreateDirectory($acl, $Path)
    }
    $trusted = @(Get-ExamLabAdministratorSids -IncludeBuiltIn)
    $mutation = [Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor
        [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [Security.AccessControl.FileSystemRights]::TakeOwnership
    $items = @((Get-Item -LiteralPath $Path -Force)) + @(Get-ChildItem -LiteralPath $Path -Force -Recurse)
    foreach ($item in $items) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point недопустим: $($item.FullName)" }
        $acl = Get-Acl -LiteralPath $item.FullName
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { throw "Недоверенный владелец: $($item.FullName)" }
        foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -ne 'Allow') { continue }
            if ($rule.IdentityReference.Value -in $trusted) { continue }
            if ($rule.IdentityReference.Value -eq 'S-1-3-0' -and
                ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
            if (-not $Readable -or ($rule.FileSystemRights -band $mutation)) { throw "Небезопасный прежний ACL: $($item.FullName)" }
        }
    }
}

function Copy-InstallStream([IO.Stream]$InputFile, [string]$To, [string]$ExpectedHash) {
    $hash = (Get-FileHash -InputStream $inputFile -Algorithm SHA256).Hash
    if ($ExpectedHash -and $hash -ne $ExpectedHash) { throw "Не совпадает ожидаемый SHA256 перед записью $To" }
    $readable = $To.StartsWith($code + '\', [StringComparison]::OrdinalIgnoreCase)
    $prior = Get-ExamLabProtectedFileHash $To $readable
    $changed = $prior -cne $hash
    if ($changed) {
        if ($prior) {
            $tree = $ownership.Trees.PSObject.Properties[$code]
            $proof = if ($readable -and $tree) {
                $tree.Value.PSObject.Properties[$To.Substring($code.Length + 1)]
            } else { $ownership.Trees.PSObject.Properties[$To] }
            $resource = if ($readable) { $code } else { $To }
            if (-not (Test-ExamLabOwnedResource $ownership $resource) -or -not $proof -or $proof.Value -cne $prior) {
                throw "Не подтверждено владение изменяемым файлом $To."
            }
        }
        $staged = $To + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
        Save-ExamLabInstallTemporaryFile $staged $readable
        try {
            $inputFile.Position = 0
            $outputFile = [IO.File]::Open($staged,'CreateNew','Write','None')
            try { $inputFile.CopyTo($outputFile); $outputFile.Flush($true) } finally { $outputFile.Dispose() }
            if ((Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash -ne $hash) { throw "Не совпадает копия $To" }
            Set-ExamLabInstallFile $staged $To -Readable:$readable
        } finally { [IO.File]::Delete($staged) }
    }
    if ((Get-FileHash -LiteralPath $To -Algorithm SHA256).Hash -ne $hash) { throw "Не совпадает копия $To" }
    [pscustomobject]@{ Name=[IO.Path]::GetFileName($To); SHA256=$hash; Changed=$changed; Path=$To }
}

function Copy-Source([string]$From, [string]$To, [string]$ExpectedHash) {
    $inputFile = [IO.File]::Open($From, 'Open', 'Read', 'Read')
    $sources.Add($inputFile)
    Copy-InstallStream $inputFile $To $ExpectedHash
}

function Copy-GeneratedSource([string]$Content, [string]$Target, [switch]$Bom) {
    $encoding = [Text.UTF8Encoding]::new([bool]$Bom)
    $bytes = [byte[]]($encoding.GetPreamble() + $encoding.GetBytes($Content))
    $stream = [IO.MemoryStream]::new($bytes)
    try { Copy-InstallStream $stream $Target }
    finally { $stream.Dispose() }
}

function Write-InstallReport {
    $json = $result | ConvertTo-Json -Depth 12
    if ($ReportPath) { $json | Set-Content -LiteralPath $ReportPath -Encoding UTF8 }
    if ($HumanOutput) { Write-Host "ExamLab installation report saved to $ReportPath" }
    else { Write-Output $json }
}

function Copy-ReleaseDependencies([string]$Manifest) {
    foreach ($name in [IO.File]::ReadAllLines($Manifest)) {
        if (-not $name) { continue }
        if ($name -cnotmatch '\A(?:windows|setup)/(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]+\z' -or
            @($name.Split('/') | Where-Object { $_ -in '.', '..' }).Count) {
            throw 'Unexpected release dependency path.'
        }
        $parts = $name.Split('/', 2)
        $sourceRoot = if ($parts[0] -ceq 'windows') { $SourceDirectory } else { $setupSourceRoot }
        $relative = $parts[1]
        $current = $code
        foreach ($segment in $relative.Split('/')[0..($relative.Split('/').Count - 2)]) {
            $current = Join-Path $current $segment
            Assert-SafeDirectory $current -Readable -TrackCreation
        }
        Copy-Source (Join-Path $sourceRoot $relative) (Join-Path $code $relative)
    }
}
