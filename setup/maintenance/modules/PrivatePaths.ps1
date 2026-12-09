# BEGIN EXAMLAB BOOTSTRAP PRIVATE PATHS
$script:examLabTrustedSids = $null

function Get-ExamLabTrustedSids {
    if (-not $script:examLabTrustedSids) {
        $options = @{ IncludeBuiltIn = $true }
        # The Desktop bootstrap sets $work to its private attempt directory before calling this.
        if ($PSVersionTable.PSEdition -eq 'Desktop') { $options.CompilerTempPath = $work }
        $script:examLabTrustedSids = @(Get-ExamLabAdministratorSids @options)
    }
    $script:examLabTrustedSids
}

function Assert-ExamLabProtectedPath([string]$Path, [switch]$Readable) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point: $Path." }
    $admins = Get-ExamLabTrustedSids
    $acl = Get-Acl -LiteralPath $Path
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $admins) {
        throw "Unexpected owner: $Path."
    }
    $writes = [Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor
        [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [Security.AccessControl.FileSystemRights]::TakeOwnership
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -in $admins) { continue }
        if ($rule.IdentityReference.Value -eq 'S-1-3-0' -and
            ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
        if ($Readable -and $rule.IsInherited -and
            $rule.IdentityReference.Value -eq 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') { continue }
        if (-not $Readable -or ($rule.FileSystemRights -band $writes)) { throw "Unsafe access: $Path." }
    }
}

function New-ExamLabPrivateDirectory([string]$Path) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($value in 'S-1-5-18', 'S-1-5-32-544') {
        $sid = [Security.Principal.SecurityIdentifier]::new($value)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    }
    if ($PSVersionTable.PSEdition -eq 'Desktop') { [void][IO.Directory]::CreateDirectory($Path, $acl) }
    else { [void][IO.FileSystemAclExtensions]::CreateDirectory($acl, $Path) }
}
# END EXAMLAB BOOTSTRAP PRIVATE PATHS
