# Защищённые рабочие каталоги и канонические пути инструментов.
# Загружается в области видимости основной точки входа.

function New-SetupDirectory([string]$Directory, [switch]$AllowUserExecute) {
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    $access = @{ 'S-1-5-18'='FullControl'; 'S-1-5-32-544'='FullControl' }
    if ($AllowUserExecute) {
        $access['S-1-5-32-545'] = 'ReadAndExecute'
        $access['S-1-5-32-546'] = 'ReadAndExecute'
    }
    foreach ($sid in $access.Keys) {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule ((New-Object Security.Principal.SecurityIdentifier($sid)), $access[$sid], 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    [IO.FileSystemAclExtensions]::CreateDirectory($acl, $Directory) | Out-Null
}

function New-ProtectedDirectory {
    $base = [Environment]::GetFolderPath('ProgramFiles')
    if (-not (Test-TrustedExecutable $base)) { throw 'Program Files не имеет ожидаемых защищённых ACL; staging не создаётся' }
    $directory = Join-Path $base ('ExamLab-Setup-' + [Guid]::NewGuid().ToString('N'))
    New-SetupDirectory $directory
    $directory
}

function Get-GradleDestination {
    Join-Path $env:ProgramFiles "gradle-$($pins.Gradle.Version)"
}

function Get-JdkDestination {
    Join-Path $env:ProgramFiles 'ExamLab-JDK-25'
}

function Get-EdgeDestination {
    Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft\Edge\Application'
}

function ConvertTo-ToolRoot([string]$Path, [string]$Kind) {
    $fullPath = [IO.Path]::GetFullPath($Path.Trim().Trim('"'))
    if ($fullPath -ne [IO.Path]::GetPathRoot($fullPath)) { $fullPath = $fullPath.TrimEnd('\', '/') }
    if ($Kind -eq 'JDK' -and [IO.Path]::GetFileName($fullPath) -ieq 'bin') {
        $fullPath = [IO.Path]::GetDirectoryName($fullPath)
    }
    $fullPath
}

function Get-IdeaRegisteredExecutable($Entry) {
    # Accept only the vendor executable directly registered for a standalone installation.
    $command = $Entry.UninstallString.Trim()
    if ($command -match '^"([^"]+\\bin\\uninstall\.exe)"$' -or $command -match '^([^"\r\n]+\\bin\\uninstall\.exe)$') {
        $path = $Matches[1]
        if ($path -match '^[A-Za-z]:\\') { [IO.Path]::GetFullPath($path) }
    }
}

function Assert-TrustedGradleTree([string]$Path) {
    if (-not (Test-TrustedExecutable $Path)) { throw "Незащищённый каталог Gradle: $Path" }
    $directories = [Collections.Generic.Stack[string]]::new()
    $directories.Push($Path)
    while ($directories.Count) {
        foreach ($item in Get-ChildItem -LiteralPath ($directories.Pop()) -Force) {
            if (-not (Test-TrustedExecutable $item.FullName -ParentTrusted)) { throw "Незащищённый файл или каталог Gradle: $($item.FullName)" }
            if ($item.PSIsContainer) { $directories.Push($item.FullName) }
        }
    }
}
