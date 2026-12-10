#requires -Version 7.6
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Install')]
    [Parameter(Mandatory, ParameterSetName = 'Verify')][string]$SoftwareReportPath,
    [Parameter(Mandatory, ParameterSetName = 'Install')]
    [Parameter(ParameterSetName = 'Verify')][string]$GradleCachePath,
    [Parameter(ParameterSetName = 'Install')][string]$GradleArchivePath,
    [Parameter(Mandatory, ParameterSetName = 'Verify')][switch]$Verify,
    [Parameter(Mandatory, ParameterSetName = 'Launch')][switch]$Launch
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$distribution = 'gradle-9.8.2-bin.zip'
$distributionHash = '21bd5da2de49b642904077f38c0efdc7778e92b3ed0889392dca61b97e389607'
$scriptName = 'Install-ExamLabIdea.ps1'
$configName = 'exam-lab-idea.json'
$utf8 = [Text.UTF8Encoding]::new($false)
# These published launchers use the same schema and Start-ExamLabIdea behavior.
$compatibleLauncherHashes = @(
    'a83948fc317c678bc50004acace7c5e70cc6cce5570580be318db0f04ba9c6e0' # 6ee9951
    '420ea4cf21e4e453ca304d3be6f91e11bcce2b113910f5b3bc440e225285c8c2' # c9d5719
    '60f3a607ac9c74b6384ca841e715694f38a940ec7b2d1bad90fbf1165c69248d' # cb57f64
)

function Set-LocalText([string]$Path, [string]$Text) {
    if ([IO.File]::Exists($Path) -and [IO.File]::ReadAllText($Path) -ceq $Text) { return }
    $temporary = "$Path.$([Guid]::NewGuid().ToString('N')).tmp"
    try {
        [IO.File]::WriteAllText($temporary, $Text, $utf8)
        if ([IO.File]::Exists($Path)) { [IO.File]::Replace($temporary, $Path, [NullString]::Value) }
        else { [IO.File]::Move($temporary, $Path) }
    } finally {
        [IO.File]::Delete($temporary)
    }
}

function Copy-NewFile([string]$SourcePath, [string]$DestinationPath, [long]$MaximumBytes = [long]::MaxValue) {
    $source = [IO.File]::OpenRead($SourcePath)
    try {
        if ($source.Length -gt $MaximumBytes) { throw "File is too large to back up: $SourcePath" }
        # Create with the destination directory's access rules.
        $destination = [IO.File]::Open($DestinationPath, 'CreateNew', 'Write', 'None')
        try { $source.CopyTo($destination) } finally { $destination.Dispose() }
    } finally { $source.Dispose() }
}

function ConvertTo-JavaPropertyPath([string]$Path) {
    # Java properties accept forward slashes and Unicode escape sequences.
    $normalized = $Path.Replace('\', '/')
    [regex]::Replace($normalized, '[^\u0020-\u007E]', {
        param($Match)
        '\u{0:x4}' -f [int][char]$Match.Value
    })
}

function Start-ExamLabIdea {
    $config = Get-Content -LiteralPath (Join-Path $PSScriptRoot $configName) -Raw -Encoding UTF8 | ConvertFrom-Json -DateKind String
    if ($config.Schema -ne 1 -or $config.GradleDistributionSHA256 -ine $distributionHash) {
        throw 'ExamLab IDEA has not been configured for this release.'
    }
    $userRoot = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'ExamLab\IDEA'
    $gradleHome = Join-Path $userRoot 'gradle'
    # Gradle PathAssembler hashes the canonical distribution URL as MD5 encoded in base 36.
    $wrapper = Join-Path $gradleHome 'wrapper\dists\gradle-9.8.2-bin\8wepis63pzuhrlfaiy04bagwu'
    [void][IO.Directory]::CreateDirectory($wrapper)
    $initializer = Join-Path $gradleHome 'init.d'
    [void][IO.Directory]::CreateDirectory($initializer)
    $lockPath = Join-Path $userRoot 'prepare.lock'
    $lock = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None')
    try {
        $archive = Join-Path $wrapper $distribution
        $marker = "$archive.ok"
        $launcher = Join-Path $wrapper 'gradle-9.8.2\bin\gradle.bat'
        if (-not ([IO.File]::Exists($marker) -and [IO.File]::Exists($launcher)) -and
            -not [IO.File]::Exists($archive)) {
            $temporary = "$archive.part-exam-lab"
            try {
                [IO.File]::Delete($temporary)
                Copy-NewFile (Join-Path $PSScriptRoot $distribution) $temporary
                [IO.File]::Move($temporary, $archive)
            } finally {
                [IO.File]::Delete($temporary)
            }
        }

        $javaHome = ConvertTo-JavaPropertyPath $config.JdkHome
        Set-LocalText (Join-Path $gradleHome 'gradle.properties') @"
org.gradle.java.home=$javaHome
org.gradle.java.installations.paths=$javaHome
org.gradle.java.installations.auto-detect=false
org.gradle.java.installations.auto-download=false
"@
        Set-LocalText (Join-Path $initializer 'exam-lab.gradle') 'gradle.startParameter.offline = true'

        $ideaRoot = ConvertTo-JavaPropertyPath $userRoot
        $propertiesPath = Join-Path $userRoot 'idea.properties'
        Set-LocalText $propertiesPath @"
idea.config.path=$ideaRoot/config
idea.system.path=$ideaRoot/system
idea.plugins.path=$ideaRoot/plugins
idea.log.path=$ideaRoot/log
"@
    } finally {
        $lock.Dispose()
    }

    $env:JAVA_HOME = $config.JdkHome
    $env:GRADLE_USER_HOME = $gradleHome
    $env:GRADLE_RO_DEP_CACHE = $config.GradleCache
    $env:IDEA_PROPERTIES = $propertiesPath
    Start-Process -FilePath $config.IdeaExecutable
}

if ($Launch) {
    try { Start-ExamLabIdea } catch {
        Add-Type -AssemblyName System.Windows.Forms
        [void][Windows.Forms.MessageBox]::Show($_.Exception.Message, 'ExamLab - IDEA')
        exit 1
    }
    return
}

function Get-PlainItem([string]$Path, [bool]$Directory) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -ne $Directory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Unexpected path type: $Path"
    }
    $item
}

function Get-IdeaItemAccessIssue($Item) {
    $acl = Get-Acl -LiteralPath $Item.FullName
    $trusted = @('S-1-5-18', 'S-1-5-32-544', $identity.User.Value,
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $writes = [Security.AccessControl.FileSystemRights]'CreateFiles, CreateDirectories, WriteAttributes, WriteExtendedAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) {
        return "Unexpected owner: $($Item.FullName)"
    }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and ($rule.FileSystemRights -band $writes) -and
            -not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
            $rule.IdentityReference.Value -notin $trusted) {
            return "Ordinary users can modify $($Item.FullName)"
        }
    }
}

function Assert-ProtectedItem([string]$Path, [bool]$Directory) {
    $issue = Get-IdeaItemAccessIssue (Get-PlainItem $Path $Directory)
    if ($issue) { throw $issue }
}

function Test-ManagedIdeaConfig($Config) {
    if ($Config -isnot [pscustomobject]) { return $false }
    $names = @('Schema', 'IdeaExecutable', 'JdkHome', 'GradleCache', 'GradleDistributionSHA256')
    if (@($Config.PSObject.Properties).Count -ne $names.Count -or
        @($names | Where-Object { -not $Config.PSObject.Properties[$_] }).Count -or
        ($Config.Schema -isnot [int] -and $Config.Schema -isnot [long]) -or $Config.Schema -ne 1) { return $false }
    foreach ($name in 'IdeaExecutable', 'JdkHome', 'GradleCache') {
        if ($Config.$name -isnot [string] -or $Config.$name -notmatch '^[A-Za-z]:[\\/]') { return $false }
    }
    return ($Config.GradleDistributionSHA256 -is [string] -and $Config.GradleDistributionSHA256 -match '\A[0-9a-f]{64}\z')
}

function Get-IdeaIntegrationRepair([bool]$Exists, [bool]$LauncherRecognized, [bool]$ArchiveValid,
    [bool]$ConfigManaged, [bool]$ConfigMatches) {
    if ($Exists -and -not ($LauncherRecognized -or ($ConfigManaged -and $ArchiveValid))) {
        throw 'Cannot verify ownership of the existing ExamLab IDEA integration.'
    }
    [pscustomobject]@{ Launcher=(-not $LauncherRecognized); Archive=(-not $ArchiveValid); Config=(-not $ConfigMatches) }
}

function New-IdeaAccessControl([switch]$Directory, [switch]$Private) {
    if ($Directory) {
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $inheritance = 'ContainerInherit, ObjectInherit'
    } else {
        $acl = [Security.AccessControl.FileSecurity]::new()
        $inheritance = 'None'
    }
    $acl.SetAccessRuleProtection($true, $false)
    $rights = @{ 'S-1-5-18' = 'FullControl'; 'S-1-5-32-544' = 'FullControl' }
    if (-not $Private) {
        $rights['S-1-5-32-545'] = 'ReadAndExecute'
        $rights['S-1-5-32-546'] = 'ReadAndExecute'
    }
    foreach ($sid in $rights.Keys) {
        $id = [Security.Principal.SecurityIdentifier]::new($sid)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($id, $rights[$sid], $inheritance, 'None', 'Allow'))
    }
    $acl
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not [Environment]::Is64BitProcess -or -not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Install or verify ExamLab IDEA from elevated 64-bit PowerShell 7.'
}
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
if (-not $GradleCachePath) { $GradleCachePath = Join-Path $programFiles 'ExamLabGradleCache' }
Assert-ProtectedItem $SoftwareReportPath $false
$software = Get-Content -LiteralPath $SoftwareReportPath -Raw -Encoding UTF8 | ConvertFrom-Json -DateKind String
if ($software.SoftwareReady -ne $true -or $software.RebootRequired -eq $true -or
    $software.After.JDK.Selected.Version -notmatch '^25(?:\.|$)') {
    throw 'A completed software report with a compatible JDK 25 is required.'
}
$idea = (Get-PlainItem (Join-Path $software.After.IDEA.Selected.Path 'bin\idea64.exe') $false).FullName
$jdk = (Get-PlainItem $software.After.JDK.Selected.Path $true).FullName
$cache = (Get-PlainItem $GradleCachePath $true).FullName
Assert-ProtectedItem $cache $true
Assert-ProtectedItem (Join-Path $cache 'modules-2') $true
$desiredConfig = [ordered]@{
    Schema = 1
    IdeaExecutable = $idea
    JdkHome = $jdk
    GradleCache = $cache
    GradleDistributionSHA256 = $distributionHash
}
$configText = $desiredConfig | ConvertTo-Json

Assert-ProtectedItem $programFiles $true
$installation = Join-Path $programFiles 'ExamLabIdea'
$entry = Join-Path $installation $scriptName
$configPath = Join-Path $installation $configName
$installedArchive = Join-Path $installation $distribution
$shell = New-Object -ComObject WScript.Shell
$desktop = [Environment]::GetFolderPath('CommonDesktopDirectory')
Assert-ProtectedItem $desktop $true
$shortcutName = 'ExamLab - IDEA.lnk'
$shortcutPath = Join-Path $desktop $shortcutName
$powershell = Join-Path $programFiles 'PowerShell\7\pwsh.exe'
$arguments = '-NoLogo -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -Launch' -f $entry
$shortcutExists = Test-Path -LiteralPath $shortcutPath
$unsafeShortcut = $false
if ($shortcutExists) {
    $shortcutItem = Get-PlainItem $shortcutPath $false
    $issue = Get-IdeaItemAccessIssue $shortcutItem
    if ($issue) {
        if ($Verify) { throw $issue }
        $unsafeShortcut = $true
    } else {
        $shortcut = $shell.CreateShortcut($shortcutPath)
        if ($shortcut.TargetPath -ine $powershell -or $shortcut.Arguments -cne $arguments) {
            throw 'A different protected ExamLab - IDEA shortcut already exists.'
        }
    }
}

$integrationExists = Test-Path -LiteralPath $installation
$launcherRecognized = $archiveValid = $configManaged = $configMatches = $false
if ($integrationExists) {
    Assert-ProtectedItem $installation $true
    if (Test-Path -LiteralPath $entry) {
        Assert-ProtectedItem $entry $false
        $launcherHash = (Get-FileHash -LiteralPath $entry -Algorithm SHA256).Hash
        $launcherRecognized = $launcherHash -in ($compatibleLauncherHashes + (Get-FileHash -LiteralPath $PSCommandPath).Hash)
    }
    if (Test-Path -LiteralPath $installedArchive) {
        Assert-ProtectedItem $installedArchive $false
        $archiveValid = (Get-FileHash -LiteralPath $installedArchive -Algorithm SHA256).Hash -ieq $distributionHash
    }
    if (Test-Path -LiteralPath $configPath) {
        Assert-ProtectedItem $configPath $false
        try {
            $existingConfig = [IO.File]::ReadAllText($configPath) | ConvertFrom-Json -DateKind String -NoEnumerate
            $configManaged = Test-ManagedIdeaConfig $existingConfig
            $configMatches = $configManaged -and @($desiredConfig.Keys | Where-Object {
                $existingConfig.$_ -ine $desiredConfig[$_]
            }).Count -eq 0
        } catch { Write-Warning "Unable to read the existing IDEA configuration: $($_.Exception.Message)" }
    }
    Write-Host "IDEA integration: recognized launcher=$launcherRecognized; current Gradle archive=$archiveValid; managed configuration=$configManaged; current configuration=$configMatches."
}
$repair = Get-IdeaIntegrationRepair $integrationExists $launcherRecognized $archiveValid $configManaged $configMatches
if ($Verify) {
    if ($repair.Launcher -or $repair.Archive -or $repair.Config -or -not $shortcutExists) {
        throw 'The ExamLab IDEA integration needs repair. See the component checks above.'
    }
    Write-Host 'ExamLab IDEA configuration, verified Gradle distribution, and desktop shortcut are present.'
    return
}
if ($repair.Archive -or $repair.Launcher -or $repair.Config) {
    $staging = "$installation-$([Guid]::NewGuid().ToString('N'))"
    [void][IO.FileSystemAclExtensions]::CreateDirectory((New-IdeaAccessControl -Directory), $staging)
    try {
        $changed = @(
            if ($repair.Archive) {
                if (-not $GradleArchivePath) { throw 'The verified Gradle distribution ZIP is required.' }
                Assert-ProtectedItem $GradleArchivePath $false
                $archive = Join-Path $staging $distribution
                Copy-NewFile $GradleArchivePath $archive
                if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ine $distributionHash) {
                    throw 'The Gradle distribution ZIP does not match the pinned SHA-256.'
                }
                $distribution
            }
            if ($repair.Launcher) {
                Copy-NewFile $PSCommandPath (Join-Path $staging $scriptName)
                $scriptName
            }
            if ($repair.Config) {
                [IO.File]::WriteAllText((Join-Path $staging $configName), $configText, $utf8)
                $configName
            }
        )
        if ($integrationExists) {
            Write-Warning "Repairing protected ExamLab IDEA files: $($changed -join ', ')."
            foreach ($name in $changed) {
                $target = Join-Path $installation $name
                if (Test-Path -LiteralPath $target) { Assert-ProtectedItem $target $false }
                [IO.File]::Move((Join-Path $staging $name), $target, $true)
                Assert-ProtectedItem $target $false
            }
        } else {
            [IO.Directory]::Move($staging, $installation)
        }
    } finally {
        if ([IO.Directory]::Exists($staging)) { [IO.Directory]::Delete($staging, $true) }
    }
}

if (-not $shortcutExists -or $unsafeShortcut) {
    # Stage under the checked desktop so that publication stays on its actual volume.
    $shortcutStage = Join-Path $desktop ('.ExamLabIdeaShortcut-' + [Guid]::NewGuid().ToString('N'))
    [void][IO.FileSystemAclExtensions]::CreateDirectory((New-IdeaAccessControl -Directory -Private), $shortcutStage)
    try {
        $stagedShortcut = Join-Path $shortcutStage $shortcutName
        $shortcut = $shell.CreateShortcut($stagedShortcut)
        $shortcut.TargetPath = $powershell
        $shortcut.Arguments = $arguments
        $shortcut.IconLocation = "$idea,0"
        $shortcut.WindowStyle = 7
        $shortcut.Save()
        # Seal the new file before publishing it into a directory with its own inheritable rules.
        Set-Acl -LiteralPath $stagedShortcut -AclObject (New-IdeaAccessControl)
        Assert-ProtectedItem $stagedShortcut $false
        if ($unsafeShortcut) {
            $oldShortcut = Get-PlainItem $shortcutPath $false
            if (-not (Get-IdeaItemAccessIssue $oldShortcut)) { throw 'The desktop shortcut changed during repair.' }
            $backup = Join-Path $programFiles ('ExamLabShortcutBackup-' + [Guid]::NewGuid().ToString('N'))
            [void][IO.FileSystemAclExtensions]::CreateDirectory((New-IdeaAccessControl -Directory -Private), $backup)
            Copy-NewFile $shortcutPath (Join-Path $backup "$shortcutName.bak") -MaximumBytes 1MB
            Write-Warning "Replacing the unsafe ExamLab IDEA shortcut. Backup: $backup"
        }
        [IO.File]::Move($stagedShortcut, $shortcutPath, $unsafeShortcut)
        Assert-ProtectedItem $shortcutPath $false
    } finally {
        [IO.Directory]::Delete($shortcutStage, $true)
    }
}
Write-Host 'Desktop shortcut ready: ExamLab - IDEA'
