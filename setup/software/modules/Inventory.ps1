# Обнаружение зарегистрированных инструментов и чтение их версий.
# Загружается в области видимости основной точки входа.

function Get-UninstallEntries {
    # Win32_Product не используется: его запрос способен запустить MSI repair.
    foreach ($key in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        Get-ItemProperty $key -ErrorAction SilentlyContinue |
            Select-Object DisplayName,DisplayVersion,InstallLocation,DisplayIcon,Publisher,UninstallString,PSPath | ForEach-Object {
            [pscustomobject]@{ Name=[string]$_.DisplayName; Version=[string]$_.DisplayVersion;
                Location=[string]$_.InstallLocation; DisplayIcon=[string]$_.DisplayIcon;
                Publisher=[string]$_.Publisher; UninstallString=[string]$_.UninstallString; RegistryPath=[string]$_.PSPath;
                Machine=$key.StartsWith('HKLM:', [StringComparison]::OrdinalIgnoreCase) }
        }
    }
}

function Test-TrustedExecutable([string]$Path, [switch]$ParentTrusted) {
    # Elevated inventory не выполняет код из доступных обычному пользователю путей.
    $trusted = @('S-1-5-18','S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    if ($script:IsAdministratorAccount) { $trusted += $script:CurrentSid }
    $current = Get-Item -LiteralPath $Path
    $root = [IO.Path]::GetPathRoot($current.FullName)
    if ($root -notmatch '^[A-Za-z]:\\$') { return $false }
    $write = [Security.AccessControl.FileSystemRights]::WriteData -bor [Security.AccessControl.FileSystemRights]::AppendData -bor
        [Security.AccessControl.FileSystemRights]::WriteAttributes -bor [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
        [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
    while ($current -and $current.FullName.TrimEnd('\') -ne $root.TrimEnd('\')) {
        if ($current.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
        $acl = Get-Acl -LiteralPath $current.FullName
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { return $false }
        foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -ne 'Allow' -or $rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
            if (($rule.FileSystemRights -band $write) -and $rule.IdentityReference.Value -notin $trusted) { return $false }
        }
        if ($ParentTrusted) { return $true }
        if ($current -is [IO.FileInfo]) { $current = $current.Directory } else { $current = $current.Parent }
    }
    # На корне тома обычное CreateDirectories допустимо, DeleteChild/смена ACL — нет.
    $rootAcl = Get-Acl -LiteralPath $root
    $rootDanger = [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
    foreach ($rule in $rootAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and -not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
            ($rule.FileSystemRights -band $rootDanger) -and $rule.IdentityReference.Value -notin $trusted) { return $false }
    }
    return $true
}

function Get-Tool([string]$Kind, [string]$ExplicitPath, [object[]]$Entries, [switch]$VerifyVersion) {
    if ($UsePublishedInstallers) { Write-Host "Checking $Kind..." }
    $paths = [Collections.Generic.List[string]]::new()
    $registered = @()
    if ($ExplicitPath) {
        $paths.Add($ExplicitPath)
    } else {
        switch ($Kind) {
            IDEA {
                $registered = @($Entries | Where-Object Name -match 'IntelliJ IDEA')
                foreach ($entry in $registered) {
                    if ($entry.Location) { $paths.Add($entry.Location) }
                    else {
                        $uninstaller = Get-IdeaRegisteredExecutable $entry
                        if ($uninstaller) { $paths.Add((Split-Path (Split-Path $uninstaller -Parent) -Parent)) }
                    }
                }
                foreach ($base in @("$env:ProgramFiles\JetBrains", "$env:LOCALAPPDATA\Programs")) {
                    if (Test-Path -LiteralPath $base) {
                        Get-ChildItem -LiteralPath $base -Directory | Where-Object Name -match 'IntelliJ|IDEA' |
                            ForEach-Object { $paths.Add($_.FullName) }
                    }
                }
                foreach ($cmd in @(Get-Command idea64.exe -CommandType Application -All -ErrorAction SilentlyContinue)) {
                    $paths.Add((Split-Path (Split-Path $cmd.Source -Parent) -Parent))
                }
            }
            JDK {
                $registered = @($Entries | Where-Object Name -match 'JDK|Java.*Development|Temurin.*Hotspot')
                $paths.Add((Get-JdkDestination))
                foreach ($entry in $registered) { if ($entry.Location) { $paths.Add($entry.Location) } }
                foreach ($base in @($env:ProgramFiles, "$env:ProgramFiles\Eclipse Adoptium", "$env:ProgramFiles\Java", "$env:ProgramFiles\Microsoft")) {
                    if (Test-Path -LiteralPath $base) {
                        Get-ChildItem -LiteralPath $base -Directory | Where-Object Name -match '^jdk(?:[-_\d]|$)' |
                            ForEach-Object { $paths.Add($_.FullName) }
                    }
                }
                if ($env:JAVA_HOME) { $paths.Add($env:JAVA_HOME) }
                foreach ($cmd in @(Get-Command java.exe,javac.exe -CommandType Application -All -ErrorAction SilentlyContinue)) {
                    $directory = Split-Path $cmd.Source -Parent
                    if ((Split-Path $directory -Leaf) -ieq 'bin') { $paths.Add($directory) }
                }
                foreach ($key in @('HKLM:\SOFTWARE\JavaSoft\JDK\*','HKLM:\SOFTWARE\JavaSoft\Java Development Kit\*')) {
                    Get-ItemProperty $key -ErrorAction SilentlyContinue | Select-Object JavaHome | ForEach-Object {
                        if ($_.JavaHome) { $paths.Add([string]$_.JavaHome) }
                    }
                }
            }
            Git {
                $registered = @($Entries | Where-Object Name -match '^Git( version)?( |$)')
                foreach ($entry in $registered) { if ($entry.Location) { $paths.Add($entry.Location.TrimEnd('\')) } }
                $paths.Add("$env:ProgramFiles\Git")
                foreach ($cmd in @(Get-Command git.exe -CommandType Application -All -ErrorAction SilentlyContinue)) {
                    $paths.Add((Split-Path (Split-Path $cmd.Source -Parent) -Parent))
                }
                $key = Get-ItemProperty 'HKLM:\SOFTWARE\GitForWindows' -ErrorAction SilentlyContinue | Select-Object InstallPath
                if ($key -and $key.InstallPath) { $paths.Add([string]$key.InstallPath) }
            }
            Gradle {
                $paths.Add((Get-GradleDestination))
                foreach ($base in @($env:ProgramFiles, (Join-Path $env:ProgramFiles 'Gradle'))) {
                    if (Test-Path -LiteralPath $base -PathType Container) {
                        Get-ChildItem -LiteralPath $base -Filter 'gradle-*' -Directory |
                            ForEach-Object { $paths.Add($_.FullName) }
                    }
                }
                if ($env:GRADLE_HOME) { $paths.Add($env:GRADLE_HOME) }
                foreach ($cmd in @(Get-Command gradle.bat -CommandType Application -All -ErrorAction SilentlyContinue)) {
                    $paths.Add((Split-Path (Split-Path $cmd.Source -Parent) -Parent))
                }
            }
            WinDirStat {
                $registered = @($Entries | Where-Object { $_.Machine -and $_.Name -match '^WinDirStat(?:\s|$)' })
                foreach ($entry in $registered) { if ($entry.Location) { $paths.Add($entry.Location) } }
                $paths.Add("$env:ProgramFiles\WinDirStat")
            }
            Edge {
                $paths.Add((Get-EdgeDestination))
                $paths.Add((Join-Path $env:ProgramFiles 'Microsoft\Edge\Application'))
            }
        }
    }
    $candidates = [Collections.Generic.List[object]]::new()
    $roots = @($paths | ForEach-Object {
        $candidatePath = $_
        try { ConvertTo-ToolRoot $candidatePath $Kind }
        catch { $candidates.Add([pscustomobject]@{ Path=$candidatePath; Version=''; Compatible=$false; Probe=''; Error=$_.Exception.Message }) }
    } | Sort-Object -Unique)
    foreach ($path in $roots) {
        $version = ''; $compatible = $false; $probe = ''; $errorText = ''
        try {
            if (-not (Test-Path -LiteralPath $path -PathType Container)) { continue }
            switch ($Kind) {
                IDEA {
                    $productFile = Join-Path $path 'product-info.json'
                    if (-not (Test-Path -LiteralPath $productFile)) { continue }
                    $product = Get-Content -LiteralPath $productFile -Raw -Encoding UTF8 | ConvertFrom-Json
                    $version = [string]$product.version
                    $launcher = Join-Path $path 'bin\idea64.exe'
                    $compatible = $product.productCode -eq 'IC' -and $version -match '^2025\.2(?:\.|$)' -and
                        (Test-Path -LiteralPath $launcher -PathType Leaf) -and (Test-TrustedExecutable $productFile) -and
                        (Test-TrustedExecutable $launcher)
                    $probe = "product-info: $($product.productCode) $version build $($product.buildNumber)"
                }
                JDK {
                    $java = Join-Path $path 'bin\java.exe'; $javac = Join-Path $path 'bin\javac.exe'
                    if (-not (Test-Path -LiteralPath $java -PathType Leaf)) { continue }
                    $release = Join-Path $path 'release'
                    if (Test-Path -LiteralPath $release -PathType Leaf) {
                        $details = Get-Content -LiteralPath $release -Raw
                        $version = [regex]::Match($details, '(?m)^JAVA_VERSION="(\d+(?:\.\d+){0,3})(?:[+"-])').Groups[1].Value
                    }
                    $probe = "release: JAVA_VERSION=$version"
                    if ($version -match '^25(?:\.|$)' -and (Test-Path -LiteralPath $javac -PathType Leaf)) {
                        if (-not (Test-TrustedExecutable $release) -or -not (Test-TrustedExecutable $java) -or -not (Test-TrustedExecutable $javac)) {
                            throw 'Путь JDK не защищён от записи обычным пользователем.'
                        }
                        $compatible = $true
                        if ($VerifyVersion) {
                            $run = Invoke-Native $java @('--version')
                            $compile = Invoke-Native $javac @('--version')
                            $version = [regex]::Match($run.Output, '(?:openjdk|java)\s+(\d+(?:\.\d+){0,3})').Groups[1].Value
                            $compatible = $run.ExitCode -eq 0 -and $compile.ExitCode -eq 0 -and
                                $version -match '^25(?:\.|$)' -and $compile.Output -match '^javac 25(?:\.|\s|$)'
                            $probe = "$($run.Output)`n$($compile.Output)"
                        }
                    }
                }
                Git {
                    $exe = Join-Path $path 'cmd\git.exe'
                    if (-not (Test-Path -LiteralPath $exe)) { $exe = Join-Path $path 'bin\git.exe' }
                    if (-not (Test-Path -LiteralPath $exe)) { continue }
                    if (-not (Test-TrustedExecutable $exe)) { throw 'Путь Git не защищён от записи обычным пользователем.' }
                    $gitBinary = Join-Path $path 'mingw64\bin\git.exe'
                    if (-not (Test-Path -LiteralPath $gitBinary -PathType Leaf)) { $gitBinary = $exe }
                    if (-not (Test-TrustedExecutable $gitBinary)) { throw 'Двоичный файл Git не защищён от записи обычным пользователем.' }
                    $metadata = (Get-Item -LiteralPath $gitBinary).VersionInfo
                    $probe = "PE: ProductVersion=$($metadata.ProductVersion); FileVersion=$($metadata.FileVersion)"
                    $match = [regex]::Match("$($metadata.ProductVersion) $($metadata.FileVersion)", '\d+\.\d+\.\d+')
                    $version = $match.Value
                    if (-not $match.Success) {
                        $entry = $registered | Where-Object { $_.Machine -and $_.Location -and
                            (ConvertTo-ToolRoot $_.Location Git) -ieq $path } | Select-Object -First 1
                        if ($entry) { $version = [regex]::Match($entry.Version, '\d+\.\d+\.\d+').Value }
                    }
                    $compatible = $version -and [version]$version -ge [version]$pins.Git.Version
                    if ($VerifyVersion) {
                        $run = Invoke-Native $exe @('--version')
                        $version = [regex]::Match($run.Output, 'git version (\d+\.\d+\.\d+)').Groups[1].Value
                        $compatible = $run.ExitCode -eq 0 -and $version -and [version]$version -ge [version]$pins.Git.Version
                        $probe = $run.Output
                    }
                }
                Gradle {
                    $batch = Join-Path $path 'bin\gradle.bat'
                    if (-not (Test-Path -LiteralPath $batch -PathType Leaf)) { throw 'Отсутствует bin\gradle.bat' }
                    $lib = Join-Path $path 'lib'
                    if (-not (Test-Path -LiteralPath $lib -PathType Container)) { throw 'Отсутствует каталог lib Gradle' }
                    Assert-TrustedGradleTree $path
                    $core = @(Get-ChildItem -LiteralPath $lib -Filter 'gradle-core-*.jar' -File |
                        Where-Object Name -match '^gradle-core-\d+\.\d+\.\d+(?:-[\w.-]+)?\.jar$')
                    if ($core.Count -ne 1) { throw 'Ожидается один JAR gradle-core с версией Gradle' }
                    $version = $core[0].BaseName.Substring('gradle-core-'.Length)
                    $launcher = Join-Path $lib "gradle-launcher-$version.jar"
                    $compatible = $version -match '^9\.8\.\d+$' -and [version]$version -ge [version]$pins.Gradle.Version -and
                        (Test-Path -LiteralPath $launcher -PathType Leaf) -and
                        (Test-Path -LiteralPath (Join-Path $lib 'plugins') -PathType Container)
                    $probe = "Структура и ACL дистрибутива Gradle $version"
                }
                WinDirStat {
                    $exe = Join-Path $path 'WinDirStat.exe'
                    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { continue }
                    if (-not (Test-TrustedExecutable $exe)) { throw 'Путь WinDirStat не защищён от записи обычным пользователем.' }
                    $metadata = (Get-Item -LiteralPath $exe).VersionInfo
                    $version = [regex]::Match("$($metadata.ProductVersion) $($metadata.FileVersion)", '\d+\.\d+\.\d+').Value
                    $compatible = $version -and [version]$version -ge [version]$pins.WinDirStat.Version
                    $probe = "PE: ProductVersion=$($metadata.ProductVersion); FileVersion=$($metadata.FileVersion)"
                }
                Edge {
                    $exe = Join-Path $path 'msedge.exe'
                    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { continue }
                    if (-not (Test-TrustedExecutable $exe)) { throw 'Путь Edge не защищён от записи обычным пользователем.' }
                    $metadata = (Get-Item -LiteralPath $exe).VersionInfo
                    $version = [regex]::Match($metadata.ProductVersion, '\d+(?:\.\d+){3}').Value
                    $probe = "PE: ProductVersion=$($metadata.ProductVersion)"
                    $compatible = [bool]$version
                    if ($compatible -and $VerifyVersion) {
                        $signature = Get-AuthenticodeSignature -LiteralPath $exe
                        $compatible = $signature.Status -eq 'Valid' -and
                            $signature.SignerCertificate.Subject -match [regex]::Escape($pins.Edge.Publisher)
                    }
                }
            }
        } catch { $errorText = $_.Exception.Message }
        $candidates.Add([pscustomobject]@{ Path=$path; Version=$version; Compatible=[bool]$compatible; Probe=$probe; Error=$errorText })
    }
    $compatibleCandidates = $candidates | Where-Object Compatible
    if ($Kind -eq 'IDEA') {
        $compatibleCandidates = $compatibleCandidates | Sort-Object -Property @{Expression={[version]$_.Version};Descending=$true},Path
    } elseif ($Kind -eq 'JDK') {
        $own = Get-JdkDestination
        $compatibleCandidates = $compatibleCandidates | Sort-Object -Property @{Expression={$_.Path -ieq $own};Descending=$true},Path
    } elseif ($Kind -eq 'Gradle') {
        $compatibleCandidates = $compatibleCandidates | Sort-Object -Property @{Expression={[version]$_.Version};Descending=$true},Path
    }
    $selected = @($compatibleCandidates | Select-Object -First 1)
    $state = 'Missing'
    if ($selected.Count) { $state = 'Compatible' }
    elseif ($candidates.Count -or $registered.Count -or $ExplicitPath) { $state = 'Conflict' }
    [pscustomobject]@{ Name=$Kind; State=$state; Selected=$(if ($selected.Count) { $selected[0] } else { $null });
        Candidates=@($candidates.ToArray()); Registered=@($registered | Select-Object Name,Version,Location); ExplicitPath=[bool]$ExplicitPath }
}

function Get-Inventory([switch]$VerifyVersions) {
    $entries = @(Get-UninstallEntries)
    $inventory = [ordered]@{ IDEA=(Get-Tool IDEA $IdeaPath $entries); JDK=(Get-Tool JDK $JdkPath $entries -VerifyVersion:$VerifyVersions);
        Git=(Get-Tool Git $GitPath $entries -VerifyVersion:$VerifyVersions); Gradle=(Get-Tool Gradle $GradlePath $entries);
        WinDirStat=(Get-Tool WinDirStat '' $entries) }
    if ($RequireEdge) { $inventory.Edge=Get-Tool Edge '' $entries -VerifyVersion:$VerifyVersions }
    [pscustomobject]$inventory
}
