# Проверка закреплённых пакетов и запуск установщиков.
# Загружается в области видимости основной точки входа.

function Remove-ReplacedIdea($Approved) {
    $inventory = Get-Inventory
    $current = Get-IdeaReplacement $inventory $Approved.Path
    if (-not $current -or ($current | ConvertTo-Json -Compress) -cne ($Approved | ConvertTo-Json -Compress)) {
        throw 'Conflict: экземпляр IDEA или штатный деинсталлятор изменился после проверки.'
    }
    Write-Warning "Удаляется конфликтующая IDEA $($Approved.Version) по пути $($Approved.Path) штатным деинсталлятором JetBrains."
    $process = Start-Process -FilePath $Approved.Uninstaller -ArgumentList '/S' -WorkingDirectory (Split-Path $Approved.Uninstaller -Parent) -Wait -PassThru
    $script:Changes.Add([pscustomobject]@{ Tool='IDEA'; Operation='Uninstall'; Path=$Approved.Path; Version=$Approved.Version; ExitCode=$process.ExitCode })
    if ($process.ExitCode -ne 0 -or (Test-Path -LiteralPath (Join-Path $Approved.Path 'bin\idea64.exe')) -or
        (Test-Path -LiteralPath $Approved.RegistryPath)) {
        throw "Деинсталляция IDEA в $($Approved.Path) не подтверждена, код $($process.ExitCode)."
    }
    if ((Test-Path -LiteralPath $Approved.Path -PathType Container) -and
        (Test-TrustedExecutable $Approved.Path) -and -not @(Get-ChildItem -LiteralPath $Approved.Path -Force).Count) {
        [IO.Directory]::Delete($Approved.Path)
    }
}

function Get-Installer([string]$Kind) {
    $pin = $pins[$Kind]
    if ($UsePublishedInstallers) { Write-Host "Preparing installation package for $Kind $($pin.Version)..." }
    $file = Join-Path $CacheDirectory $pin.File
    # Запускается только копия в новом admin-only staging, а не путь из общего cache.
    $staged = Join-Path $script:WorkingDirectory $pin.File
    if (Test-Path -LiteralPath $file) {
        $lock = [IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        $script:InstallerLocks.Add($lock)
        if ($lock.Length -ne $pin.PayloadBytes) { throw "Размер $Kind не совпадает с закреплённым пакетом." }
        $output = [IO.File]::Open($staged,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $lock.CopyTo($output) } finally { $output.Dispose() }
    } else {
        if ($UsePublishedInstallers) { throw "В поставке отсутствует $($pin.File)." }
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $pin.Uri -OutFile $staged -UseBasicParsing -TimeoutSec 600 -MaximumRedirection 6
    }
    $stageLock = [IO.File]::Open($staged,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $script:InstallerLocks.Add($stageLock)
    $verifiedHash = (Get-FileHash -InputStream $stageLock -Algorithm SHA256).Hash
    if ($verifiedHash -ne $pin.Hash) { throw "SHA256 staging $Kind не совпадает: $verifiedHash" }
    if ($Kind -eq 'Gradle') {
        $script:Changes.Add([pscustomobject]@{ Tool=$Kind; Operation='ArchiveVerified'; SHA256=$verifiedHash })
    } else {
        $signature = Get-AuthenticodeSignature -LiteralPath $staged
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch [regex]::Escape($pin.Publisher)) {
            throw "Недействительная или неожиданная подпись $Kind : $($signature.Status)"
        }
        $script:Changes.Add([pscustomobject]@{ Tool=$Kind; Operation='InstallerVerified'; SHA256=$verifiedHash; Signer=$signature.SignerCertificate.Subject })
    }
    $staged
}

function Install-Tool([string]$Kind, [string]$Installer, [string]$Destination) {
    if ($Kind -ne 'Edge' -and (Test-Path -LiteralPath $Destination)) { throw "Каталог назначения уже существует: $Destination; автоматическая перезапись запрещена" }
    $arguments = @(); $exe = $Installer
    $logDirectory = $script:WorkingDirectory
    if ($UsePublishedInstallers -and $env:EXAMLAB_DIAGNOSTICS_DIR) {
        $logDirectory = $env:EXAMLAB_DIAGNOSTICS_DIR
    }
    switch ($Kind) {
        Gradle {
            if ($UsePublishedInstallers) { Write-Host "Extracting Gradle $($pins.Gradle.Version)..." }
            $base = Split-Path $Destination -Parent
            if (-not (Test-TrustedExecutable $base)) { throw 'Program Files не имеет ожидаемых защищённых ACL для Gradle' }
            $unpacking = Join-Path $script:WorkingDirectory 'gradle-unpack'
            New-Item -ItemType Directory -Path $unpacking | Out-Null
            try {
                # Защищённый ACL самого корня исключает наследование прав Program Files после переноса.
                $extracted = Join-Path $unpacking (Split-Path $Destination -Leaf)
                New-SetupDirectory $extracted -AllowUserExecute
                Add-Type -AssemblyName System.IO.Compression.FileSystem
                [IO.Compression.ZipFile]::ExtractToDirectory($Installer, $unpacking)
                $distribution = Get-Tool Gradle $extracted @()
                if ($distribution.State -ne 'Compatible' -or $distribution.Selected.Version -ne $pins.Gradle.Version) {
                    throw 'Проверенный ZIP не содержит ожидаемую структуру Gradle'
                }
                # Публикуем целый каталог на том же томе; Directory.Move не заменяет уже существующий путь.
                [IO.Directory]::Move($extracted, $Destination)
            } finally { Remove-Item -LiteralPath $unpacking -Recurse -Force }
            $script:Changes.Add([pscustomobject]@{ Tool=$Kind; Operation='Install'; ExitCode=0; Destination=$Destination })
            if ($UsePublishedInstallers) { Write-Host 'Gradle installation completed.' }
            return
        }
        JDK {
            $exe = "$env:SystemRoot\System32\msiexec.exe"
            $arguments = @('/i', "`"$Installer`"", '/qn','/norestart','ADDLOCAL=FeatureMain',
                "INSTALLDIR=`"$Destination`"", '/L*v', "`"$logDirectory\jdk-install.log`"")
        }
        WinDirStat {
            $exe = "$env:SystemRoot\System32\msiexec.exe"
            $arguments = @('/i', "`"$Installer`"", '/qn','/norestart', 'ENABLE_SHORTCUT=0',
                'DISABLE_CONTEXTMENU=1', 'ENABLE_ADD_TO_PATH=0', "INSTALLFOLDER=`"$Destination`"",
                '/L*v', "`"$logDirectory\windirstat-install.log`"")
        }
        Edge {
            $exe = "$env:SystemRoot\System32\msiexec.exe"
            $arguments = @('/i', "`"$Installer`"", '/qn', '/norestart', '/L*v', "`"$logDirectory\edge-install.log`"")
        }
        Git { $arguments = @('/VERYSILENT','/NORESTART','/ALLUSERS','/SP-','/o:PathOption=BashOnly', '/COMPONENTS=',"/DIR=`"$Destination`"", "/LOG=`"$logDirectory\git-install.log`"") }
        IDEA {
            $config = Join-Path $script:WorkingDirectory 'idea-silent.config'
            @('mode=admin','launcher64=1','updatePATH=0','updateContextMenu=0','.java=0','.groovy=0','.kt=0') | Set-Content -LiteralPath $config -Encoding ASCII
            $arguments = @('/S',"/CONFIG=`"$config`"", "/LOG=`"$logDirectory\idea-install.log`"", "/D=$Destination")
        }
    }
    if ($UsePublishedInstallers) {
        Write-Host "Starting silent installation of $Kind $($pins[$Kind].Version). This may take several minutes."
    }
    $process = Start-Process -FilePath $exe -ArgumentList $arguments -Wait -PassThru
    $code = $process.ExitCode
    $script:Changes.Add([pscustomobject]@{ Tool=$Kind; Operation='Install'; ExitCode=$code; Destination=$Destination })
    if ($code -eq 3010) { $script:RebootRequired = $true }
    elseif ($code -ne 0) { throw "Установщик $Kind завершился с кодом $code; см. журнал в $logDirectory" }
    if ($UsePublishedInstallers) {
        $restartNotice = if ($code -eq 3010) { ' A restart is required.' } else { '' }
        Write-Host "$Kind installation completed.$restartNotice"
    }
}
