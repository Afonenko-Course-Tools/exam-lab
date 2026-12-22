# Удаление только машинной сборки Sitego. Неподписанный unins000.exe не запускается.
function Get-ExamLabSideIdea {
    $parent = Join-Path $programFiles 'JetBrains'
    $root = Join-Path $parent 'IntelliJIdea2026.2'
    $arp = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    $entries = @(Get-ItemProperty "HKLM:\$arp\*" | Where-Object {
        $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -match 'IntelliJ IDEA.*\(iDeb\)'
    })
    if (-not $entries.Count) { return }
    $entry = $entries[0]
    $uninstaller = Join-Path $root 'bin\unins000.exe'
    if ($entries.Count -ne 1 -or $entry.PSChildName -cnotmatch '^\{[a-zA-Z0-9-]+\}_is1$' -or
        $entry.DisplayName -notin 'JetBrains IntelliJ IDEA Ultimate 2026.2.2 x64-(iDeb)','IntelliJ IDEA Ultimate 2026.2.2 x64-(iDeb)' -or
        $entry.Publisher -ne 'Sitego' -or $entry.DisplayVersion -ne '2026.2.2' -or
        $entry.InstallLocation.TrimEnd('\') -notin $parent,$root -or $entry.UninstallString -ne ('"' + $uninstaller + '"')) {
        throw 'Неоднозначная регистрация iDeb. Удаление запрещено.'
    }
    foreach ($path in $parent,$root,"$root\bin",$uninstaller,"$root\bin\unins000.dat","$root\bin\idea64.exe","$root\build.txt","$root\product-info.json") {
        Assert-ExamLabProtectedPath $path -Readable
    }
    $info = Get-Content -LiteralPath "$root\product-info.json" -Raw | ConvertFrom-Json
    if ($info.productCode -cne 'IU' -or $info.version -cne '2026.2.2' -or $info.buildNumber -cne '262.10315.125' -or
        [IO.File]::ReadAllText("$root\build.txt").Trim() -cne "IU-$($info.buildNumber)") {
        throw 'Метаданные IDEA расходятся с регистрацией iDeb.'
    }
    foreach ($item in Get-ChildItem -LiteralPath $root -Force -Recurse) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint -or $item.Name -in '.git','.idea' -or
            $item.Extension -in '.iml','.ipr','.java','.kt','.docx','.xlsx') {
            throw "В каталоге iDeb обнаружено перенаправление или учебные данные: $($item.FullName)"
        }
    }
    foreach ($process in Get-Process -Name idea64,idea -ErrorAction SilentlyContinue) {
        if (-not $process.Path -or $process.Path.StartsWith("$root\",[StringComparison]::OrdinalIgnoreCase)) {
            throw 'Закройте IDEA iDeb перед установкой.'
        }
    }
    $keys = @("$arp\$($entry.PSChildName)")
    if ((Get-Item -LiteralPath $entry.PSPath).SubKeyCount) { throw 'Посторонние подразделы в регистрации iDeb.' }
    $menu = 'SOFTWARE\Classes\*\shell\IntelliJIdea'
    $launcher = "$root\bin\idea64.exe"
    if (Test-Path -LiteralPath "HKLM:\$menu") {
        $key = Get-Item -LiteralPath "HKLM:\$menu"
        $cmd = Get-Item -LiteralPath "HKLM:\$menu\command"
        if ($cmd.GetValue('') -eq ('"' + $launcher + '" "%1"')) {
            if ($key.GetValue('Icon') -ne $launcher -or $key.SubKeyCount -ne 1 -or $cmd.SubKeyCount -or
                $key.ValueCount -ne 2 -or $cmd.ValueCount -ne 1) { throw 'Состав контекстного меню iDeb изменён.' }
            $keys = @($menu) + $keys
        }
    }
    $proof = @(foreach ($keyPath in $keys) {
        Get-ExamLabRegistryFingerprint "HKLM:\$keyPath" @()
        if ($keyPath -eq $menu) { Get-ExamLabRegistryFingerprint "HKLM:\$keyPath\command" @() }
    })
    $links = @()
    $desktop = [Environment]::GetFolderPath('CommonDesktopDirectory')
    $group = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'iDebRepack\JetBrains'
    foreach ($link in "$desktop\IntelliJ IDEA Ultimate.lnk","$group\IntelliJ IDEA Ultimate.lnk","$group\Деинсталлировать IntelliJIdea.lnk") {
        if (-not (Test-Path -LiteralPath $link)) { continue }
        # На общих ярлыках встречается наследуемое право удаления. Право записи недопустимо.
        $file = Get-Item -LiteralPath $link -Force
        $acl = Get-Acl -LiteralPath $link
        $sid = [Security.Principal.SecurityIdentifier]
        $admins = Get-ExamLabTrustedSids
        if ($file.PSIsContainer -or $file.Attributes -band [IO.FileAttributes]::ReparsePoint -or
            $acl.GetOwner($sid).Value -notin $admins) { throw "Неподтверждённый ярлык: $link" }
        $write = [Security.AccessControl.FileSystemRights]'Write,ChangePermissions,TakeOwnership'
        foreach ($rule in $acl.GetAccessRules($true,$true,$sid)) {
            if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $admins -and
                ($rule.FileSystemRights -band $write)) { throw "Небезопасный ярлык: $link" }
        }
        if ((New-Object -ComObject WScript.Shell).CreateShortcut($link).TargetPath -in $launcher,$uninstaller) {
            $links += $link
        }
    }
    [pscustomobject]@{Root=$root; Version=$info.version; Product=$info.productCode; Build=$info.buildNumber
        Keys=$keys; Proof=$proof; Links=$links; LauncherHash=(Get-FileHash -LiteralPath $launcher).Hash}
}

function Get-SideIdeaCheck {
    try {
        $side = Get-ExamLabSideIdea
        if ($side) {
            New-ExamLabPreflightCheck 'IDEA iDeb' 'Repair' $side 'Найдена IDEA Ultimate 2026.2.2 (iDeb).' 'После проверки Community удалить iDeb с резервной копией.'
        } else {
            New-ExamLabPreflightCheck 'IDEA iDeb' 'Ready' $null 'Машинная установка iDeb не обнаружена.'
        }
    } catch {
        New-ExamLabPreflightCheck 'IDEA iDeb' 'Repair' $null 'Нужно проверить iDeb.' 'Сохранить без удаления.' $_.Exception.Message
    }
}

function Invoke-SideIdeaRegistry([string[]]$Arguments) {
    & (Join-Path ([Environment]::GetFolderPath('System')) 'reg.exe') @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Ошибка reg.exe при обработке iDeb: $($Arguments[0])." }
}

function Remove-ExamLabSideIdea($Expected, [string]$ReportPath) {
    $side = Get-ExamLabSideIdea
    if (-not $side -and -not $Expected) { return }
    if (-not $Expected -or -not $side -or
        ($side | ConvertTo-Json -Compress) -cne ($Expected | ConvertTo-Json -Compress)) {
        throw 'Состав iDeb изменился после проверки. Повторите Check.'
    }
    $software = Get-Content -LiteralPath $ReportPath -Raw | ConvertFrom-Json
    $selected = $software.After.IDEA.Selected
    $community = Join-Path $programFiles 'JetBrains\IntelliJ IDEA Community Edition 2025.2.6.4'
    if (-not $software.SoftwareReady -or $selected.ProductCode -cne 'IC' -or $selected.Path -ine $community -or
        $selected.Version -ne '2025.2.6.4') { throw 'Не подтверждена экзаменационная IDEA Community.' }
    $exe = Join-Path $community 'bin\idea64.exe'
    Assert-ExamLabProtectedPath $exe -Readable
    $signature = Get-AuthenticodeSignature -LiteralPath $exe
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'JetBrains') {
        throw 'Не подтверждена подпись IDEA Community.'
    }
    Assert-ExamLabProtectedPath $examLabReportsPath
    $backup = Join-Path $examLabReportsPath ("iDeb-" + [guid]::NewGuid().ToString('N'))
    New-SetupDirectory $backup
    Assert-ExamLabProtectedPath $backup
    Write-ExamLabMaintenanceJson "$backup\manifest.json" $side
    $moved = 0
    $removed = 0
    $saved = Join-Path $backup 'IntelliJIdea2026.2'
    try {
        for ($i=0; $i -lt $side.Keys.Count; $i++) {
            Invoke-SideIdeaRegistry @('export',"HKLM\$($side.Keys[$i])","$backup\$i.reg")
        }
        $beforeMove = Get-ExamLabSideIdea
        if (($beforeMove | ConvertTo-Json -Compress) -cne ($side | ConvertTo-Json -Compress)) {
            throw 'Изменение iDeb во время подготовки резервной копии.'
        }
        foreach ($link in $side.Links) {
            [IO.File]::Move($link,"$backup\$moved.lnk")
            $moved++
        }
        [IO.Directory]::Move($side.Root,$saved)
        foreach ($key in $side.Keys) {
            Invoke-SideIdeaRegistry @('delete',"HKLM\$key",'/f')
            $removed++
        }
        if ((Test-Path -LiteralPath $side.Root) -or (Get-ExamLabSideIdea) -or -not (Test-Path -LiteralPath $exe)) {
            throw 'Не подтверждено удаление iDeb или сохранение Community.'
        }
        Save-InstallReport 'ideb-removal.json' @{Status='Removed'; Backup=$backup; Root=$side.Root}
        Write-Host "IDEA iDeb удалена. Резервная копия: $backup"
    } catch {
        Write-Warning "Восстановление iDeb из $backup"
        $failure = $_
        try { if ([IO.Directory]::Exists($saved)) { [IO.Directory]::Move($saved,$side.Root) } }
        catch { Write-Warning $_ }
        for ($i=0; $i -lt $moved; $i++) { try { [IO.File]::Move("$backup\$i.lnk",$side.Links[$i]) } catch { Write-Warning $_ } }
        for ($i=0; $i -lt $removed; $i++) { try { Invoke-SideIdeaRegistry @('import',"$backup\$i.reg") } catch { Write-Warning $_ } }
        throw "Ошибка удаления iDeb. Проверьте восстановление из $backup. $failure"
    }
}

# Решение зависит от состояния и состава поставки, а не от имени ПК или списка старых выпусков.
function Test-ExamLabReusableInstallation($Plan,$Ownership) {
    if ($Clean -or -not $Ownership.Version -or $Ownership.Removing -or $Ownership.Disabled -or
        $Ownership.RebootBootUtc -or -not (Test-Path -LiteralPath $examLabFinalReport) -or
        (Test-Path -LiteralPath $examLabInstallChangesPath)) { return $false }
    if (@($Plan.Checks | Where-Object {
        $_.Status -ne 'Ready' -and -not ($_.Status -eq 'Repair' -and $_.Resource -in 'Normal','Wazuh','IDEA iDeb')
    }).Count) { return $false }
    $modeFile = Join-Path $examLabStatePath 'mode.json'
    if (-not (Test-Path -LiteralPath $modeFile)) { return $false }
    $mode = Read-ExamLabProtectedJson $modeFile
    if (-not $mode.Prepared -or $mode.LastCompletedMode -cne 'normal' -or
        (Read-ExamLabProtectedJson $examLabFinalReport).version -cne $Ownership.Version) { return $false }
    if (-not (Test-Path -LiteralPath $examLabArpKey) -or
        -not (Test-Path -LiteralPath (Join-Path $examLabStatePath 'controller-registration.json'))) { return $false }
    $arp = Get-ItemProperty -LiteralPath $examLabArpKey
    Assert-ExamLabArpIdentity $arp
    if ($arp.DisplayVersion -cne $Ownership.Version) { return $false }
    if ((Get-Service -Name 'WazuhSvc' -ErrorAction Stop).StartType -ne 'Manual') { return $false }
    $enrollment = Join-Path $examLabReportsPath 'Enrollment'
    $savedPc = Join-Path $enrollment 'pc.json'
    $activePc = Join-Path $examLabStatePath 'pc.json'
    if ((Get-ExamLabProtectedFileHash $savedPc $false) -cne $mode.Revision -or
        (Get-ExamLabProtectedFileHash $activePc $false) -cne $mode.Revision) { return $false }
    $early = Get-Content -LiteralPath (Join-Path $diagnosticReport 'early-check.json') -Raw | ConvertFrom-Json
    if (-not $early.Plan.Actions.Count -or @($early.Plan.Actions | Where-Object Operation -ne 'Keep').Count) { return $false }
    $files = $Ownership.Trees.PSObject.Properties[$examLabCodePath]
    if (-not $files -or -not (Test-ExamLabOwnedResource $Ownership $examLabCodePath)) { return $false }
    $required = @(Get-Content -LiteralPath (Join-Path $setup 'installed-dependencies.txt'))
    $required += @(Get-ChildItem (Join-Path $package 'windows') -File | Where-Object Name -NotLike 'LICENSE*' | ForEach-Object { "windows/$($_.Name)" })
    $required += 'setup/ExamLabMaintenance.ps1','setup/ExamLabMaintenance.Core.ps1','setup/ExamLabRootTrust.ps1','setup/Prepare-ExamLabOpenSSH.ps1'
    foreach ($name in $required) {
        $relative = $name.Split('/',2)[1].Replace('/','\')
        $record = $files.Value.PSObject.Properties[$relative]
        if (-not $record -or $record.Value -cne (Get-FileHash -LiteralPath (Join-Path $package $name)).Hash) { return $false }
    }
    foreach ($item in $files.Value.PSObject.Properties) {
        if ($item.Name -match '(^|[\\/])\.\.?(?:[\\/]|$)|:|^[\\/]') { return $false }
        $path = Join-Path $examLabCodePath $item.Name
        if ($item.Value -eq 'Directory') {
            Assert-ExamLabProtectedPath $path -Readable
            continue
        }
        if ((Get-ExamLabProtectedFileHash $path $true) -cne $item.Value) { return $false }
    }
    return $true
}

function Confirm-ExamLabAlert {
    $observed = Inspect-ExamLabAlert (Read-ExamLabOwnership)
    if (-not $observed.RootExists -or -not $observed.Initialized -or $observed.Repair) {
        throw 'Нет подтверждения файлов, прав и регистрации источника Alert.'
    }
}

function Invoke-ExamLabSideCleanup($Plan) {
    $check = $Plan.Checks | Where-Object Resource -eq 'IDEA iDeb'
    if ($check.Status -eq 'Ready' -and -not $check.Limitation) { return }
    try {
        if ($check.Limitation) { throw $check.Limitation }
        Add-InstallPhase 'Удаление IDEA iDeb с резервной копией'
        Remove-ExamLabSideIdea $check.Observation (Join-Path $diagnosticReport 'software.json')
    } catch {
        Write-Warning "iDeb: $_"
        Save-InstallReport 'ideb-removal.json' @{Status='NeedsReview';Reason="IDEA iDeb: $($_.Exception.Message)"}
    }
}
