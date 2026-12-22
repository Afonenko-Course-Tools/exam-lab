# Alert lifecycle с файловыми фикстурами, без Windows API.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$source=Join-Path $PSScriptRoot '../../../setup/installer/modules/Alert.ps1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw 'Alert.ps1 не разбирается.' }
foreach ($node in $ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]},$false)) {
    . ([scriptblock]::Create($node.Extent.Text))
}
$testRoot=Join-Path ([IO.Path]::GetTempPath()) ('exam-alert-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($testRoot)
$programFiles=$testRoot;$package=$testRoot;$examLabReportsPath=$testRoot;$examLabPowerShell='Invoke-MockAlertRunner'
$alertRoot=Join-Path $testRoot 'ExamLabAlert'
$sourceFile=Join-Path $testRoot 'current.ps1'
[IO.File]::WriteAllText($sourceFile,'current payload')
$script:hasPrivate=$false;$script:hasStatus=$false;$script:hasSource=$false
$script:readFailure=$false;$script:writes=0;$script:run=0
$ownership=[pscustomobject]@{Resources=[pscustomobject]@{};Trees=[pscustomobject]@{}}
function Read-ExamLabProtectedJson($Path) { Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json }
function Write-ExamLabMaintenanceJson($Path,$Value) { $script:writes++;[IO.File]::WriteAllText($Path,($Value | ConvertTo-Json -Depth 10)) }
function Save-ExamLabOwnership($Owner) { $script:writes++ }
function Read-ExamLabOwnership { $ownership }
function Get-ExamLabRegistryFingerprint($Path,$Mutable) { $script:fingerprint }
function Get-ExamLabAlertInitialization($Base) {
    if ($script:readFailure) { Write-Error -Message 'read failed' -Category ReadError -ErrorAction Stop }
    [pscustomobject]@{HasPrivate=$script:hasPrivate;HasStatus=$script:hasStatus;HasSource=$script:hasSource}
}
function Test-ExamLabOwnedResource($Owner,[string]$Name) {
    $item=$Owner.Resources.PSObject.Properties[$Name]
    [bool]($item -and $item.Value -ceq 'Created')
}
function Register-ExamLabResource($Owner,[string]$Name,[bool]$Exists) {
    $script:writes++
    if (-not $Owner.Resources.PSObject.Properties[$Name]) {
        $Owner.Resources | Add-Member NoteProperty $Name $(if ($Exists) {'Reused'} else {'Created'})
    }
}
function Assert-ExamLabProtectedPath($Path,[switch]$Readable) {
    if (-not (Test-Path -LiteralPath $Path)) { throw "Missing fixture path $Path" }
}
function Get-ExamLabProtectedTreeItems($Path) { Get-ChildItem -LiteralPath $Path -Recurse -Force }
function New-SetupDirectory($Path,[switch]$ReadOnlyForUsers) {
    $script:writes++;[void][IO.Directory]::CreateDirectory($Path)
}
function Get-ExamLabAlertPayload { [pscustomobject]@{Relative='ExamLabAlert.ps1';Source=$sourceFile} }
function Get-ExamLabProtectedFileHash($Path,$Readable) {
    if (Test-Path -LiteralPath $Path) { (Get-FileHash -LiteralPath $Path).Hash }
}
function Copy-ExamLabFileAtomically($Source,$Target) {
    $script:writes++;[IO.File]::Copy($Source,$Target,$true)
}
function Invoke-MockAlertRunner {
    $script:run++;$script:hasPrivate=$true;$script:hasStatus=$true;$script:hasSource=$true;$global:LASTEXITCODE=0
}
function Reset-Fixture {
    if (Test-Path -LiteralPath $alertRoot) { Remove-Item -LiteralPath $alertRoot -Recurse -Force }
    $script:hasPrivate=$false;$script:hasStatus=$false;$script:hasSource=$false
    $script:readFailure=$false;$script:writes=0;$script:run=0
    $script:fingerprint='A'*64
    $intentPath=Join-Path $examLabReportsPath 'alert-install-intent.json'
    if (Test-Path -LiteralPath $intentPath) { Remove-Item -LiteralPath $intentPath -Force }
    $script:ownership=[pscustomobject]@{Resources=[pscustomobject]@{};Trees=[pscustomobject]@{}}
}
function Own([string]$Name) { $ownership.Resources | Add-Member NoteProperty $Name 'Created' }
function Assert-Blocked([string]$Case) {
    $plan=Get-ExamLabAlertPlan $ownership
    if ($plan.Status -cne 'Blocked') { throw "$Case не заблокирован планом." }
    $failed=$false;try {Set-UpAlert -ExistingForNormal} catch {$failed=$true}
    if (-not $failed -or $script:writes -or $script:run) { throw "$Case изменил данные до отказа." }
}
try {
    $runner = Join-Path $PSScriptRoot '../../../windows/alert/ExamLabAlert.ps1'
    $tree = [Management.Automation.Language.Parser]::ParseFile($runner,[ref]$tokens,[ref]$errors)
    $calls = @($tree.FindAll({param($n) $n -is [Management.Automation.Language.InvokeMemberExpressionAst] -and
        $n.Expression.Extent.Text -eq '[IO.FileSystemAclExtensions]' -and $n.Member.Value -eq 'CreateDirectory'},$true))
    if ($errors.Count -or $calls.Count -ne 1 -or
        ($calls[0].Arguments.Extent.Text -join ',') -cne '$init.PrivateAcl,$init.PrivatePath' -or
        [IO.FileSystemAclExtensions].GetMethod('CreateDirectory').GetParameters()[0].ParameterType -ne [Security.AccessControl.DirectorySecurity]) {
        throw 'Неверный вызов CreateDirectory для закрытого каталога Alert.'
    }

    foreach ($state in 'old','copied','foreign') {
        Reset-Fixture
        [IO.File]::WriteAllText($sourceFile,'old')
        Set-UpAlert
        $intent=Read-ExamLabAlertIntent
        $intent.Source='pending'
        Write-ExamLabAlertIntent $intent
        $script:hasPrivate=$false;$script:hasStatus=$false;$script:hasSource=$false
        $script:ownership=[pscustomobject]@{Resources=[pscustomobject]@{};Trees=[pscustomobject]@{}}
        $script:writes=0;$script:run=0
        [IO.File]::WriteAllText($sourceFile,'current payload')
        $target=Join-Path $alertRoot 'ExamLabAlert.ps1'
        if ($state -eq 'foreign') {
            [IO.File]::WriteAllText($target,'foreign')
            Assert-Blocked 'Подмена после сбоя Initialize'
            continue
        }
        if ($state -eq 'copied') { [IO.File]::Copy($sourceFile,$target,$true) }
        if ((Get-ExamLabAlertPlan $ownership).Status -ne 'Repair' -or $script:writes) { throw 'Ошибка плана повторной установки.' }
        Set-UpAlert -ExistingForNormal
        if ($script:run -ne 1 -or [IO.File]::ReadAllText($target) -cne 'current payload' -or
            (Read-ExamLabAlertIntent).Files.'ExamLabAlert.ps1' -cne (Get-FileHash $sourceFile).Hash) {
            throw 'Не восстановлена незавершённая установка Alert.'
        }
    }

    Reset-Fixture
    Set-UpAlert -ExistingForNormal
    if ($script:writes -or $script:run -or (Test-Path -LiteralPath $alertRoot)) { throw 'Пустое состояние восстановлено без необходимости.' }

    Reset-Fixture
    $script:hasStatus=$true;Own 'HKLM:\SOFTWARE\ExamLabAlertPilot'
    if ((Get-ExamLabAlertPlan $ownership).Status -cne 'Repair') { throw 'Собственный ключ не признан восстанавливаемым.' }
    Set-UpAlert -ExistingForNormal
    if (-not (Test-Path -LiteralPath (Join-Path $alertRoot 'ExamLabAlert.ps1')) -or $script:run -ne 1 -or
        [IO.File]::ReadAllText((Join-Path $alertRoot 'ExamLabAlert.ps1')) -cne 'current payload') {
        throw 'Собственный ключ без каталога не восстановлен текущим кодом.'
    }

    Reset-Fixture
    [void][IO.Directory]::CreateDirectory($alertRoot);Own $alertRoot
    if ((Get-ExamLabAlertPlan $ownership).Status -cne 'Repair') { throw 'Собственный каталог не признан восстанавливаемым.' }
    Set-UpAlert -ExistingForNormal
    if ($script:run -ne 1 -or -not (Test-Path -LiteralPath (Join-Path $alertRoot 'ExamLabAlert.ps1'))) { throw 'Каталог без ключа не восстановлен.' }

    Reset-Fixture
    [void][IO.Directory]::CreateDirectory($alertRoot);Own $alertRoot
    [IO.File]::WriteAllText((Join-Path $alertRoot 'ExamLabAlert.ps1'),'historical managed payload')
    [IO.File]::WriteAllText((Join-Path $alertRoot 'unrelated.txt'),'retain')
    if ((Get-ExamLabAlertPlan $ownership).Status -cne 'Repair') { throw 'Старый код собственного Alert не принят.' }
    Set-UpAlert -ExistingForNormal
    if ([IO.File]::ReadAllText((Join-Path $alertRoot 'ExamLabAlert.ps1')) -cne 'current payload' -or
        [IO.File]::ReadAllText((Join-Path $alertRoot 'unrelated.txt')) -cne 'retain') {
        throw 'Обновление собственного канонического файла не сохранило посторонний файл.'
    }

    Reset-Fixture;$script:hasStatus=$true;Assert-Blocked 'Чужой ключ'
    Reset-Fixture;$script:hasSource=$true;Assert-Blocked 'Чужой источник'
    Reset-Fixture;[void][IO.Directory]::CreateDirectory($alertRoot);Assert-Blocked 'Чужой каталог'

    # Rollback потерял обычный ownership, но защищённый intent сохраняет узкое доказательство.
    Reset-Fixture;Set-UpAlert
    $script:ownership=[pscustomobject]@{Resources=[pscustomobject]@{};Trees=[pscustomobject]@{}}
    $script:writes=0;$script:run=0
    Set-UpAlert -ExistingForNormal
    if ($script:run -ne 1 -or -not (Test-ExamLabOwnedResource $ownership $alertRoot) -or
        -not (Test-ExamLabOwnedResource $ownership 'ExamLab-Alert event source')) { throw 'Intent не восстановил доказанное владение.' }
    $script:fingerprint='B'*64;$script:writes=0;$script:run=0
    Assert-Blocked 'Изменённый fingerprint источника'
    $script:fingerprint='A'*64
    [IO.File]::WriteAllText((Join-Path $alertRoot 'ExamLabAlert.ps1'),'foreign')
    $script:ownership=[pscustomobject]@{Resources=[pscustomobject]@{};Trees=[pscustomobject]@{}}
    $script:writes=0;$script:run=0
    Assert-Blocked 'Изменённый файл при intent'

    Reset-Fixture;Set-UpAlert
    $intentPath=Join-Path $examLabReportsPath 'alert-install-intent.json'
    $intent=Read-ExamLabAlertIntent;$intent.Source='pending';Write-ExamLabAlertIntent $intent
    $script:ownership=[pscustomobject]@{Resources=[pscustomobject]@{};Trees=[pscustomobject]@{}}
    $script:writes=0;$script:run=0
    Assert-Blocked 'Источник без fingerprint после прерывания'
    if (-not (Test-Path -LiteralPath $intentPath)) { throw 'Intent потерян при конфликте.' }

    Reset-Fixture;Set-UpAlert
    $failed=$false;try { Remove-ExamLabAlertIntentAfterCommit } catch {$failed=$true}
    if (-not $failed -or -not (Test-Path -LiteralPath $intentPath)) { throw 'Intent удалён до записи fingerprints.' }
    $ownership.Trees | Add-Member NoteProperty 'HKLM:\SOFTWARE\ExamLabAlertPilot' ('A'*64)
    $ownership.Trees | Add-Member NoteProperty 'ExamLab-Alert event source' ('A'*64)
    Remove-ExamLabAlertIntentAfterCommit
    if (Test-Path -LiteralPath $intentPath) { throw 'Завершённый intent не очищен.' }

    # Смена состава между выпусками, повторная установка после частичного копирования.
    foreach ($case in 'recover','changed','traversal','private','unknown','interrupted') {
        Reset-Fixture
        Set-UpAlert
        $intent=Read-ExamLabAlertIntent
        $relative=if ($case -eq 'recover') { 'legacy/sub/OldModule.ps1' } else { 'OldModule.ps1' }
        $obsolete=Join-Path $alertRoot $relative
        [void][IO.Directory]::CreateDirectory((Split-Path $obsolete))
        [IO.File]::WriteAllText($obsolete,'old module')
        $name=switch ($case) {
            'traversal' {'../outside.ps1'}
            'private' {'Private/state.ps1'}
            default {$relative}
        }
        $intent.Files | Add-Member NoteProperty $name (Get-FileHash $obsolete).Hash
        Write-ExamLabAlertIntent $intent
        if ($case -eq 'changed') { [IO.File]::WriteAllText($obsolete,'foreign') }
        if ($case -eq 'unknown') { [IO.File]::WriteAllText((Join-Path $alertRoot 'notes.txt'),'retain') }
        if ($case -eq 'interrupted') {
            $intent.Root=$false
            Write-ExamLabAlertIntent $intent
            [IO.File]::WriteAllText((Join-Path $alertRoot 'ExamLabAlert.ps1'),'previous release')
        }
        $script:writes=0;$script:run=0
        if ($case -notin 'recover','interrupted') { Assert-Blocked $case; continue }
        if ((Get-ExamLabAlertPlan $ownership).Status -ne 'Repair' -or $script:writes -or
            -not (Test-Path -LiteralPath $obsolete)) { throw 'План изменил файлы.' }
        Set-UpAlert -ExistingForNormal
        if ((Test-Path -LiteralPath $obsolete) -or $script:run -ne 1 -or
            (Test-Path -LiteralPath (Join-Path $alertRoot 'legacy')) -or (Read-ExamLabAlertIntent).Files.PSObject.Properties[$relative]) { throw 'Не очищен прежний модуль.' }
        Set-UpAlert
        if ($script:run -ne 2) { throw 'Повторное восстановление не выполнено.' }
    }

    Reset-Fixture;$script:readFailure=$true
    if ((Get-ExamLabAlertPlan $ownership).Status -cne 'Incomplete') { throw 'Ошибка чтения не отмечена Incomplete.' }
    $failed=$false;try {Set-UpAlert -ExistingForNormal} catch {$failed=$true}
    if (-not $failed -or $script:writes -or $script:run) { throw 'Ошибка чтения не остановила изменения.' }
    Reset-Fixture
    $node = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-ExamLabAlertPayload'},$true)
    . ([scriptblock]::Create($node.Extent.Text))
    $package = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
    if (-not (Test-Path -LiteralPath (Join-Path $package 'windows/ExamLab.LocalAccounts.ps1'))) {
        $layout=Join-Path $testRoot 'package/windows'
        [void][IO.Directory]::CreateDirectory($layout)
        Copy-Item (Join-Path $package 'windows/alert') $layout -Recurse
        Copy-Item (Join-Path $package 'windows/accounts') $layout -Recurse
        Copy-Item (Join-Path $package 'windows/accounts/ExamLab.LocalAccounts.ps1') $layout
        $package=Split-Path $layout
    }
    Set-UpAlert
    $intent=Read-ExamLabAlertIntent
    $intent.Source='pending'
    $script:hasPrivate=$false;$script:hasStatus=$false;$script:hasSource=$false
    $script:ownership=[pscustomobject]@{Resources=[pscustomobject]@{};Trees=[pscustomobject]@{}}
    foreach ($entry in Get-ExamLabAlertPayload) {
        $path=Join-Path $alertRoot $entry.Relative
        if ($entry.Relative -eq 'modules/State.ps1') {
            [IO.File]::Delete($path)
            $intent.Files.PSObject.Properties.Remove($entry.Relative)
        } else {
            [IO.File]::WriteAllText($path,'previous version')
            $intent.Files.PSObject.Properties[$entry.Relative].Value=(Get-FileHash $path).Hash
        }
    }
    Write-ExamLabAlertIntent $intent
    Set-UpAlert -ExistingForNormal
    function Save-ExamLabOwnedTree($Owner,$Root,[string[]]$VerifiedFiles) {
        if ($VerifiedFiles.Count -ne @(Get-ExamLabAlertPayload).Count) { throw 'Учтён неполный комплект.' }
    }
    Save-ExamLabAlertTree $ownership
    foreach ($entry in Get-ExamLabAlertPayload) {
        if ((Get-FileHash (Join-Path $alertRoot $entry.Relative)).Hash -cne (Get-FileHash $entry.Source).Hash) {
            throw "Не обновлён файл $($entry.Relative)."
        }
    }
    'PASS: Alert ownership, partial recovery, absence and read failure; Windows API mocked.'
} finally { Remove-Item -LiteralPath $testRoot -Recurse -Force }
