# Переносимая проверка файловой доставки. ACL, registry и Windows-службы подменены.
Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('exam-lab-modules-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($temporary)
try {
    $package=Join-Path $temporary 'package'
    & python3 (Join-Path $PSScriptRoot '../../support/helpers/generate_release_sources.py') $package
    if ($LASTEXITCODE -ne 0) {throw 'Module fixture generation failed.'}
    $SourceDirectory=Join-Path $package 'windows'
    $setupSourceRoot=Join-Path $package 'setup'
    $code=Join-Path $temporary 'code'
    [void][IO.Directory]::CreateDirectory($code)
    $ast=Get-ExamLabTestAst (Join-Path $PSScriptRoot '../../../setup/installer/modules/Files.ps1') ([ref]$null) ([ref]$null)
    $copy=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Copy-ReleaseDependencies'},$true)
    . ([ScriptBlock]::Create($copy.Extent.Text))
    function Assert-SafeDirectory($Path,[switch]$Readable,[switch]$TrackCreation) {[void][IO.Directory]::CreateDirectory($Path)}
    function Copy-Source($From,$To) {[IO.File]::Copy($From,$To,$true);[pscustomobject]@{Path=$To}}
    $copied=@(Copy-ReleaseDependencies (Join-Path $setupSourceRoot 'installed-dependencies.txt'))
    if ($copied.Count -lt 25) {throw 'Missing modular dependencies.'}
    foreach ($item in $copied) {if (-not [IO.File]::Exists($item.Path)) {throw 'Dependency was not copied.'}}
    # Проверяем корни сохранённых dot-source: установленный SSH видит все пять библиотек.
    [IO.File]::Copy((Join-Path $setupSourceRoot 'Prepare-ExamLabOpenSSH.ps1'),(Join-Path $code 'Prepare-ExamLabOpenSSH.ps1'))
    foreach ($name in 'Keys','Ownership','Firewall','Service','Preparation') {
        if (-not [IO.File]::Exists((Join-Path $code "remote/ssh/modules/$name.ps1"))) {throw 'SSH module missing.'}
    }
    $bad=Join-Path $temporary 'bad.txt'
    [IO.File]::WriteAllText($bad,'setup/../outside.ps1')
    $rejected=$false; try {Copy-ReleaseDependencies $bad | Out-Null} catch {$rejected=$true}
    if (-not $rejected) {throw 'Dependency traversal accepted.'}
    # Wazuh: настоящее копирование отдельных файлов, подменены только ACL и registry.
    $ast=Get-ExamLabTestAst (Join-Path $PSScriptRoot '../../../setup/agents/wazuh/modules/Ownership.ps1') ([ref]$null) ([ref]$null)
    foreach ($name in 'Save-RunnerDependencies','Assert-RunnerDirectory','Assert-RunnerDependencies','Remove-RunnerDependencies','Set-PreparedFile') {
        $node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true)
        . ([ScriptBlock]::Create($node.Extent.Text))
    }
    $code=Join-Path $temporary 'wazuh'
    [void][IO.Directory]::CreateDirectory($code)
    $runnerManifest=Join-Path $setupSourceRoot 'agents/wazuh/release-files.psd1'
    $runnerDependencies=Import-PowerShellDataFile $runnerManifest
    $marker='MockRegistry'
    $script:records=@{}
    function Set-ItemProperty($LiteralPath,$Name,$Value) {$script:records[$Name]=$Value}
    function Assert-AdministrativePath($Path,[switch]$Private) {
        if (-not (Test-Path -LiteralPath $Path)) {throw 'Expected existing path.'}
    }
    $script:useInstalled=$false
    function Get-RunnerDependencySource($Name) {
        if ($script:useInstalled) {return Join-Path $code $Name}
        if ($Name.StartsWith('accounts/') -or $Name -ceq 'ExamLab.LocalAccounts.ps1') {return Join-Path $SourceDirectory $Name}
        Join-Path $setupSourceRoot $Name
    }
    Save-RunnerDependencies $null
    $state=[pscustomobject]$script:records
    Save-RunnerDependencies $state
    $script:useInstalled=$true
    $null=Assert-RunnerDirectory
    $foreign=Join-Path $code 'foreign.txt'
    [IO.File]::WriteAllText($foreign,'preserve me')
    $rejected=$false;try {Remove-RunnerDependencies} catch {$rejected=$true}
    if (-not $rejected -or -not [IO.File]::Exists($foreign) -or
        -not [IO.File]::Exists((Join-Path $code 'ExamLab.LocalAccounts.ps1'))) {throw 'Unknown file was not preserved before cleanup.'}
    [IO.File]::Delete($foreign)
    $foreignDirectory=Join-Path $code 'foreign-directory'
    [void][IO.Directory]::CreateDirectory($foreignDirectory)
    $rejected=$false;try {Remove-RunnerDependencies} catch {$rejected=$true}
    if (-not $rejected -or -not [IO.Directory]::Exists($foreignDirectory)) {throw 'Unknown directory was not preserved.'}
    [IO.Directory]::Delete($foreignDirectory)
    $changed=Join-Path $code 'agents/wazuh/modules/Service.ps1'
    [IO.File]::AppendAllText($changed,"`n# foreign change")
    $rejected=$false;try {Remove-RunnerDependencies} catch {$rejected=$true}
    if (-not $rejected -or -not [IO.File]::Exists($changed)) {throw 'Changed Wazuh module was not preserved.'}
    # Сохранён прежний отказ от кода, изменённого после загрузки; теперь он
    # включает вынесенные библиотеки, а не только корневой psm1.
    $previousFiles=$env:ProgramFiles; $previousData=$env:ProgramData
    try {
        $env:ProgramFiles=$temporary; $env:ProgramData=$temporary
        $runtimePackage=New-ExamLabTestPackage (Join-Path $temporary 'runtime')
        $runtime=Import-Module (Join-Path $runtimePackage 'ExamLab.psm1') -Force -PassThru
        & $runtime {Assert-ExamLabRuntimeSourcesUnchanged}
        [IO.File]::AppendAllText((Join-Path $runtimePackage 'runtime/modules/Mode.ps1'),"`n# changed after import")
        $rejected=$false; try {& $runtime {Assert-ExamLabRuntimeSourcesUnchanged}} catch {$rejected=$true}
        if (-not $rejected) {throw 'Changed loaded runtime library was accepted.'}
    } finally {
        Remove-Module ExamLab,ExamNetwork -ErrorAction SilentlyContinue
        $env:ProgramFiles=$previousFiles; $env:ProgramData=$previousData
    }
    'PASS: modular dependency delivery, traversal refusal, Wazuh repeat, unknown/changed file preservation. Windows API mocked.'
} finally {Remove-Item -LiteralPath $temporary -Recurse -Force}
