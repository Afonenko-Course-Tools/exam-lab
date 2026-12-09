# Проверяет фактическую генерацию Native через builder, без выполнения startup Windows API.
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('exam-lab-native-journal-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($temporary)
try {
    $generated=Join-Path $temporary 'generated-native.ps1'
    $python=@'
import pathlib,re,runpy,sys
root=pathlib.Path(sys.argv[1]); build=runpy.run_path(str(root/'scripts/build-windows-release.py'))
native=(root/'setup/Start-ExamLab.Native.ps1.in').read_text(encoding='utf-8-sig')
subs={key:'0' for key in re.findall(r'@([A-Z0-9_]+)@',native)}
subs['BOOTSTRAP_PRIVATE_PATHS']=build['bootstrap_private_paths']((root/'setup/ExamLabMaintenance.Core.ps1').read_bytes())
subs['SIGN_IN_POLICY']=(root/'setup/ExamLabSignInPolicy.ps1').read_text(encoding='utf-8-sig')
subs['EARLY_CHECK_PAYLOAD']='';subs['INVENTORY_PAYLOAD']=''
pathlib.Path(sys.argv[2]).write_bytes(build['build_check_script'](native,subs))
'@
    & python3 -c $python $root $generated
    if ($LASTEXITCODE -ne 0) {throw 'Native generation failed.'}
    $errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($generated,[ref]$null,[ref]$errors)
    if ($errors.Count) {throw ($errors | Out-String)}
    foreach ($name in 'Save-ExamLabCachedDownloads','Write-ExamLabBootstrapPrivateJson','Assert-ExamLabProtectedPath') {
        $definition=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true)
        if (-not $definition) {throw "Generated Native lacks callable $name."}
        if ($name -cne 'Assert-ExamLabProtectedPath') {. ([ScriptBlock]::Create($definition.Extent.Text))}
    }
    # Подменён только Windows ACL reader; journal function и атомарная запись настоящие.
    $script:pathChecks=0
    function Assert-ExamLabProtectedPath($Path) {
        $script:pathChecks++
        if (-not (Test-Path -LiteralPath $Path)) {throw 'Fixture path absent.'}
    }
    $reports=Join-Path $temporary 'reports'
    $tool=[pscustomobject]@{Name='known.msi';SHA256=('a'*64);Bytes=100}
    $admin=$false;$action='Check'
    Save-ExamLabCachedDownloads @($tool)
    if ($script:pathChecks -or (Test-Path $reports)) {throw 'Non-admin Check accessed private reports.'}
    $admin=$true;$action='Check'
    Save-ExamLabCachedDownloads @($tool)
    if ($script:pathChecks) {throw 'Check created an ownership journal.'}
    [void][IO.Directory]::CreateDirectory($reports)
    foreach ($action in 'Apply','Prefetch') {Save-ExamLabCachedDownloads @($tool)}
    $path=Join-Path $reports 'downloads-owned.json'
    $known=@([IO.File]::ReadAllText($path) | ConvertFrom-Json)
    if ($known.Count -ne 1 -or $known[0].Name -cne $tool.Name -or $known[0].SHA256 -cne $tool.SHA256) {throw 'Native journal not written/idempotent.'}
    # Имитируется именно контракт PS5.1: один array object в pipeline.
    function ConvertFrom-Json {
        [CmdletBinding()]param([Parameter(ValueFromPipeline=$true)]$InputObject)
        process {
            $value=Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $InputObject
            Write-Output -NoEnumerate @($value)
        }
    }
    $second=[pscustomobject]@{Name='second.msi';SHA256=('b'*64);Bytes=200}
    $third=[pscustomobject]@{Name='third.msi';SHA256=('c'*64);Bytes=300}
    $action='Apply'
    foreach ($json in 'null','[]',($tool | ConvertTo-Json -Compress),
        (ConvertTo-Json -InputObject @($tool,$second) -Compress)) {
        [IO.File]::WriteAllText($path,$json)
        Save-ExamLabCachedDownloads @($tool,$second,$third)
        Save-ExamLabCachedDownloads @($tool,$second,$third)
        $reloaded=Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($path))
        if (@($reloaded).Count -ne 3 -or @($reloaded | Where-Object Name -ceq 'second.msi').Count -ne 1) {
            throw 'PS5.1 array pipeline semantics broke multi-record journal repeat.'
        }
    }
    [IO.File]::WriteAllText($path,'[{"Name":"foreign.msi"}]')
    $failed=$false
    try {Save-ExamLabCachedDownloads @($tool)} catch {$failed=$true}
    if (-not $failed -or [IO.File]::ReadAllText($path) -cne '[{"Name":"foreign.msi"}]') {
        throw 'Invalid existing record was silently overwritten.'
    }
    if (@(Get-ChildItem $reports -Filter '*.tmp').Count) {throw 'Atomic writer left temporary file.'}
    'PASS: generated Native writer; elevated Apply/Prefetch, non-admin Check; PS5.1 array-output semantics with null/empty/single/multiple and repeated journal.'
} finally {Remove-Item $temporary -Recurse -Force}
