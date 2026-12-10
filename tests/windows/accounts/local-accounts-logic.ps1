Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$helper = Join-Path $PSScriptRoot '../../../windows/accounts/ExamLab.LocalAccounts.ps1'
$maintenance = Join-Path $PSScriptRoot '../../../setup/maintenance/ExamLabMaintenance.Core.ps1'
$runner = Join-Path $PSScriptRoot '../../../setup/agents/wazuh/Install-ExamLabWazuh.ps1'
$probe = Join-Path ([IO.Path]::GetTempPath()) ('exam-lab-local-accounts-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($probe)
try {
    $null = New-ExamLabTestPackage $probe
    $helperSource = [IO.File]::ReadAllText((Join-Path $probe 'ExamLab.LocalAccounts.ps1')).Replace("`r`n", "`n")
    $helperHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($helperSource)))
    foreach ($name in 'ExamLab.psm1', 'ExamNetwork.psm1', 'ExamLab.Usb.psm1') {
        if (-not [IO.File]::ReadAllText((Join-Path $probe $name)).Contains("'$helperHash'")) {
            throw "Собранный SHA-256 помощника не совпадает в $name."
        }
    }
    $modulePath = Join-Path $probe 'ExamNetwork.psm1'
    [IO.File]::WriteAllText((Join-Path $probe 'ExamLab.LocalAccounts.ps1'), "throw 'Изменённый файл выполнился.'")
    $refused = $false
    try { Import-Module $modulePath -ErrorAction Stop } catch {
        if ($_.Exception.Message -notlike '*failed SHA-256 verification*') { throw }
        $refused = $true
    }
    if (-not $refused) { throw 'Изменённый файл прошёл проверку.' }
} finally {
    Remove-Item -LiteralPath $probe -Recurse -Force
}

$parser = [Management.Automation.Language.Parser]
$functionAst = [Management.Automation.Language.FunctionDefinitionAst]
$errors = $null
$helperAst = (Get-ExamLabTestAst $helper ([ref]$null) ([ref]$errors))
if ($errors.Count) { throw ($errors | Out-String) }
$binding = $helperAst.Find({
    param($node)
    $node -is [Management.Automation.Language.StringConstantExpressionAst] -and
        $node.StringConstantType -eq 'SingleQuotedHereString'
}, $true).Value
Add-Type -TypeDefinition ($binding.Replace('ExamLabLocalGroup', 'ExamLabLocalGroupCompileProbe')) -CompilerOptions '/langversion:5'

# Only the native call is simulated. The bootstrap ACL allowlist uses the real PowerShell functions.
Add-Type -TypeDefinition ([IO.File]::ReadAllText((Join-Path $PSScriptRoot '../../fixtures/native/ExamLabLocalGroup.cs')))
function Get-LocalGroupMember { throw 'Сбой при сравнении двух элементов массива.' }
. ([ScriptBlock]::Create((Read-ExamLabTestSource $helper)))
$core = Get-ExamLabTestAst $maintenance ([ref]$null) ([ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
$trustedFunction = $core.Find({
    param($node)
    $node -is $functionAst -and $node.Name -eq 'Get-ExamLabTrustedSids'
}, $true)
. ([ScriptBlock]::Create($trustedFunction.Extent.Text))
$script:examLabTrustedSids = $null
$expected = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-21-101-102-103-500', 'S-1-5-21-201-202-203-1001')
if (Compare-Object $expected @(Get-ExamLabTrustedSids)) { throw 'Список доверенных SID изменился.' }
if (Compare-Object $expected[2..3] @(Get-ExamLabAdministratorSids)) { throw 'В прямое членство попали лишние SID.' }

$script:examLabTrustedSids = $null
[ExamLabLocalGroup]::Fail = $true
$observed = $null
$refused = $false
try { $observed = Get-ExamLabTrustedSids } catch {
    if ($_.Exception.Message -notlike '*simulated SAM failure*') { throw }
    $refused = $true
}
if (-not $refused -or $null -ne $observed -or $null -ne $script:examLabTrustedSids) {
    throw 'Ошибка SAM оставила доступный частичный список SID.'
}
[ExamLabLocalGroup]::Fail = $false
if (Compare-Object $expected @(Get-ExamLabTrustedSids)) { throw 'Повтор после ошибки SAM не восстановил полный список.' }

$runnerAst = (Get-ExamLabTestAst $runner ([ref]$null) ([ref]$errors))
if ($errors.Count) { throw ($errors | Out-String) }
$renderRunner = $runnerAst.Find({
    param($node)
    $node -is $functionAst -and $node.Name -eq 'Get-InstalledRunnerBytes'
}, $true)
$sourceBytes = [IO.File]::ReadAllBytes($runner)
. ([ScriptBlock]::Create($renderRunner.Extent.Text))
$copiedBytes = Get-InstalledRunnerBytes $runner
if (-not [Linq.Enumerable]::SequenceEqual[byte]($sourceBytes, $copiedBytes)) {
    throw 'Runner Wazuh изменяется или склеивается при установке.'
}

'PASS: код привязки компилируется, SID сохраняются, ошибка SAM не кешируется, runner Wazuh не переписывает и не склеивает исходники. Windows API подменён.'
