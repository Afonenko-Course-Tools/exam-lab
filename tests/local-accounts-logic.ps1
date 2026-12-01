$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$helper = Join-Path $PSScriptRoot '../windows/ExamLab.LocalAccounts.ps1'
$maintenance = Join-Path $PSScriptRoot '../setup/ExamLabMaintenance.Core.ps1'
$runner = Join-Path $PSScriptRoot '../setup/Install-ExamLabWazuh.ps1'
$helperSource = [IO.File]::ReadAllText($helper).Replace("`r`n", "`n")
$helperHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($helperSource)))
foreach ($relative in '../windows/ExamLab.psm1', '../windows/ExamNetwork.psm1', '../windows/ExamLab.Usb.psm1',
    '../windows/alert/ExamLabAlert.ps1', '../setup/ExamLabMaintenance.ps1') {
    if (-not [IO.File]::ReadAllText((Join-Path $PSScriptRoot $relative)).Contains("'$helperHash'")) {
        throw "Закреплённый SHA-256 помощника не совпадает в $relative."
    }
}
$probe = Join-Path ([IO.Path]::GetTempPath()) ('exam-lab-local-accounts-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($probe)
try {
    $modulePath = Join-Path $probe 'ExamNetwork.psm1'
    [IO.File]::Copy((Join-Path $PSScriptRoot '../windows/ExamNetwork.psm1'), $modulePath)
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
$helperAst = $parser::ParseFile($helper, [ref]$null, [ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
$binding = $helperAst.Find({
    param($node)
    $node -is [Management.Automation.Language.StringConstantExpressionAst] -and
        $node.StringConstantType -eq 'SingleQuotedHereString'
}, $true).Value
Add-Type -TypeDefinition ($binding.Replace('ExamLabLocalGroup', 'ExamLabLocalGroupCompileProbe')) -CompilerOptions '/langversion:5'

# Only the native call is simulated. The bootstrap ACL allowlist uses the real PowerShell functions.
Add-Type -TypeDefinition @'
using System;
public static class ExamLabLocalGroup
{
    public static bool Fail;
    public static string[] GetAdministratorSids()
    {
        if (Fail) throw new InvalidOperationException("simulated SAM failure");
        return new[] { "S-1-5-21-101-102-103-500", "S-1-5-21-201-202-203-1001" };
    }
}
'@
function Get-LocalGroupMember { throw 'Сбой при сравнении двух элементов массива.' }
. $helper
$core = $parser::ParseFile($maintenance, [ref]$null, [ref]$errors)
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

$runnerAst = $parser::ParseFile($runner, [ref]$null, [ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
$renderRunner = $runnerAst.Find({
    param($node)
    $node -is $functionAst -and $node.Name -eq 'Get-InstalledRunnerBytes'
}, $true)
$installed = & {
    $localAccountsSource = [IO.File]::ReadAllText($helper)
    $utf8 = [Text.UTF8Encoding]::new($false)
    . ([ScriptBlock]::Create($renderRunner.Extent.Text))
    $utf8.GetString((Get-InstalledRunnerBytes $runner)).TrimStart([char]0xFEFF)
}
$installedAst = $parser::ParseInput($installed, [ref]$null, [ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
if ($installed -match 'BEGIN EXAMLAB LOCAL ACCOUNTS|ReadAllText\(\(Join-Path \$PSScriptRoot' -or
    -not $installedAst.Find({param($node) $node -is $functionAst -and $node.Name -eq 'Get-ExamLabAdministratorSids'}, $true)) {
    throw 'Установленный сценарий Wazuh зависит от исходного комплекта.'
}

'PASS: код привязки компилируется, SID сохраняются, ошибка SAM не кешируется, сценарий Wazuh самодостаточен. Windows API подменён.'
