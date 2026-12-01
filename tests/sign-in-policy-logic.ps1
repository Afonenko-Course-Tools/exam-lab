$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
. (Join-Path $PSScriptRoot '../setup/ExamLabSignInPolicy.ps1')

$registry = [pscustomobject]@{ Present=$false; Value=$null; Kind='DWord' }
$registry | Add-Member ScriptMethod GetValueNames { if ($this.Present) { 'DontDisplayLastUserName' } }
$registry | Add-Member ScriptMethod GetValue { $this.Value }
$registry | Add-Member ScriptMethod GetValueKind { $this.Kind }
$registry | Add-Member ScriptMethod Dispose {}
function Get-Item {
    [CmdletBinding()]param([string]$LiteralPath)
    if ($LiteralPath -cne 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System') { throw 'Unexpected registry path.' }
    $registry
}
if ((Get-ExamLabSignInPolicy).Status -ne 'NotConfigured') { throw 'Expected an absent policy.' }
$registry.Present = $true
$registry.Value = 1
if ((Get-ExamLabSignInPolicy).Status -ne 'Hidden') { throw 'Expected hidden sign-in tile.' }
$registry.Value = 0
if ((Get-ExamLabSignInPolicy).Status -ne 'Shown') { throw 'Expected the last-user tile to be enabled.' }
$registry.Kind = 'String'
if ((Get-ExamLabSignInPolicy).Status -ne 'Unexpected') { throw 'An unexpected type must require review.' }
$registry.Kind = 'DWord'

$installer = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '../setup/Install-FromHttps.ps1.in')) -creplace '@[A-Z0-9_]+@', '0'
$ast = [Management.Automation.Language.Parser]::ParseInput($installer, [ref]$null, [ref]$null)
$definition = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Set-PilotSignInPolicy'
}, $true)
. ([ScriptBlock]::Create($definition.Extent.Text))
function Assert-ExamLabProtectedPath($Path) {
    if ($Path -cne 'Invoke-MockLgpo') { throw 'Unexpected LGPO path.' }
}
function Get-AuthenticodeSignature($LiteralPath) {
    [pscustomobject]@{ Status='Valid'; SignerCertificate=[pscustomobject]@{ Subject='O=Microsoft Corporation' } }
}
function Add-ExamLabInstallResidual {}
function Save-InstallReport($Name, $Value) {
    if ($Name -ne 'sign-in-policy.json') { throw 'Unexpected report.' }
    $script:result = [pscustomobject]$Value
}
function Invoke-MockLgpo($Switch, $Template) {
    $script:invocations++
    $lines = [IO.File]::ReadAllLines($Template)
    if ($Switch -cne '/s' -or $lines.Count -ne 7 -or
        $lines[6] -cne 'MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\DontDisplayLastUserName=4,0') {
        throw 'Expected a security template with one targeted registry value.'
    }
    $registry.Value = 0
    $global:LASTEXITCODE = 0
}
$stage = Join-Path ([IO.Path]::GetTempPath()) ('exam-lab-sign-in-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($stage)
$diagnosticReport = $stage
$invocations = 0
$result = $null
try {
    $registry.Value = 1
    Set-PilotSignInPolicy 'Invoke-MockLgpo'
    if ($result.Status -ne 'Applied' -or $result.Before.Value -ne 1 -or $result.After.Value -ne 0 -or
        $invocations -ne 1 -or $result.ScreenProbed -or $result.GuestSignOutProbed) {
        throw 'An applied setting must be confirmed without claiming the screen or Guest were tested.'
    }
    Set-PilotSignInPolicy 'Invoke-MockLgpo'
    if ($result.Status -ne 'Unchanged' -or $invocations -ne 1) { throw 'The second Apply must not rewrite this policy.' }
    $registry.Value = 2
    Set-PilotSignInPolicy 'Invoke-MockLgpo'
    if ($result.Status -ne 'NeedsReview' -or $invocations -ne 1) { throw 'An unexpected policy must be left alone.' }
} finally {
    [IO.Directory]::Delete($stage, $true)
}
'PASS: shared readback, targeted security template and idempotent Apply (mock Windows commands).'
