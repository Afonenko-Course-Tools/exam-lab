Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
. ([ScriptBlock]::Create((Read-ExamLabTestSource (Join-Path $PSScriptRoot '../../../setup/shared/ExamLabSignInPolicy.ps1'))))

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

$installer = (Read-ExamLabTestSource (Join-Path $PSScriptRoot '../../../setup/installer/Install-FromHttps.ps1.in')) -creplace '@[A-Z0-9_]+@', '0'
$ast = [Management.Automation.Language.Parser]::ParseInput($installer, [ref]$null, [ref]$null)
foreach ($functionName in 'Get-PilotSignInPolicySource', 'Set-PilotSignInPolicy') {
    $definition = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $functionName
    }, $true)
    . ([ScriptBlock]::Create($definition.Extent.Text))
}
function Assert-ExamLabProtectedPath($Path) {
    if ($Path -cne 'Invoke-MockLgpo' -and $Path -cne $machinePolicy) { throw 'Unexpected LGPO path.' }
}
function Get-AuthenticodeSignature($LiteralPath) {
    [pscustomobject]@{ Status='Valid'; SignerCertificate=[pscustomobject]@{ Subject='O=Microsoft Corporation' } }
}
$script:capturedSettings = @()
function Save-ExamLabSettingChange($Id,$Before,$Applied) {
    if ($Id -cnotin 'SignIn.LocalPolicy','SignIn.DontDisplayLastUserName' -or $Applied.Value -ne 0 -or -not $Applied.Present) { throw 'Unexpected sign-in capture.' }
    $script:capturedSettings += [pscustomobject]@{Id=$Id;Before=$Before;Applied=$Applied}
}
function Add-ExamLabInstallResidual {}
function Save-InstallReport($Name, $Value) {
    if ($Name -ne 'sign-in-policy.json') { throw 'Unexpected report.' }
    $script:result = [pscustomobject]$Value
}
function Invoke-MockLgpo($Switch, $Template) {
    $global:LASTEXITCODE = 0
    if ($Switch -ceq '/parse') {
        if ($Template -cne '/q' -or $args.Count -ne 2 -or $args[0] -cne '/m' -or $args[1] -cne $machinePolicy) {
            throw 'Expected to parse the local machine registry policy.'
        }
        'User', $policyKey, 'dontdisplaylastusername', 'DWORD:1', ''
        'Computer', $policyKey, 'OtherSetting', 'DWORD:1', ''
        if ($localPolicyValue) { 'Computer', $policyKey.ToLowerInvariant(), 'dontdisplaylastusername', $localPolicyValue }
        return
    }
    $script:invocations++
    $lines = [IO.File]::ReadAllLines($Template)
    $expected = 'Computer', $policyKey, 'DontDisplayLastUserName', 'DWORD:0'
    if ($Switch -cne '/t' -or ($lines -join '|') -cne ($expected -join '|')) {
        throw 'Expected one local machine setting in the LGPO text.'
    }
    $script:localPolicyValue = 'DWORD:0'
    if ($writeEffective) { $registry.Value = 0 }
}
function Invoke-MockGpupdate($Target, $Wait) {
    if ($Target -cne '/target:computer' -or $Wait -cne '/wait:30') { throw 'Expected a bounded computer policy refresh.' }
    $script:refreshes++
    $global:LASTEXITCODE = $refreshExit
    if ($refreshApplies) { $registry.Value = 0 }
}
$stage = Join-Path ([IO.Path]::GetTempPath()) ('exam-lab-sign-in-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($stage)
$diagnosticReport = $stage
$machinePolicy = Join-Path $stage 'Registry.pol'
[IO.File]::WriteAllText($machinePolicy, '')
$policyKey = 'Software\Microsoft\Windows\CurrentVersion\Policies\System'
$localPolicyValue = 'DWORD:1'
$writeEffective = $true
$invocations = 0
$refreshes = 0
$refreshApplies = $true
$refreshExit = 0
$result = $null
$policyArguments = @('Invoke-MockLgpo', $machinePolicy, 'Invoke-MockGpupdate')
try {
    $registry.Value = 1
    Set-PilotSignInPolicy @policyArguments
    if ($result.Status -ne 'Applied' -or $result.Before.Value -ne 1 -or $result.After.Value -ne 0 -or
        $result.LocalSourceBefore -ne 'Hidden' -or $result.LocalSourceAfter -ne 'Shown' -or
        $invocations -ne 1 -or $result.ScreenProbed -or $result.GuestSignOutProbed) {
        throw 'An applied setting must be confirmed in the machine source and effective registry.'
    }
    Set-PilotSignInPolicy @policyArguments
    if ($result.Status -ne 'Unchanged' -or $invocations -ne 1) { throw 'The second Apply must not rewrite this policy.' }
    $registry.Value = 1
    $refreshApplies = $false
    Set-PilotSignInPolicy @policyArguments
    if ($result.Status -ne 'NeedsReview' -or $invocations -ne 1 -or $result.LocalSourceBefore -ne 'Shown' -or
        $refreshes -ne 1) {
        throw 'A conflicting effective policy must not trigger an overwrite.'
    }
    $localPolicyValue = $null
    Set-PilotSignInPolicy @policyArguments
    if ($result.Status -ne 'NeedsReview' -or $invocations -ne 1 -or $result.LocalSourceBefore -ne 'NotConfigured' -or
        $refreshes -ne 1) {
        throw 'A hidden effective policy without a matching source must not trigger an overwrite.'
    }
    $registry.Value = 2
    Set-PilotSignInPolicy @policyArguments
    if ($result.Status -ne 'NeedsReview' -or $invocations -ne 1) { throw 'An unexpected policy must be left alone.' }
    $registry.Value = 0
    $localPolicyValue = 'DWORD:1'
    Set-PilotSignInPolicy @policyArguments
    if ($result.Status -ne 'Applied' -or $invocations -ne 2 -or $result.LocalSourceAfter -ne 'Shown' -or $refreshes -ne 1) {
        throw 'A legacy effective zero must not mask a persistent machine policy that would restore one.'
    }
    $registry.Value = 1
    $localPolicyValue = 'DWORD:1'
    $writeEffective = $false
    $refreshApplies = $true
    Set-PilotSignInPolicy @policyArguments
    if ($result.Status -ne 'Applied' -or $invocations -ne 3 -or $result.After.Value -ne 0 -or $refreshes -ne 2) {
        throw 'A delayed effective setting must be confirmed after a bounded computer policy refresh.'
    }
    $registry.Value = 1
    $localPolicyValue = 'DWORD:1'
    $refreshApplies = $false
    $refreshExit = 1
    Set-PilotSignInPolicy @policyArguments
    if ($result.Status -ne 'NeedsReview' -or $invocations -ne 4 -or $result.LocalSourceAfter -ne 'Shown' -or
        $refreshes -ne 3 -or $result.Error -notlike '*exit code 1*') {
        throw 'The installer must not report success until Windows applies the policy.'
    }
    $refreshExit = 0
    $refreshApplies = $true
    Set-PilotSignInPolicy @policyArguments
    if ($result.Status -ne 'Applied' -or $invocations -ne 4 -or $refreshes -ne 4 -or $result.Before.Value -ne 1 -or
        $result.After.Value -ne 0 -or $result.LocalSourceBefore -ne 'Shown') {
        throw 'Retry must refresh the existing local policy without writing it again.'
    }
} finally {
    [IO.Directory]::Delete($stage, $true)
}
'PASS: targeted machine policy, source and effective readback, and idempotent Apply (mock Windows commands).'

if (@($script:capturedSettings | Where-Object Id -ceq 'SignIn.LocalPolicy').Count -eq 0 -or @($script:capturedSettings | Where-Object Id -ceq 'SignIn.DontDisplayLastUserName').Count -eq 0) { throw 'Sign-in writes were not captured.' }
