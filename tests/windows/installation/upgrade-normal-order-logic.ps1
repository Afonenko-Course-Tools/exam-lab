# Старые installed scripts/config должны снять own legacy rules до замены pc.json.

Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference='Stop';Set-StrictMode -Version 2
$root=(Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$ast=(Get-ExamLabTestAst ((Join-Path $root 'setup/maintenance/ExamLabMaintenance.Core.ps1')) ([ref]$null) ([ref]$null))
$definition=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-ExamLabUpgradeNormal'},$true)
. ([ScriptBlock]::Create($definition.Extent.Text))
$examLabStatePath=Join-Path ([IO.Path]::GetTempPath()) ('exam-lab-upgrade-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($examLabStatePath)
$script:steps=[Collections.Generic.List[string]]::new();$script:conflict=$false;$script:hasNormal=$true
$examLabInstallChangesPath=Join-Path $examLabStatePath 'installation-pending.json'
function Assert-ExamLabProtectedPath {}
function Get-ExamLabTaskCheck {[pscustomobject]@{Exists=$script:hasNormal}}
function Assert-ExamLabTaskCheck {$script:steps.Add('proof')}
function Suspend-ExamLabPolling([switch]$ForLocalNormal) {
    if (-not $ForLocalNormal) {throw 'Upgrade attempted inactive-only polling stop.'}
    $script:steps.Add('stop-poll')
}
function Invoke-ExamLabSystemTask {
    if ([IO.File]::ReadAllText((Join-Path $examLabStatePath 'pc.json')) -cne 'old-config') {throw 'Configuration replaced before old normal.'}
    $script:steps.Add('old-normal')
    [pscustomobject]@{OwnSourceNormal=(-not $script:conflict);Conflicts=@();Normal=[pscustomobject]@{SourceCleanupCompleted=$true;AutoLogon='Restored';Collection=[pscustomobject]@{Errors=@()}}}
}
function Assert-ExamLabInactive {$script:steps.Add('inactive')}
try {
    [IO.File]::WriteAllText((Join-Path $examLabStatePath 'pc.json'),'old-config')
    Invoke-ExamLabUpgradeNormal
    if (($script:steps -join ',') -cne 'proof,stop-poll,old-normal,inactive') {throw 'Poll stop/old normal ordering changed.'}
    $script:steps.Clear();$script:conflict=$true;$failed=$false
    try {Invoke-ExamLabUpgradeNormal} catch {$failed=$true}
    if (-not $failed -or ($script:steps -join ',') -cne 'proof,stop-poll,old-normal' -or
        [IO.File]::ReadAllText((Join-Path $examLabStatePath 'pc.json')) -cne 'old-config') {throw 'Conflict did not preserve old configuration.'}
    $script:steps.Clear();$script:hasNormal=$false
    [IO.File]::WriteAllText($examLabInstallChangesPath,'pending journal fixture')
    Invoke-ExamLabUpgradeNormal
    if (($script:steps -join ',') -cne 'inactive') {throw 'Interrupted pre-task setup did not defer to journal recovery.'}
    Remove-Item $examLabInstallChangesPath
    $failed=$false
    try {Invoke-ExamLabUpgradeNormal} catch {$failed=$true}
    if (-not $failed) {throw 'Unjournaled old config without owned normal was accepted.'}
    $source=[IO.File]::ReadAllText((Join-Path $root 'setup/installer/Install-FromHttps.ps1.in'))
    if ($source.IndexOf('Invoke-ExamLabUpgradeNormal',[StringComparison]::Ordinal) -gt
        $source.IndexOf("Invoke-Setup 'Install-LocalPilot.ps1'",[StringComparison]::Ordinal)) {throw 'Upgrade normal occurs after configuration writer.'}
    'PASS: polling stopped before old-code normal; conflict preserves old config and stops upgrade.'
} finally {Remove-Item $examLabStatePath -Recurse -Force}
