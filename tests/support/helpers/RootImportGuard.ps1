
param($Directory)
$ErrorActionPreference='Stop';Set-StrictMode -Version 2
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $Directory 'generated-entry.ps1'),[ref]$null,[ref]$errors)
if ($errors.Count) {throw ($errors | Out-String)}
$assignment=$ast.Find({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -ceq '$startCertificates'},$true)
$guard=$ast.Find({param($n) $n -is [Management.Automation.Language.IfStatementAst] -and $n.Extent.Text.Contains('$startCertificates.Value.Count')},$true)
if (-not $assignment -or -not $guard) {throw 'Generated installer root guard missing.'}
$assignment=[ScriptBlock]::Create($assignment.Extent.Text)
$guard=[ScriptBlock]::Create($guard.Extent.Text)
# Подменён только crypto pin decoder; security/Windows startup не выполняются.
function ConvertFrom-PinnedRoot($Bytes,$Pin) {[Security.Cryptography.X509Certificates.X509Certificate2]::new()}
$examLabStartCertificates=[Collections.Generic.List[Security.Cryptography.X509Certificates.X509Certificate2]]::new()
. (Join-Path $Directory 'loader.ps1')
. $assignment
. $guard
$examLabStartCertificates.Add([Security.Cryptography.X509Certificates.X509Certificate2]::new())
. $assignment
$failed=$false;try {. $guard} catch {$failed=$true}
if (-not $failed) {throw 'Old two-root entry was accepted.'}
$examLabStartCertificates.Clear()
. $assignment
$failed=$false;try {. $guard} catch {$failed=$true}
if (-not $failed) {throw 'Empty trust entry was accepted.'}
'PASS: generated one-controller-root entry accepted by real installer guard; zero/two roots rejected.'
