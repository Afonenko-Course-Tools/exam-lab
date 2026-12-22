$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$setup=Join-Path $PSScriptRoot '../../../setup'
. (Join-Path $setup 'installer/modules/IdeaSide.ps1')
. (Join-Path $setup 'bootstrap/modules/Diagnostics.ps1')
foreach ($name in 'installer/Install-FromHttps.ps1.in','installer/modules/Verify.ps1','software/modules/Plan.ps1') {
    $errors=$null
    $null=[Management.Automation.Language.Parser]::ParseFile((Join-Path $setup $name),[ref]$null,[ref]$errors)
    if ($errors.Count) { throw $errors[0] }
}
$root=Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$programFiles=$root
$examLabReportsPath=Join-Path $root 'reports'
$examLabStatePath=$root
$examLabFinalReport=Join-Path $root 'final.json'
$examLabInstallChangesPath=Join-Path $root 'pending.json'
$diagnosticReport=$root
$community=Join-Path $root 'JetBrains/IntelliJ IDEA Community Edition 2025.2.6.4'
$iu=Join-Path $root 'JetBrains/IntelliJIdea2026.2'
$link=Join-Path $root 'side.lnk'
$report=Join-Path $root 'software.json'
function Assert-ExamLabProtectedPath($Path,[switch]$Readable) { if (-not (Test-Path -LiteralPath $Path)) {throw $Path} }
function New-SetupDirectory($p) { [void][IO.Directory]::CreateDirectory($p) }
function Write-ExamLabMaintenanceJson($p,$v) { $v|ConvertTo-Json -Depth 9|Set-Content -LiteralPath $p }
function Save-InstallReport($n,$v) {Write-ExamLabMaintenanceJson (Join-Path $root $n) $v}
function Get-AuthenticodeSignature($LiteralPath) { @{Status='Valid';SignerCertificate=@{Subject='JetBrains'}} }
function Get-ExamLabSideIdea {
    if (Test-Path $iu) { [pscustomobject]@{Root=$iu; Keys=@('a','b'); Links=@($link)} }
}
function Invoke-SideIdeaRegistry($Arguments) {
    if ($Arguments[0] -eq 'delete' -and $Arguments[1] -eq 'HKLM\b' -and $script:fail) {throw 'registry failure'}
    if ($Arguments[0] -eq 'import') { $script:restored++ }
}
function Read-ExamLabProtectedJson($p) { Get-Content -LiteralPath $p -Raw|ConvertFrom-Json }
try {
    New-SetupDirectory $examLabReportsPath
    New-SetupDirectory $iu
    New-SetupDirectory (Join-Path $community 'bin')
    $exe=Join-Path $community 'bin/idea64.exe'
    'keep'|Set-Content $exe
    'side'|Set-Content $link
    $side=Get-ExamLabSideIdea
    $script:fail=$true
    $script:restored=0
    $sw=@{SoftwareReady=$false; After=@{IDEA=@{Selected=@{Path=$community; ProductCode='IC'; Version='2025.2.6.4'}}}}
    Write-ExamLabMaintenanceJson $report $sw
    try {Remove-ExamLabSideIdea $side $report;throw 'unexpected'} catch {if ("$_" -notlike '*Community*') {throw}}
    $sw.SoftwareReady=$true
    Write-ExamLabMaintenanceJson $report $sw
    try {Remove-ExamLabSideIdea $side $report; throw 'unexpected'} catch {if ("$_" -notlike '*registry failure*') {throw}}
    if (-not (Test-Path $iu) -or -not (Test-Path $link) -or $restored -ne 1) {throw 'rollback'}
    $script:fail=$false
    Remove-ExamLabSideIdea $side $report
    Remove-ExamLabSideIdea $null $report
    if ((Test-Path $iu) -or (Test-Path $link) -or (Get-Content $exe) -ne 'keep') {throw 'side removal'}
    $plan=[pscustomobject]@{Checks=@([pscustomobject]@{Status='Repair';Resource='Alert'})}
    $owner=[pscustomobject]@{Version='new';Removing=$false;Disabled=$false;RebootBootUtc=$null}
    $Clean=$false
    Write-ExamLabMaintenanceJson $examLabFinalReport @{version='new'}
    if (Test-ExamLabReusableInstallation $plan $owner) {throw 'Alert repair skipped'}
    $plan.Checks[0].Status='Ready'
    'pending'|Set-Content $examLabInstallChangesPath
    if (Test-ExamLabReusableInstallation $plan $owner) {throw 'journal ignored'}
    $message='Verify the event source and alert configuration after interruption.'
    Save-InstallReport 'previous-attempt-recovery.json' @(@{Kind='Residual';Target='ExamLab alert';Status='ReviewRequired';Reason=$message},@{Kind='Residual';Target='Wazuh agent';Status='ReviewRequired';Reason='check Wazuh'})
    $r=$null
    if (@(Get-ExamLabApplyIssues $root 0 ([ref]$r)).Count -ne 2) {throw 'lost warning'}
    Save-InstallReport 'install-completed.json' @{Action='Apply';AlertVerified=$true}
    $issues=@(Get-ExamLabApplyIssues $root 0 ([ref]$r))
    if ($issues.Count -ne 1 -or $issues[0] -notlike '*Wazuh*') {throw 'alert confirmation'}
    # Исполняем саму ветку быстрого Apply с файловой блокировкой и подменой операций Windows.
    $source=[IO.File]::ReadAllText((Join-Path $setup 'installer/Install-FromHttps.ps1.in'))
    $a=$source.IndexOf('        if ($Action -eq ''Apply'' -and $reuse) {')
    $b=$source.IndexOf('        New-SetupDirectory $stage',$a)
    if ($a -lt 0 -or $b -le $a) {throw 'Нет ветки повторной установки.'}
    $apply=[scriptblock]::Create($source.Substring($a,$b-$a))
    function Assert-ExamLabInactive { if ($script:busy) {throw 'busy'} }
    function Confirm-ExamLabAlert {}
    function Test-ExamLabReusableInstallation { $true }
    function Invoke-ExamLabSideCleanup { $script:removed++ }
    function Start-ExamLabInstallChanges { $script:journal++ }
    function Publish-ExamLabInstallation($state,$version) { $state.Version=$version }
    function Complete-ExamLabInstallChanges { $script:journal-- }
    $script:removed=0
    $script:journal=0
    $ownership=$owner
    $release='current'
    $reuse=$true
    $Action='Apply'
    $code=1
    $WorkerResult=[ref]$code
    [IO.File]::WriteAllText((Join-Path $root 'operation.lock'),'')
    $script:busy=$true
    try { & $apply; throw 'expected guard' } catch { if ("$_" -ne 'busy') {throw} }
    if ($removed -or $code -ne 1) {throw 'busy operation'}
    $script:busy=$false
    & $apply
    & $apply
    if ($removed -ne 2 -or $journal -or $code -ne 0 -or $ownership.Version -ne $release -or
        -not (Read-ExamLabProtectedJson (Join-Path $root 'install-completed.json')).Preserved) {throw 'repeat Apply'}
    'PASS Повторный Apply, удаление iDeb, сохранение Community, откат и подтверждение Alert (системные API заменены).'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
