# Переносимые проверки снятия нового network Apply; Windows не испытывается.

Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$path = Join-Path $PSScriptRoot '../../../windows/policies/network/ExamNetwork.psm1'
$ast = (Get-ExamLabTestAst ($path) ([ref]$null) ([ref]$null))
foreach ($fn in $ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]},$false)) {
    . ([scriptblock]::Create($fn.Extent.Text))
}
$modern=[pscustomobject]@{ControllerEndpoint=[pscustomobject]@{IP='10.135.250.231';Port=21650};WazuhEndpoint=[pscustomobject]@{IP='10.135.250.231';Port=1514}}
Test-ExamNetworkConfig $modern
Test-ExamNetworkConfig ([pscustomobject]@{ProxyEndpointIP='192.0.2.10';ProxyEndpointPort=3128;TechnicalAccess=@()})
$script:readCalls=0
function Read-NetView { $script:readCalls++; throw 'Windows API was touched' }
$lockPath=Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
$lock=[IO.File]::Open($lockPath,'CreateNew','ReadWrite','None')
try {
    $rejected=$false
    try { Invoke-ExamNetworkUnderLock -Action Apply -Config $modern -ConfigRevision ('a'*64) -OperationLock $lock } catch {
        if ($_.Exception.Message -notlike '*запрещены*') { throw }
        $rejected=$true
    }
    if (-not $rejected -or $script:readCalls) { throw 'New Apply reached Windows/state read.' }
} finally { $lock.Dispose(); Remove-Item -LiteralPath $lockPath }
$main=(Get-ExamLabTestAst ((Join-Path $PSScriptRoot '../../../windows/runtime/ExamLab.psm1')) ([ref]$null) ([ref]$null))
$probe=$main.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-ExamLabControllerPolicyProbe'},$true)
if ($probe.Extent.Text -match 'Invoke-ExamNetworkUnderLock -Action Apply' -or $probe.Extent.Text -notmatch 'net.SourceNormal') { throw 'Exam still requires new network restriction.' }
$loop=$main.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-ExamLabControllerLoop'},$true).Extent.Text
if ($loop.IndexOf('Invoke-ExamLabBootNormal $bootUtc') -gt $loop.IndexOf('Read-ControllerConfiguration') -or
    $loop.IndexOf('Invoke-ExamLabBootNormal $bootUtc') -gt $loop.IndexOf('New-ExamLabHttpClient')) { throw 'Controller init precedes boot normal.' }
'PASS: proxy optional, new network Apply rejects before Windows/state access, exam uses legacy cleanup, boot normal precedes controller config/HTTP.'
$loopAst=$main.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-ExamLabControllerLoop'},$true)
$retry=$loopAst.Find({param($n) $n -is [Management.Automation.Language.WhileStatementAst] -and $n.Extent.Text.Contains('Invoke-ExamLabBootNormal $bootUtc; break')},$true)
if (-not $retry) { throw 'Early local retry loop not found.' }
$script:normalCalls=0;$script:sleepCalls=0
function Invoke-ExamLabBootNormal($boot) { $script:normalCalls++; if ($script:normalCalls -eq 1) { throw 'local incomplete' } }
function Start-Sleep($Milliseconds) { if ($Milliseconds -ne 15000) { throw 'Wrong retry cadence' };$script:sleepCalls++ }
& ([scriptblock]::Create('param($bootUtc); '+$retry.Extent.Text)) '2026-12-09T12:00:00.000Z' -WarningAction SilentlyContinue
if ($script:normalCalls -ne 2 -or $script:sleepCalls -ne 1) { throw 'Boot normal retry was not independent of controller setup.' }
$publisher=[IO.File]::ReadAllText((Join-Path $PSScriptRoot '../../../vm/proxmox/publication/publish-http-bootstrap.sh'))
if ($publisher -match '/etc/nftables.conf|WINDOWS_CLIENT_NETWORKS|networks =|systemctl enable|reload-or-restart') { throw 'Artifact publication still changes server networking.' }
$bootstrap=[IO.File]::ReadAllText((Join-Path $PSScriptRoot '../../../vm/proxmox/exam-lab-bootstrap-http.nginx.conf.example'))
if ($bootstrap -notmatch 'geo \$realip_remote_addr' -or $bootstrap -notmatch '10\.0\.0\.0/8 1;' -or $bootstrap -notmatch 'location = /a \{\s+deny all;') { throw 'Static bootstrap admission/admin boundary changed.' }
'PASS: local normal failure retries before controller dependency; publisher only writes artifacts, fixed10/8 does not open administrative route.'
