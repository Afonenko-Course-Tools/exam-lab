# Уровень PPL и сведения об образах моделируются без обращения к процессам.
param([string]$Modules = "$PSScriptRoot/../../../windows/runtime/modules")
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$Modules/StrictPrograms.ps1"
. "$Modules/StrictGuest.ps1"
Initialize-StrictDefenderApi
$base = 'C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.10-0\'
$born = [datetime]::UtcNow.ToFileTimeUtc()
$name = 'DefenderSessionHelper.exe'
$row = @{Name=$name; SessionId=4; ProcessId=123; ParentProcessId=100; ExecutablePath=$null
         CreationDate=[datetime]::FromFileTimeUtc($born)}
$child = @{Level=3; Born=$born+5; Session=4; Path=$base+$name}
$parent = @{Level=3; Born=$born-100; Session=0; Path=$base+'MsMpEng.exe'}
$service = @{State='Running'; ProcessId=100}
$cert = @{Subject='CN=Microsoft Windows Publisher, O=Microsoft Corporation, C=US'}
$sig = @{Status='Valid'; SignerCertificate=$cert}
$version = @{OriginalFilename=$name}
$script:replace = $false
function Get-ExamLabControllerGuestBinding { @{GuestSid='sid'; SessionId=4} }
function Invoke-CimMethod { @{ReturnValue=0;Sid='sid'} }
function Get-CimInstance($ClassName,$Filter) {
    if ($ClassName -eq 'Win32_Service' -and $Filter -eq "Name='WinDefend'") { return $service }
    if ($ClassName -eq 'Win32_Process' -and $Filter -eq 'SessionId=4') { return [pscustomobject]$row }
    throw 'Неожиданный запрос CIM'
}
function Get-StrictDefenderImage($ProcessId) {
    if ($ProcessId -eq 100) { return $parent }
    if ($ProcessId -ne 123) { throw 'PID' }
    $script:reads++
    if ($script:replace -and $script:reads -gt 1) { return @{Born=$born+100} }
    $child
}
function Get-AuthenticodeSignature($LiteralPath) {
    if ($LiteralPath -eq $parent.Path) { return @{Status='Valid';SignerCertificate=@{Subject='CN=Microsoft Windows, O=Microsoft Corporation'}} }
    $sig
}
function Get-Item { @{VersionInfo=$version} }
function Assert-Decision([bool]$Expected) {
    $script:reads=0
    try { Assert-StrictRunningApps sid @('C:\Windows\explorer.exe') }
    catch {
        if ($Expected -or $_.Exception.Message -notlike '*вне списка*') { throw }
        return
    }
    if (!$Expected) { throw 'Допущен неподтверждённый процесс' }
}
function Reject-Change($Record,$Key,$Value) {
    $old=$Record[$Key]
    try { $Record[$Key]=$Value; Assert-Decision $false }
    finally { $Record[$Key]=$old }
}
Assert-Decision $true
Reject-Change $child Level 0
Reject-Change $parent Level 0
Reject-Change $child Session 2
Reject-Change $parent Session 4
Reject-Change $child Born ($born-1000)
Reject-Change $child Path ('C:\Temp\'+$name)
Reject-Change $child Path ($base.Replace('4.18','A.18')+$name)
Reject-Change $parent Path ($base.Replace('4.18','4.19')+'MsMpEng.exe')
Reject-Change $row ProcessId 321
Reject-Change $row ParentProcessId 432
Reject-Change $row ExecutablePath 'C:\Windows\explorer.exe'
Reject-Change $service State 'Stopped'
Reject-Change $cert Subject 'CN=Microsoft Windows, O=Other'
Reject-Change $cert Subject 'CN=Other, O=Microsoft Corporation'
Reject-Change $sig Status 'HashMismatch'
Reject-Change $version OriginalFilename 'unknown.exe'
$script:replace=$true
Assert-Decision $false
if ((Get-GuestAppDecision $child.Path @(Get-GuestExamExecutables)) -ne 'review') { throw 'Расширен список приложений' }
'PASS DefenderSessionHelper'
