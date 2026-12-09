$ErrorActionPreference = 'Stop'
Import-Module (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ExamLab\ExamLab.psm1') -Scope Local
$guest = Get-ExamLabControllerGuestBinding
if ($guest) {
    $guest | Select-Object @{n='Sid';e={$_.GuestSid}},SessionId,Revision,BootUtc,GuestSessionId | ConvertTo-Json -Compress
}
