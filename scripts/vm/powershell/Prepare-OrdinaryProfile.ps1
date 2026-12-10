$ErrorActionPreference='Stop'
if((Get-CimInstance Win32_ComputerSystem).Manufacturer -notmatch 'QEMU') {throw 'Only test QEMU VM.'}
$user=Get-LocalUser labstudent
$profile=Get-CimInstance Win32_UserProfile | Where-Object SID -eq $user.SID.Value
if(-not $profile) {
 Add-Type -TypeDefinition '__PROFILE_NATIVE__'
 $path=New-Object Text.StringBuilder 260
 $hr=[ExamLabUserProfile]::CreateProfile($user.SID.Value,'labstudent',$path,260)
 if($hr -ne 0) {throw "CreateProfile HRESULT $hr"}
 $profile=Get-CimInstance Win32_UserProfile | Where-Object SID -eq $user.SID.Value
}
$group=Get-LocalGroup -SID S-1-5-32-580
$member=[bool](Get-LocalGroupMember $group | Where-Object SID -eq $user.SID.Value)
[ordered]@{Profile=$profile.LocalPath.ToString();SID=$user.SID.Value;AlreadyMember=$member} | ConvertTo-Json -Compress
