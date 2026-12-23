# Модель топологии, профилей и каталогов. NTFS и AppLocker не применяются.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. "$PSScriptRoot/../../../windows/policies/files/GuestFileDeny.ps1"
. "$PSScriptRoot/../../../windows/applocker/StrictGuestApps.ps1"
. "$PSScriptRoot/../../../windows/runtime/modules/StrictPrograms.ps1"
. "$PSScriptRoot/../../../windows/policies/files/StrictGuestFiles.ps1"
. "$PSScriptRoot/../../../windows/runtime/modules/StrictGuest.ps1"

$system = [pscustomobject]@{DriveLetter='C:'; DeviceID='os'; FileSystem='NTFS'; BootVolume=$true}
$efi = [pscustomobject]@{DriveLetter=$null; DeviceID='efi'; FileSystem='FAT32'}
$id = '\\?\Volume{11cc56a2-5989-4043-a9b2-d59d0ee7198c}\'
$data = [pscustomobject]@{DriveLetter='E:'; DeviceID=$id; BootVolume=$false; SystemVolume=$false; FileSystem='NTFS'}
$osPart = [pscustomobject]@{AccessPaths=@('C:\')}
$part = [pscustomobject]@{
    AccessPaths=@($id,'E:\'); IsBoot=$false; IsSystem=$false; IsHidden=$false
    IsReadOnly=$false; IsOffline=$false; DiskNumber=0
}
$volumes = @($system,$efi,$data)
$bus = 'SATA'
$guestSid = 'S-1-5-21-1-2-3-1018'
$guest = [pscustomobject]@{Special=$false; SID=$guestSid; LocalPath='C:\Users\Guest'}
$admin = [pscustomobject]@{Special=$false; SID='S-1-5-21-1-2-3-500'; LocalPath='C:\Users\Admin'}
$profiles = @($guest,$admin)
function Get-CimInstance($ClassName,$Filter) {
    if ($ClassName -eq 'Win32_Volume' -and $Filter -eq 'DriveType=3') { $script:volumes }
    elseif ($ClassName -eq 'Win32_UserProfile') { $script:profiles }
    else { throw "Неожиданный запрос $ClassName" }
}
function Get-Partition($DriveLetter) {
    if (!$DriveLetter) { $osPart }
    if ($script:data -in $script:volumes) { $script:part }
}
function Get-Disk { [pscustomobject]@{BusType=$bus} }
function Get-Item { [pscustomobject]@{Attributes=16} }
function Get-StrictProgramRoots { 'C:\Program Files\Extra','C:\ProgramData\VMware' }
function Get-Acl($LiteralPath) {
    $acl=[pscustomobject]@{Path=$LiteralPath}
    $acl | Add-Member ScriptMethod GetAccessRules {
        [pscustomobject]@{
            AccessControlType='Allow'
            IdentityReference=[pscustomobject]@{Value='S-1-5-32-545'}
            FileSystemRights=if ($this.Path -like '*Readonly') {1} else {2}
        }
    }
    $acl
}
function Get-ChildItem($LiteralPath) {
    $names = switch ($LiteralPath) {
        'C:\' { 'Windows','Program Files','Users','pagefile.sys','LabFiles','help.txt' }
        'C:\ProgramData' { 'ExamLab','Microsoft','USOShared','VMware','Readonly','NewVendor','Microsoft DevDiv','JetBrains' }
        'C:\Users' { 'Admin','Default','Guest','Public','Old','Все пользователи','Default User' }
        'C:\Users\Public' { 'Documents','Downloads','Desktop','Videos','Music','Pictures','Shared','desktop.ini' }
        'C:\Users\Public\Desktop' { 'ExamLab - IDEA.lnk','ExamLab - Moodle.lnk','notes.txt','desktop.ini' }
        default { throw "Неожиданный путь $LiteralPath" }
    }
    foreach ($name in $names) {
        [pscustomobject]@{
            Name=$name; FullName=$LiteralPath.TrimEnd('\')+'\'+$name
            PSIsContainer=(!$name.Contains('.')); Attributes=if ($name -in $linkName,'Все пользователи','Default User') {1024} else {16}
            LinkType=if ($name -eq 'Default User') {'Junction'} else {'SymbolicLink'}
            LinkTarget=if ($name -eq 'Default User') {'C:\Users\Default'} else {$aliasTarget}
        }
    }
}
function Assert-Blocked([scriptblock]$Action,[string]$Reason) {
    try { $null=& $Action } catch { if ($_.Exception.Message -notmatch $Reason) { throw }; return }
    throw "Ожидался отказ: $Reason"
}

$oldDrive=$env:SystemDrive
$oldPublic=$env:PUBLIC
$oldData=$env:ProgramData
try {
    $env:SystemDrive='C:'
    $env:ProgramData='C:\ProgramData'
    $env:PUBLIC='C:\Users\Public'
    $aliasTarget='C:\ProgramData'
    $linkName=''
    $plan=Get-ExamLabGuestPolicyPlan $guestSid
    if ($plan.VolumeId -ne $id -or $plan.DataRoot -ne 'E:\' -or
        $plan.AllowedExe.Count -ne @(Get-GuestExamExecutables).Count) { throw 'Не распознаны том или приложения' }
    foreach ($item in 'Admin','Old','Public\Documents','Public\Downloads','Public\Shared','Public\Desktop\notes.txt') {
        if ("C:\Users\$item" -notin $plan.DeniedPaths) { throw "Нет защиты для $item" }
    }
    foreach ($path in 'C:\LabFiles','C:\help.txt','C:\Program Files\Extra') {
        if ($path -notin $plan.DeniedPaths) { throw "Нет защиты для $path" }
    }
    foreach ($path in 'C:\Windows','C:\Users\Guest','C:\Users\Public\Desktop','C:\Users\Public\Desktop\ExamLab - IDEA.lnk',
        'C:\Users\Public\Desktop\ExamLab - Moodle.lnk','C:\pagefile.sys') {
        if ($path -in $plan.DeniedPaths) { throw "Лишний запрет для $path" }
    }
    foreach ($name in 'NewVendor','VMware','Microsoft DevDiv','JetBrains') {
        if (@($plan.DeniedPaths -eq "C:\ProgramData\$name").Count -ne 1) { throw "Не выбран однократно $name" }
    }
    foreach ($name in 'Readonly','ExamLab','Microsoft','USOShared') {
        if ("C:\ProgramData\$name" -in $plan.DeniedPaths) { throw "Задета общая служба $name" }
    }
    if ($guest.LocalPath -notin (Get-ExamLabGuestPolicyPlan).DeniedPaths) { throw 'Исключён неподтверждённый Guest' }
    Assert-Blocked { Get-ExamLabGuestPolicyPlan 'unknown' } 'профили пользователей'
    $guest.LocalPath=$admin.LocalPath
    Assert-Blocked { Get-ExamLabGuestPolicyPlan } 'уникальный путь'
    $guest.LocalPath='C:\Users\Guest'
    $aliasTarget='C:\Untrusted'
    Assert-Blocked { Get-ExamLabGuestPolicyPlan } 'ссылка в каталоге профилей'
    $aliasTarget='C:\ProgramData'
    $linkName='Downloads'
    Assert-Blocked { Get-ExamLabGuestPolicyPlan } 'Ссылка'
    $linkName=''
    $bus='USB'
    Assert-Blocked { Get-ExamLabGuestPolicyPlan } 'тип диска'
    $bus='NVMe'
    $part.IsSystem=$true
    Assert-Blocked { Get-ExamLabGuestPolicyPlan } 'системная роль'
    $part.IsSystem=$false
    $data.FileSystem='exFAT'
    Assert-Blocked { Get-ExamLabGuestPolicyPlan } 'локальный NTFS'
    $data.FileSystem='NTFS'
    $osPart.AccessPaths+= 'C:\Mount\'
    Assert-Blocked { Get-ExamLabGuestPolicyPlan } 'точка подключения'
    $osPart.AccessPaths=@('C:\')
    $volumes+= [pscustomobject]@{DriveLetter='F:'}
    Assert-Blocked { Get-ExamLabGuestPolicyPlan } 'Несколько томов'
    $volumes=@($system,$efi)
    $plan=Get-ExamLabGuestPolicyPlan $guestSid
    if ($plan.VolumeId -or $plan.DataRoot -or $admin.LocalPath -notin $plan.DeniedPaths) { throw 'Системный том без диска данных' }
    'PASS: расчёт области без профиля места, защита общих данных и проверка топологии.'
} finally {
    $env:SystemDrive=$oldDrive
    $env:PUBLIC=$oldPublic
    $env:ProgramData=$oldData
}

& {
    $script:FileTraceLoaded=$true
    $script:FileTraceAuthorization='approved'
    $assignment=[pscustomobject]@{mode='exam';examId='file-trace-sample'}
    function Test-ExamLabFileTraceAuthorization { $approved }
    $approved=$false
    if (!(Test-StrictAssignment $assignment)) { throw 'Пропуск ограничений по имени' }
    $approved=$true
    if (Test-StrictAssignment $assignment) { throw 'Экран LTI затронул диагностическую трассировку' }
}

& {
    . "$PSScriptRoot/../../../windows/policies/files/StrictGuestFiles.ps1"
    $public='C:\Users\Public\Documents'
    $vendor='C:\ProgramData\NewVendor'
    $other='C:\Program Files\Other'
    $roots=@($public,$vendor,$other)
    $state=[pscustomobject]@{GuestSid=$guestSid;Entries=@($roots|ForEach-Object {[pscustomobject]@{Path=$_}})}
    function Get-StrictFileTree($Roots) { foreach ($root in $Roots) { $root; "$root\new.txt" } }
    function Get-Item($LiteralPath) { $LiteralPath }
    $actual=@(Get-StrictReadbackItems $roots $state $true)
    if ($actual.Count -ne 5 -or "$public\new.txt" -notin $actual -or "$vendor\new.txt" -notin $actual -or
        $other -notin $actual) { throw 'Пропущены новые файлы или прежняя запись журнала' }
}
'PASS: резервирование трассировки, повторный обход общих файлов.'
