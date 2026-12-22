$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/../../../windows/policies/files/StrictGuestFiles.ps1"
Initialize-StrictFileIdentity
foreach ($tag in 0x80000023u,0x8000001bu) {
    if (![ExamLab.FileIdentity]::IsMetadataLeaf(0x420,$tag)) {throw 'Не распознан служебный файл.'}
    foreach ($attributes in 0x430,0x4000,0x20,0x10) {
        if ([ExamLab.FileIdentity]::IsMetadataLeaf($attributes,$tag)) {throw 'Пропущен каталог или отсутствует флаг перенаправления.'}
    }
}
foreach ($tag in 0u,0x80000024u,0xa0000003u,0xa000000cu,0x9000001au,0x80000008u) {
    if ([ExamLab.FileIdentity]::IsMetadataLeaf(0x420,$tag)) {throw 'Пропущена неизвестная точка или ссылка.'}
}
$script:sent=0
$timer=[pscustomobject]@{ElapsedMilliseconds=11999}
$timer|Add-Member ScriptMethod Restart { $this.ElapsedMilliseconds=0 }
$pulse=@{Action={$script:sent++}; Timer=$timer}
Update-StrictFileProgress $null
Update-StrictFileProgress $pulse
if($sent){throw 'Преждевременный повтор.'}
$timer.ElapsedMilliseconds=12000
Update-StrictFileProgress $pulse
Update-StrictFileProgress $pulse
if($sent -ne 1 -or $timer.ElapsedMilliseconds){throw 'Прерван учёт времени сигнала.'}
$pulse.Action={throw 'changed'}
$timer.ElapsedMilliseconds=12001
try {Update-StrictFileProgress $pulse; throw 'Пропущена смена сеанса.'} catch {if($_.Exception.Message -cne 'changed'){throw}}
'PASS Проверка типов служебных файлов и периодических отметок при обходе.'
