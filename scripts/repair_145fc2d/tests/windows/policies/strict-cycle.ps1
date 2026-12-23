$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/../../../windows/policies/files/StrictGuestFiles.ps1"

# Подменены только операции над виртуальным деревом. Расчёт, порядок записи,
# проверка журнала, повтор чтения, диагностика и откат из поставки.
$temp=[IO.Directory]::CreateTempSubdirectory().FullName
$journal=Join-Path $temp 'strict-files.json'
$child=Join-Path $temp 'document'
function Assert-SafePath {}
function Test-ExistingFile($Path) { [IO.File]::Exists($Path) }
function Get-StrictFileRoots { $temp }
function Get-ExamLabGuestPolicyPlan { @{VolumeId=''; DeniedPaths=@($temp)} }
function Get-StrictFileTree($Roots,$GuestSid,$Verify,$Pulse) {
    if ($Verify) { $script:reads++ } else { $script:scans++ }
    foreach ($row in $temp,$child) {
        $Pulse.Done++
        [pscustomobject]@{FullName=$row}
    }
}
function Get-StrictFileIdentity($Path) { if ($Path -ceq $child) { '2' } else { '1' } }
function Read-StrictTreeAcl($Item) { $Item.FullName }
function Get-Acl($LiteralPath) { $LiteralPath }
function Get-StrictFileCoverage($Acl) {
    $count=[int]$script:denied.Contains($Acl)
    @{ExplicitDeny=$count;Boundary=$true;Covered=($count -and ($Acl -ne $child -or $script:reads -gt $failures))}
}
function Get-StrictAclSummary($Acl) { @{Hash='sample'} }
function Get-ExamLabGuestFileDenyRule { 'rule' }
function Find-ExamLabExactGuestFileDeny { 'exact' }
function Add-ExamLabGuestFileDeny($Path) {
    if (!(Test-ExistingFile $journal)) { throw 'Запись до журнала' }
    $script:denied.Add($Path)
}
function Remove-ExamLabGuestFileDeny($Path) { $script:denied.Remove($Path) }
function Write-ControllerJson($Path,$Value) { [IO.File]::WriteAllText($Path,($Value|ConvertTo-Json -Depth 8)) }
function Read-StrictFileState($StatePath) {
    if (Test-ExistingFile $StatePath) { [IO.File]::ReadAllText($StatePath) | ConvertFrom-Json }
}
try {
    $script:denied=[Collections.Generic.List[string]]::new()
    $script:scans=$script:reads=0
    $preview=Get-StrictFilePlan '' @($temp) (New-StrictFilePulse) -Preview
    if ($preview.Targets.Count -ne 2 -or (Test-ExistingFile $journal)) { throw 'Побочная запись при Check' }
    foreach ($failures in 0,1,2) {
        $script:scans=$script:reads=0
        $events=[Collections.Generic.List[string]]::new()
        try {
            Enable-StrictGuestFiles 'guest' '' @($temp) $journal { $true } 'session' {
                param($counters)
                $events.Add($counters.stage)
            }
            if ($failures -eq 2) { throw 'Допуск при ошибке' }
            if ($script:denied.Count -ne 2) { throw 'Отсутствует запрет' }
            Disable-StrictGuestFiles $journal
        } catch { if ($failures -ne 2 -or $_.Exception.Message -notlike '*дважды*') { throw } }
        if ($script:scans -ne 1 -or $script:reads -ne [Math]::Min(2,1+$failures) -or
            $script:denied.Count -or (Test-ExistingFile $journal)) { throw 'Нарушена последовательность' }
        $expected=@('scan,apply,verify','scan,apply,verify,retry','scan,apply,verify,retry,rollback')
        if (($events -join ',') -cne $expected[$failures]) { throw "Неверные этапы $events" }
        if ($failures) {
            $saved=[IO.File]::ReadAllText("$temp/strict-mismatch.json") | ConvertFrom-Json
            if ($saved.Verified -ne ($failures -eq 1) -or $saved.Failures.Count -ne $failures -or
                $saved.Failures[0].Path -ne $child -or !$saved.Failures[0].Target.Journaled -or
                !$saved.Failures[0].Target.Written -or !$saved.Failures[0].Actual) { throw 'Нет снимка расхождения' }
        }
    }
} finally { [IO.Directory]::Delete($temp,$true) }
'PASS Общий расчёт, один цикл, повтор чтения, диагностика до отката и очистка.'
