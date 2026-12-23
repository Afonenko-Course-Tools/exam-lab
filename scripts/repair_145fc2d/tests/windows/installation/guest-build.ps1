$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$package=(Resolve-Path "$PSScriptRoot/../../..").Path
. "$package/setup/installer/modules/Verify.ps1"
$manifest=Get-Content -LiteralPath "$package/setup/guest-build.json" -Raw | ConvertFrom-Json -AsHashtable
if (!$manifest.Files.Contains('windows/policies/files/native/ExamLabFileIdentity.cs') -or
    !$manifest.Files.Contains('windows/ExamLab.LtiClient.ps1')) { throw 'Пропущен обязательный компонент' }
foreach ($pair in $manifest.Files.GetEnumerator()) {
    if ((Get-FileHash -LiteralPath (Join-Path $package $pair.Key)).Hash -cne $pair.Value) { throw $pair.Key }
}
# Отдельные миниатюрные пакет и установка для проверки отказов без изменения поставки.
$package=[IO.Directory]::CreateTempSubdirectory().FullName
try {
    $null=[IO.Directory]::CreateDirectory("$package/setup")
    $null=[IO.Directory]::CreateDirectory("$package/windows")
    $examLabCodePath=[IO.Directory]::CreateDirectory("$package/installed").FullName
    $release=$manifest.Release
    $file='windows/ExamLab.psm1'
    [IO.File]::WriteAllText("$package/$file",'function Assert-ExamLabRuntimeSourcesUnchanged {}')
    $module=Import-Module "$package/$file" -PassThru
    [IO.File]::Copy("$package/$file","$examLabCodePath/ExamLab.psm1")
    $plan=@{Release=$release;Files=@{$file=(Get-FileHash "$package/$file").Hash}}
    [IO.File]::WriteAllText("$package/setup/guest-build.json",($plan|ConvertTo-Json))
    function Get-ExamLabProtectedFileHash($Path,$Readable) { (Get-FileHash -LiteralPath $Path).Hash }
    $null=Assert-GuestBuild $module -Installed
    foreach ($changed in "$examLabCodePath/ExamLab.psm1","$package/$file") {
        [IO.File]::AppendAllText($changed,' ')
        try { $null=Assert-GuestBuild $module -Installed; throw 'Пропущено изменение кода' }
        catch { if (!$_.Exception.Data['GuestBlocked']) { throw } }
    }
} finally { [IO.Directory]::Delete($package,$true) }
'PASS Манифест ZIP, проверка модулей и отказ при расхождении хешей.'
