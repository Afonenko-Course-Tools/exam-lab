# Исполняется настоящая ветка кэша из poll; Windows API подменён.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../windows/ExamLab.psm1'),[ref]$null,[ref]$null)
$branch=$ast.Find({param($n) $n -is [Management.Automation.Language.IfStatementAst] -and $n.Extent.Text.StartsWith('if ($adminLabel -and -not $adminLabelRead)')},$true)
if (-not $branch) { throw 'Admin label branch missing.' }
$cycle=[scriptblock]::Create($branch.Extent.Text)
$adminLabel=$true;$adminLabelRead=$false;$primaryAdministrator=$null;$script:calls=0
function Get-ExamLabPrimaryAdministratorName {
    $script:calls++
    switch ($script:calls) {
        1 { throw 'transient failure' }
        2 { return $null }
        3 { return '  ' }
        default { return 'Teacher' }
    }
}
. $cycle
if ($adminLabelRead) { throw 'Transient failure was cached.' }
. $cycle
if ($adminLabelRead) { throw 'Null was cached.' }
. $cycle
if ($adminLabelRead) { throw 'Whitespace was cached.' }
. $cycle
if (-not $adminLabelRead -or $primaryAdministrator -cne 'Teacher') { throw 'Successful name was not cached.' }
. $cycle
if ($script:calls -ne 4) { throw 'Cached successful name was queried again.' }
'PASS: ошибка/null/пустое имя повторяются в следующих циклах, успешное имя кэшируется.'
