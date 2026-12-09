# Переносимый контракт допуска: подменены только WTS-наблюдения, реальная Windows не испытывается.

Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference='Stop'
$path=Join-Path $PSScriptRoot '../../../windows/controller/ExamLab.Controller.psm1'
$ast=(Get-ExamLabTestAst ($path) ([ref]$null) ([ref]$null))
foreach($name in 'Get-ControllerExamAdmissionBlockReason','Test-ControllerNoInteractiveSessions') {
 $node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
 . ([ScriptBlock]::Create($node.Extent.Text))
}
$script:noGuest=$true
$script:noUsers=$false
function Test-ControllerNoGuestSession { $script:noGuest }
function Test-ControllerNoInteractiveSessions { $script:noUsers }
if((Get-ControllerExamAdmissionBlockReason) -cne 'ordinary-session-present'){throw 'Ordinary session was admitted'}
$script:noUsers=$null
if((Get-ControllerExamAdmissionBlockReason) -cne 'ordinary-session-present'){throw 'Unknown session state was admitted'}
$script:noGuest=$false
if((Get-ControllerExamAdmissionBlockReason) -cne 'guest-still-present'){throw 'Existing Guest reason changed'}
$script:noGuest=$true;$script:noUsers=$true
if($null -ne (Get-ControllerExamAdmissionBlockReason)){throw 'Signed-out PC was rejected'}
# Проверяем компиляцию общего WTS-кода, не вызывая native API на Linux.
Import-Module $path -Force
& (Get-Module ExamLab.Controller) { Initialize-ControllerConsoleApi }
'PASS: обычный/неизвестный интерактивный сеанс закрывает допуск; Guest сохраняет прежний отказ; WTS-код компилируется.'
