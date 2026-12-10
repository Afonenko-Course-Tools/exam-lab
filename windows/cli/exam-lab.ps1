#requires -Version 7.6
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('prepare','check','exam','normal','poll','file-trace')][string]$Action,
    [guid]$TraceRunId
)
$ErrorActionPreference='Stop'
$prepareTrace = {
    param([string]$Step)
    try {
        [Diagnostics.EventLog]::WriteEntry('ExamLab-Alert', "ExamLab prepare: $Step",
            [Diagnostics.EventLogEntryType]::Information, 6201)
    } catch { [Console]::Error.WriteLine("Prepare checkpoint unavailable: $Step") }
}
try {
    if ($Action -eq 'prepare') {
        try { Add-Type -AssemblyName System.Diagnostics.EventLog }
        catch {
            $prepareTrace = {}
            [Console]::Error.WriteLine("Prepare checkpoints are unavailable: $($_.Exception.Message)")
        }
        & $prepareTrace 'starting; importing ExamLab module'
    }
    Import-Module (Join-Path $PSScriptRoot '../runtime/ExamLab.psm1') -Force
    switch ($Action) {
        'poll' { Invoke-ExamLabControllerLoop }
        'file-trace' { Invoke-ExamLabFileTraceProbe $TraceRunId }
        'prepare' { Initialize-ExamLab -Trace $prepareTrace | ConvertTo-Json -Depth 6 }
        'check' { Get-ExamLabStatus | ConvertTo-Json -Depth 6 }
        'exam' { Set-ExamLabMode -Mode exam | ConvertTo-Json -Depth 6 }
        'normal' {
            $result = Set-ExamLabMode -Mode normal
            $result | ConvertTo-Json -Depth 7
            if ($result.Normal.Collection.Errors.Count) { exit 1 }
        }
    }
} catch {
    if ($Action -eq 'prepare') { & $prepareTrace "failed: $($_.Exception.Message)" }
    Write-Error $_ -ErrorAction Continue
    exit 1
}
