param([Parameter(Mandatory)][string]$LauncherPath)

$ErrorActionPreference = 'Stop'
$path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LauncherPath)
$source = [IO.File]::ReadAllText($path)
$launch = [regex]::Match($source, '(?m) -Command "([^"\r\n]+)"\r?$')
if (-not $launch.Success) { throw 'No PowerShell command found in the generated CMD.' }

$env:EXAMLAB_ACCESS_LAUNCHER = $path
$env:EXAMLAB_ACCESS_ACTION = 'syntax-probe'
$process = [Diagnostics.ProcessStartInfo]::new()
$process.FileName = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
$process.Arguments = '-NoLogo -NoProfile -Command "' + $launch.Groups[1].Value + '"'
$process.UseShellExecute = $false
$process.RedirectStandardError = $true
$child = [Diagnostics.Process]::Start($process)
try {
    $failure = $child.StandardError.ReadToEnd().Trim()
    $child.WaitForExit()
    if ($child.ExitCode -ne 1 -or $failure -cne 'ExamLab Diagnostics: Supported argument: disable') {
        throw "The generated launcher did not reach argument validation: $failure"
    }
} finally {
    $child.Dispose()
}

$parts = $source -split '(?m)^:(?:WinRMHelper|DiagnosticHelper)\r?$'
if ($parts.Count -ne 3) { throw 'The generated CMD is missing a helper.' }
foreach ($helper in $parts[1..2]) { $null = [scriptblock]::Create($helper) }
'PASS: the CMD launches the main block and both helpers parse separately.'
