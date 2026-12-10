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

$matches = [regex]::Matches($source, '(?m)^rem EXAMLAB_BOOTSTRAP:([A-Za-z0-9+/=]+)\r?$')
if (-not $matches.Count) { throw 'The generated CMD is missing its bootstrap ZIP.' }
$bytes = [Convert]::FromBase64String((($matches | ForEach-Object {$_.Groups[1].Value}) -join ''))
$hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
if (-not $source.Contains("'$hash'")) { throw 'The generated archive SHA-256 does not match.' }
$stream = [IO.MemoryStream]::new($bytes)
$archive = [IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Read)
try {
    foreach ($entry in $archive.Entries) {
        $reader=[IO.StreamReader]::new($entry.Open())
        try { $null=[scriptblock]::Create($reader.ReadToEnd()) } finally {$reader.Dispose()}
    }
    if ($archive.Entries.Count -ne 3) {throw 'Expected three separate diagnostic scripts.'}
} finally {$archive.Dispose();$stream.Dispose()}
'PASS: CMD argument guard and SHA-256; three separate PowerShell scripts parse from ZIP.'
