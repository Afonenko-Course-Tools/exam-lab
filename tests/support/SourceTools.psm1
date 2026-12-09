# Только статическая композиция исходников для тестов; Windows-код не выполняется.
function Read-ExamLabTestSource {
    param([string]$Path, [string[]]$Parents = @())
    $fullPath = [IO.Path]::GetFullPath($Path)
    if ($fullPath -in $Parents) { throw "Цикл подключений исходников: $fullPath" }
    $text = [IO.File]::ReadAllText($fullPath)
    $directory = [IO.Path]::GetDirectoryName($fullPath)
    $prefix = [regex]::Escape('([IO.File]::ReadAllText((Join-Path $PSScriptRoot ''')
    $suffix = [regex]::Escape(''')))')
    $pattern = $prefix + '(?<name>[A-Za-z0-9._/-]+\.(?:cs|ps1\.in|cmd\.in))' + $suffix
    $matches = [regex]::Matches($text, $pattern)
    for ($i = $matches.Count - 1; $i -ge 0; $i--) {
        $match = $matches[$i]
        $child = Join-Path $directory $match.Groups['name'].Value
        $content = [IO.File]::ReadAllText($child).Replace("`r`n", "`n").TrimEnd("`n")
        if ($content -cmatch '(?m)^''@') { throw "Терминатор here-string в исходнике: $child" }
        $literal = "@'`n" + $content + "`n'@"
        $text = $text.Substring(0, $match.Index) + $literal + $text.Substring($match.Index + $match.Length)
    }
    $prefix = [regex]::Escape('. (Join-Path $PSScriptRoot ''')
    $suffix = [regex]::Escape(''')')
    $pattern = '(?m)^[\t ]*' + $prefix + '(?<name>(?:[A-Za-z0-9._/-]*/)?modules/[A-Za-z0-9._/-]+\.ps1)' + $suffix + '[\t ]*\r?$'
    $matches = [regex]::Matches($text, $pattern)
    for ($i = $matches.Count - 1; $i -ge 0; $i--) {
        $match = $matches[$i]
        $child = Join-Path $directory $match.Groups['name'].Value
        $expanded = Read-ExamLabTestSource $child (@($Parents) + $fullPath)
        $text = $text.Substring(0, $match.Index) + $expanded + $text.Substring($match.Index + $match.Length)
    }
    # Адреса самостоятельных модулей в собранном тестовом комплекте.
    $reference = [regex]::Escape('(Join-Path $PSScriptRoot ''') + '(?<name>[A-Za-z0-9._/-]+\.psm1)' + [regex]::Escape(''')')
    $targets = @{
        'windows/controller/ExamLab.Controller.psm1' = 'ExamLab.Controller.psm1'
        'windows/runtime/ExamLab.psm1' = 'ExamLab.psm1'
        'windows/policies/network/ExamNetwork.psm1' = 'ExamNetwork.psm1'
        'windows/policies/usb/ExamLab.Usb.psm1' = 'ExamLab.Usb.psm1'
    }
    $repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
    $matches = [regex]::Matches($text, $reference)
    for ($i = $matches.Count - 1; $i -ge 0; $i--) {
        $match = $matches[$i]
        $target = [IO.Path]::GetFullPath((Join-Path $directory $match.Groups['name'].Value))
        $relative = [IO.Path]::GetRelativePath($repo, $target).Replace('\', '/')
        if (-not $targets.ContainsKey($relative)) { continue }
        $replacement = '(Join-Path $PSScriptRoot ''' + $targets[$relative] + ''')'
        $text = $text.Substring(0, $match.Index) + $replacement + $text.Substring($match.Index + $match.Length)
    }
    $text
}

function Get-ExamLabTestAst {
    param([string]$Path, [ref]$Tokens, [ref]$Errors)
    [Management.Automation.Language.Parser]::ParseInput((Read-ExamLabTestSource $Path), $Tokens, $Errors)
}

Export-ModuleMember -Function Read-ExamLabTestSource,Get-ExamLabTestAst

# Минимальный собранный комплект для переносимых тестов Import-Module.
# Проверяется настоящий код, а не изменённая для теста реализация модуля.
function New-ExamLabTestPackage {
    param([string]$Directory)
    & python3 (Join-Path $PSScriptRoot 'helpers/build_source_package.py') $Directory
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось подготовить модульный тестовый комплект.' }
    $Directory
}

Export-ModuleMember -Function Read-ExamLabTestSource,Get-ExamLabTestAst,New-ExamLabTestPackage
