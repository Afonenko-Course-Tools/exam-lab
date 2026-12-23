param($Root="$PSScriptRoot/../../..", $Jdk, $OutputDirectory)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$ast=[Management.Automation.Language.Parser]::ParseFile("$Root/setup/Install-ExamLabIdea.ps1",[ref]$null,[ref]$null)
$init=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Initialize-ExamLabIdeaSdk'},$true)
. ([scriptblock]::Create($init.Extent.Text))
. "$Root/setup/software/modules/Inventory.ps1"
function Test-TrustedExecutable { $true }
function Invoke-Native($Path,$Arguments) {
    if ($script:Jdk) {
        $tool=if ($IsWindows) { $Path } else { $Path.Replace('jimage.exe','jimage') }
        $lines=& $tool @Arguments
        return @{ExitCode=$LASTEXITCODE;Output=$lines -join "`n"}
    }
    @{ExitCode=0;Output=$script:image}
}
$temp=[IO.Directory]::CreateTempSubdirectory().FullName
try {
    $fixture=$Jdk
    if (!$fixture) {
        $fixture=Join-Path $temp 'JDK & тест'
        $null=[IO.Directory]::CreateDirectory("$fixture/lib")
        [IO.File]::WriteAllText("$fixture/release",'JAVA_VERSION="25.0.5"'+"`r`n"+'MODULES="java.base jdk.compiler"')
        foreach ($name in 'modules','jrt-fs.jar') { [IO.File]::WriteAllText("$fixture/lib/$name",'fixture') }
        $zip=[IO.Compression.ZipFile]::Open("$fixture/lib/src.zip",'Create')
        try { foreach ($name in 'String','IO') { $null=$zip.CreateEntry("java.base/java/lang/$name.java") } }
        finally { $zip.Dispose() }
        $script:image="Module: java.base`n    java/lang/String.class"
        try { Assert-ExamLabJavaBase $fixture; throw 'Пропущен сбой IO' }
        catch { if ($_.Exception.Message -notlike 'В образе*') { throw } }
        $script:image+="`n    java/lang/IO.class"
    }
    Assert-ExamLabJavaBase $fixture
    if (!$OutputDirectory) { $OutputDirectory=$temp }
    foreach ($user in 'first','second') {
        $profileDir=Join-Path $OutputDirectory $user
        Initialize-ExamLabIdeaSdk $profileDir $fixture
        $file="$profileDir/config/options/jdk.table.xml"
        $sdk=([xml][IO.File]::ReadAllText($file)).application.component.jdk
        if ($sdk.name.value -cne 'temurin-25' -or $sdk.homePath.value -cne $fixture.Replace('\','/') -or
            "jrt://$($sdk.homePath.value)!/java.base" -cnotin @($sdk.roots.classPath.root.root.url) -or
            "jar://$($sdk.homePath.value)/lib/src.zip!/java.base" -cnotin @($sdk.roots.sourcePath.root.root.url)) { throw 'Пустой SDK' }
        $original=[IO.File]::ReadAllText($file)+"`n"
        [IO.File]::WriteAllText($file,$original)
        Initialize-ExamLabIdeaSdk $profileDir 'missing'
        if ([IO.File]::ReadAllText($file) -cne $original) { throw 'Изменена существующая конфигурация' }
    }
    'PASS Первый запуск IDEA в двух отдельных профилях, повтор, java.base и исходники.'
} finally { [IO.Directory]::Delete($temp,$true) }
