# CLI-пробы и контроль сохранности учебного окружения.
# Загружается в области видимости основной точки входа.

function Test-CLI($Inventory) {
    if ($Inventory.JDK.State -ne 'Compatible' -or $Inventory.Git.State -ne 'Compatible') { return [pscustomobject]@{ Passed=$false; Reason='Требуются подходящие JDK и Git' } }
    $temporary = New-ProtectedDirectory
    try {
        'class Hello { public static void main(String[] a) { System.out.print("exam-lab-java-ok"); } }' |
            Set-Content -LiteralPath (Join-Path $temporary 'Hello.java') -Encoding ASCII
        New-Item -ItemType Directory -Path (Join-Path $temporary 'empty-template') | Out-Null
        $javac = Invoke-Native (Join-Path $Inventory.JDK.Selected.Path 'bin\javac.exe') @('Hello.java') $temporary
        $java = Invoke-Native (Join-Path $Inventory.JDK.Selected.Path 'bin\java.exe') @('-cp','.','Hello') $temporary
        $gitExe = Join-Path $Inventory.Git.Selected.Path 'cmd\git.exe'
        if (-not (Test-Path -LiteralPath $gitExe)) { $gitExe = Join-Path $Inventory.Git.Selected.Path 'bin\git.exe' }
        $gitInit = Invoke-Native $gitExe @('init','--quiet','--template=empty-template') $temporary
        $gitStatus = Invoke-Native $gitExe @('status','--porcelain') $temporary
        [pscustomobject]@{ Passed=($javac.ExitCode -eq 0 -and $java.ExitCode -eq 0 -and $java.Output -eq 'exam-lab-java-ok' -and $gitInit.ExitCode -eq 0 -and $gitStatus.ExitCode -eq 0);
            JavacExit=$javac.ExitCode; JavaExit=$java.ExitCode; JavaOutput=$java.Output; GitInitExit=$gitInit.ExitCode; GitStatusExit=$gitStatus.ExitCode }
    } finally { Remove-Item -LiteralPath $temporary -Recurse -Force }
}

function Get-EnvironmentObservation {
    $resolved = @{}
    foreach ($exe in @('java.exe','javac.exe','git.exe','idea64.exe','gradle.bat')) {
        $resolved[$exe] = @(Get-Command $exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
    }
    [pscustomobject]@{ MachineJAVA_HOME=[Environment]::GetEnvironmentVariable('JAVA_HOME','Machine');
        UserJAVA_HOME=[Environment]::GetEnvironmentVariable('JAVA_HOME','User');
        MachineGRADLE_HOME=[Environment]::GetEnvironmentVariable('GRADLE_HOME','Machine');
        UserGRADLE_HOME=[Environment]::GetEnvironmentVariable('GRADLE_HOME','User');
        MachinePath=[Environment]::GetEnvironmentVariable('Path','Machine');
        UserPath=[Environment]::GetEnvironmentVariable('Path','User'); ResolvedCommands=$resolved }
}

function Get-IDEPlugins($Tool) {
    if ($Tool.State -ne 'Compatible') { return $null }
    $pluginRoot = Join-Path $Tool.Selected.Path 'plugins'
    $known = @(Get-ChildItem -LiteralPath $pluginRoot -Directory -ErrorAction SilentlyContinue |
        Where-Object Name -match '^(fullLine|llm|ai-assistant|copilot|junie)$' | Select-Object -ExpandProperty Name)
    [pscustomobject]@{ KnownGenerativeDirectories=$known;
        BundledPluginClasspathPresent=(Test-Path -LiteralPath (Join-Path $pluginRoot 'plugin-classpath.txt'));
        GenerativePluginAbsence='Не подтверждено: отсутствие каталогов не исключает сохранённый bundled descriptor; нужны проверка плагинов и чистый запуск IDEA';
        UserPluginsAndOtherAssistants='Требуют ручной проверки в IDE и профилях обычного пользователя/Guest';
        OrdinaryCompletionInspectionRefactoringDebug='Не проверены этим инструментом' }
}
