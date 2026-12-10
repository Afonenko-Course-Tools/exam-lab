# Библиотека функций подсистемы wazuh; подключается в области видимости владельца.

function Get-AgentService {
    Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -OperationTimeoutSec 5
}

function Assert-AgentService($Service) {
    if ($null -eq $Service -or $Service.StartName -ine 'LocalSystem' -or
        $Service.PathName -ine ('"{0}"' -f $exe)) {
        throw 'Служба WazuhSvc отсутствует или отличается от выделенной установки.'
    }
}

function Assert-NoExistingAgent {
    $uninstall = Get-ItemProperty -Path ($uninstallRoots | ForEach-Object { Join-Path $_ '*' }) -ErrorAction SilentlyContinue |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and ($_.DisplayName -like 'Wazuh*' -or $_.DisplayName -like 'OSSEC*') }
    if ((Get-AgentService) -or $uninstall -or (Test-Path -LiteralPath $agent)) {
        throw 'Найдена существующая установка Wazuh. Сначала разберите конфликт.'
    }
    Assert-NoLegacyOssec
}

function Assert-NoLegacyOssec {
    foreach ($path in @('HKLM:\SYSTEM\CurrentControlSet\Services\OssecSvc', 'HKLM:\SOFTWARE\ossec',
        'HKLM:\SOFTWARE\WOW6432Node\ossec') + @($uninstallRoots | ForEach-Object { Join-Path $_ 'OSSEC' })) {
        if (Test-Path -LiteralPath $path) { throw 'Найдена собственная конфигурация OSSEC. MSI Wazuh мог бы удалить её.' }
    }
}

function Set-CollectionService([string]$ExpectedState) {
    $current = Get-AgentService
    Assert-AgentService $current
    if ($current.StartMode -ne 'Manual') { throw 'Изменён режим запуска WazuhSvc.' }
    $pending = if ($ExpectedState -eq 'Running') { 'Start Pending' } else { 'Stop Pending' }
    if ($current.State -notin $ExpectedState, $pending) {
        $method = if ($ExpectedState -eq 'Running') { 'StartService' } else { 'StopService' }
        $result = Invoke-CimMethod -InputObject $current -MethodName $method -OperationTimeoutSec 5
        if ($result.ReturnValue -notin 0, 6, 10) { throw "Служба Wazuh отклонила $method, код $($result.ReturnValue)." }
    }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    do {
        $current = Get-AgentService
        if ($current.State -eq $ExpectedState -and $current.StartMode -eq 'Manual') {
            return $current | Select-Object Name, State, StartMode
        }
        Start-Sleep -Milliseconds 250
    } while ($watch.Elapsed.TotalSeconds -lt 8)
    throw "Служба Wazuh не подтвердила состояние $ExpectedState за отведённое время."
}
