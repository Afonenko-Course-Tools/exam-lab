# Только переносимая валидация/ранний отказ. Windows API не подменяются.

Import-Module (Join-Path $PSScriptRoot '../../support/SourceTools.psm1') -Force
$ErrorActionPreference='Stop'
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('exam-lab-logic-'+[Guid]::NewGuid().ToString('N'))
$previousFiles=$env:ProgramFiles; $previousData=$env:ProgramData
New-Item -ItemType Directory -Path $temporary | Out-Null
try {
    $env:ProgramFiles=$temporary; $env:ProgramData=$temporary
    $testPackage=New-ExamLabTestPackage (Join-Path $temporary 'package')
    $networkModule=Import-Module (Join-Path $testPackage 'ExamNetwork.psm1') -Force -PassThru
    $module=Import-Module (Join-Path $testPackage 'ExamLab.psm1') -Force -PassThru
    $pol = Join-Path $temporary 'Registry.pol'
    & $module { param($Path) Assert-InitialMachinePolicy $Path } $pol
    $utf16 = [Text.Encoding]::Unicode
    $key = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
    $value = 'SettingsPageVisibility'
    $visibility = $utf16.GetBytes("hide:cortana;cortana-language;cortana-moredetails;cortana-notifications`0")
    $separator = $utf16.GetBytes(';')
    $header = [Text.Encoding]::ASCII.GetBytes('PReg') + [BitConverter]::GetBytes([int]1)
    [IO.File]::WriteAllBytes($pol, $header)
    & $module { param($Path) Assert-InitialMachinePolicy $Path } $pol
    [byte[]]$known = $header + $utf16.GetBytes("[${key}`0;${value}`0;") +
        [BitConverter]::GetBytes([int]1) + $separator + [BitConverter]::GetBytes([int]$visibility.Length) +
        $separator + $visibility + $utf16.GetBytes(']')
    [IO.File]::WriteAllBytes($pol, $known)
    & $module { param($Path) Assert-InitialMachinePolicy $Path } $pol
    $after = [IO.File]::ReadAllBytes($pol)
    if (-not [Linq.Enumerable]::SequenceEqual[byte]($known, $after)) { throw 'Проверка изменила Registry.pol.' }
    $known[$known.Length - 8] = 88
    [IO.File]::WriteAllBytes($pol, $known)
    $refused = $false
    try { & $module { param($Path) Assert-InitialMachinePolicy $Path } $pol } catch { $refused = $true }
    if (-not $refused) { throw 'Другая политика того же размера была допущена.' }
    Remove-Item -LiteralPath $pol
    'PASS Registry.pol: исходный шаблон Cortana сохраняется, другой файл отклоняется.'
    $traceAttempt = [pscustomobject]@{ revision=17; examId='file-trace-demo'; localGeneration='baseline' }
    $traceState = [pscustomobject]@{
        Assignment = [pscustomobject]@{ mode='exam'; revision=17; examId='file-trace-demo' }
        Result = [pscustomobject]@{
            mode='exam'; revision=17; examId='file-trace-demo'; outcome='source-applied'; reason='machine-policies-only'
        }
        StoppedExamId = $null
        LocalGeneration = 'baseline'
    }
    function Assert-TraceAssignment([string]$Name,[bool]$Expected) {
        $allowed = & $module { param($State,$Attempt) Test-ExamLabFileTraceAssignment $State $Attempt } $traceState $traceAttempt
        if ($allowed -ne $Expected) { throw "FAIL FileIO: $Name" }
        "PASS FileIO: $Name"
    }
    Assert-TraceAssignment 'текущее назначение file-trace' $true
    $traceState.StoppedExamId = 'file-trace-demo'
    Assert-TraceAssignment 'локально завершённое назначение' $false
    $traceState.StoppedExamId = $null
    $traceState.LocalGeneration = 'new-baseline'
    Assert-TraceAssignment 'смена локального поколения' $false
    $traceState.LocalGeneration = 'baseline'
    $traceState.Assignment.revision = 18
    Assert-TraceAssignment 'изменённая ревизия' $false
    $traceState.Assignment.revision = 17
    $traceState.Assignment.mode = 'normal'
    Assert-TraceAssignment 'обычный режим' $false
    $traceState.Assignment.mode = 'exam'
    $traceState.Assignment.examId = $traceState.Result.examId = $traceAttempt.examId = 'regular-demo'
    Assert-TraceAssignment 'обычный экзамен' $false
    function Assert-ActiveExam([string]$Name,[bool]$Expected) {
        $active = & $module { param($State) Test-ControllerActiveExam $State } $traceState
        if ($active -ne $Expected) { throw "FAIL назначение Wazuh: $Name" }
        "PASS назначение Wazuh: $Name"
    }
    Assert-ActiveExam 'текущий обычный экзамен с подтверждёнными политиками' $true
    $traceState.StoppedExamId = 'regular-demo'
    Assert-ActiveExam 'локальный normal запретил восстановление старого назначения' $false
    $traceState.StoppedExamId = $null
    $traceState.Result.revision = 16
    Assert-ActiveExam 'результат предыдущей ревизии' $false
    $traceState.Result.revision = 17
    $traceState.Result.outcome = 'blocked'
    Assert-ActiveExam 'назначение есть, подтверждения политики нет' $false
    foreach ($case in @(
        @{Status='Connected'; Elapsed=2500; Delay=12500},
        @{Status='Connected'; Elapsed=14750; Delay=1000},
        @{Status='Connected'; Elapsed=28000; Delay=1000},
        @{Status='Unavailable'; Elapsed=8000; Delay=15000},
        @{Status='Rejected'; Elapsed=1000; Delay=15000},
        @{Status='LocalError'; Elapsed=28000; Delay=15000}
    )) {
        $delay = & $module { param($Elapsed,$Status) Get-ControllerPollDelayMilliseconds $Elapsed $Status } $case.Elapsed $case.Status
        if ($delay -ne $case.Delay) { throw "FAIL интервал опроса $($case.Status), длительность $($case.Elapsed) мс" }
    }
    'PASS опрос: 15 секунд от начала успешного цикла, минимум 1 секунда, после отказа полные 15 секунд.'
    function Test-Config([string]$Name,[string]$Json,[bool]$Expected) {
        $passed=$false
        try { & $module {param($c) Test-DeclaredConfig $c} ($Json|ConvertFrom-Json) | Out-Null; $passed=$true } catch {}
        if ($passed -ne $Expected) { throw "FAIL $Name" }; "PASS $Name"
    }
    $valid='{"OrdinaryAccounts":[{"Sid":"S-1-5-21-1-2-3-1001","Name":"Обычный студент"}]}'
    Test-Config 'явный SID/Unicode name' $valid $true
    Test-Config 'нет списка' '{}' $false
    Test-Config 'пустой список' '{"OrdinaryAccounts":[]}' $false
    Test-Config 'scalar вместо списка' '{"OrdinaryAccounts":{"Sid":"S-1-5-21-1-2-3-1001","Name":"student"}}' $false
    Test-Config 'лишняя настройка' ($valid.Replace(']}','],"Firewall":true}')) $false
    Test-Config 'не локальный SID' ($valid.Replace('S-1-5-21-1-2-3-1001','S-1-5-18')) $false
    Test-Config 'пустое имя' ($valid.Replace('Обычный студент','')) $false
    Test-Config 'имя другого типа' ($valid.Replace('"Обычный студент"','123')) $false
    Test-Config 'лишнее поле account' ($valid.Replace('"Обычный студент"','"Обычный студент","Enabled":true')) $false
    Test-Config 'повтор SID' '{"OrdinaryAccounts":[{"Sid":"S-1-5-21-1-2-3-1001","Name":"a"},{"Sid":"S-1-5-21-1-2-3-1001","Name":"b"}]}' $false
    Test-Config 'повтор Windows name без учёта регистра' '{"OrdinaryAccounts":[{"Sid":"S-1-5-21-1-2-3-1001","Name":"a"},{"Sid":"S-1-5-21-1-2-3-1002","Name":"A"}]}' $false
    $network=',"Network":{"ProxyEndpointIP":"192.0.2.10","ProxyEndpointPort":3128,"TechnicalAccess":[]}'
    $withNetwork=$valid.Substring(0,$valid.Length-1)+$network+'}'
    Test-Config 'optional Network literal IPv4/empty technical access' $withNetwork $true
    $withDhcp=$withNetwork.Replace('"TechnicalAccess":[]','"TechnicalAccess":[],"DhcpServerIP":"192.0.2.30"')
    Test-Config 'Network with a unicast DHCP server' $withDhcp $true
    Test-Config 'Network broadcast DHCP server refused' ($withDhcp.Replace('192.0.2.30','255.255.255.255')) $false
    Test-Config 'Network hostname refused' ($withNetwork.Replace('192.0.2.10','proxy.example')) $false
    Test-Config 'Network loopback refused' ($withNetwork.Replace('192.0.2.10','127.0.0.1')) $false
    Test-Config 'Network shorthand IP refused' ($withNetwork.Replace('192.0.2.10','127.1')) $false
    Test-Config 'Network explicit null refused' ($valid.Substring(0,$valid.Length-1)+',"Network":null}') $false
    Test-Config 'Network port string refused' ($withNetwork.Replace(':3128',':"3128"')) $false
    Test-Config 'Network invalid port refused' ($withNetwork.Replace(':3128',':65536')) $false
    $controller='"ControllerEndpoint":{"IP":"192.0.2.10","Port":443}'
    $wazuh='"WazuhEndpoint":{"IP":"192.0.2.10","Port":1514}'
    $withServices=$withNetwork.Replace('"TechnicalAccess":[]',('"TechnicalAccess":[],'+$controller+','+$wazuh))
    Test-Config 'Network: один IP с тремя разными портами' $withServices $true
    Test-Config 'Network: необъявленное поле служебного адреса' ($withServices.Replace('"Port":443','"Port":443,"Program":"Any"')) $false
    Test-Config 'Network: служебный endpoint null' ($withServices.Replace($wazuh,'"WazuhEndpoint":null')) $false
    Test-Config 'Network: служебный endpoint без порта' ($withServices.Replace(',"Port":443','')) $false
    Test-Config 'Network: служебный endpoint с именем вместо IPv4' ($withServices.Replace('"IP":"192.0.2.10","Port":443','"IP":"controller.example","Port":443')) $false
    Test-Config 'Network: служебный endpoint с текстовым портом' ($withServices.Replace('"Port":1514','"Port":"1514"')) $false
    Test-Config 'Network: контроллер на открытом endpoint прокси' ($withServices.Replace('"Port":443','"Port":3128')) $false
    Test-Config 'Network: два служебных правила к одному endpoint' ($withServices.Replace('"Port":443','"Port":1514')) $false
    $serviceSpecs=@(& $networkModule {param($config) Get-NetSpecs $config} (($withServices | ConvertFrom-Json).Network))
    $proxySpec=$serviceSpecs | Where-Object Name -eq 'ExamLab.Network.Proxy.Out'
    $controllerSpec=$serviceSpecs | Where-Object Name -eq 'ExamLab.Network.Controller.Out'
    $wazuhSpec=$serviceSpecs | Where-Object Name -eq 'ExamLab.Network.Wazuh.Out'
    if ($serviceSpecs.Count -ne 3 -or $proxySpec.LocalUser -ne 'Any' -or
        $controllerSpec.LocalUser -cne 'D:(A;;CC;;;SY)' -or $controllerSpec.Program -cne ($env:ProgramFiles + '\PowerShell\7\pwsh.exe') -or
        $wazuhSpec.LocalUser -cne 'D:(A;;CC;;;SY)' -or $wazuhSpec.Program -notlike '*\ossec-agent\wazuh-agent.exe' -or $wazuhSpec.Service -ne 'Any' -or
        @($serviceSpecs | Where-Object {$_.Direction -ne 'Outbound' -or $_.Protocol -ne 'TCP' -or $_.RemoteAddress -ne '192.0.2.10'}).Count -or
        $controllerSpec.RemotePort -ne '443' -or $wazuhSpec.RemotePort -ne '1514') { throw 'FAIL точные исходящие правила контроллера и агента.' }
    'PASS Network: описание исходящих правил контроллера и Wazuh; фильтры Windows не испытывались.'
    & $networkModule {
        $own = New-NetInstanceIndex @(
            [pscustomobject]@{InstanceID='unique'}, [pscustomobject]@{InstanceID='duplicate'},
            [pscustomobject]@{InstanceID='collision'}, [pscustomobject]@{InstanceID='missing'},
            [pscustomobject]@{InstanceID='rule-collision'}, [pscustomobject]@{InstanceID='RULE-COLLISION'}
        )
        $unique = [pscustomobject]@{InstanceID='unique'; Marker=42}
        $filters = New-NetInstanceIndex @(
            $unique, [pscustomobject]@{InstanceID='duplicate'}, [pscustomobject]@{InstanceID='duplicate'},
            [pscustomobject]@{InstanceID='collision'}, [pscustomobject]@{InstanceID='COLLISION'},
            [pscustomobject]@{InstanceID='foreign'}, [pscustomobject]@{Other='no identifier'}
        ) $own
        if ((Find-NetInstance $filters 'unique').Marker -ne 42 -or $filters.ContainsKey('foreign') -or
            (Find-NetInstance $filters 'UNIQUE') -or (Find-NetInstance $filters 'duplicate') -or
            (Find-NetInstance $filters 'collision') -or (Find-NetInstance $filters 'missing') -or
            (Find-NetInstance $own 'rule-collision')) {
            throw 'FAIL Network: bulk join требует единственный точный собственный CIM InstanceID.'
        }
    }
    'PASS Network: точный ключ CIM, пропуск чужих фильтров, отказ отсутствующим и неоднозначным bulk keys.'
    Test-Config 'TechnicalAccess explicit address/local port' ($withNetwork.Replace('[]','[{"RemoteIP":"192.0.2.20","LocalPort":5985}]')) $true
    Test-Config 'TechnicalAccess arbitrary direction refused' ($withNetwork.Replace('[]','[{"RemoteIP":"192.0.2.20","LocalPort":5985,"Direction":"Inbound"}]')) $false
    Test-Config 'TechnicalAccess duplicate refused' ($withNetwork.Replace('[]','[{"RemoteIP":"192.0.2.20","LocalPort":5985},{"RemoteIP":"192.0.2.20","LocalPort":5985}]')) $false
    # Чистые входные данные classifier, не подмена Get-LocalUser/Windows API.
    function New-AccountData([string]$Sid,[string]$Name) {
        [pscustomobject]@{SID=[pscustomobject]@{Value=$Sid}; Name=$Name}
    }
    $rosterConfig=$valid | ConvertFrom-Json
    $student=New-AccountData 'S-1-5-21-1-2-3-1001' 'Обычный студент'
    $builtin=New-AccountData 'S-1-5-21-1-2-3-500' 'Administrator'
    function Test-RosterCase([string]$Name,[object[]]$Actual,[int]$Missing,[int]$Renamed,[int]$Unlisted) {
        $before=@($rosterConfig,$Actual) | ConvertTo-Json -Depth 5 -Compress
        $result=& $module {param($c,$a) Test-LiveRoster $c $a -AllowDrift} $rosterConfig $Actual
        $drift=($Missing+$Renamed+$Unlisted) -gt 0
        if ($result.IdentityUnconfirmed -ne $drift -or @($result.MissingAccounts).Count -ne $Missing -or
            @($result.RenamedAccounts).Count -ne $Renamed -or @($result.UnlistedAccounts).Count -ne $Unlisted) { throw "FAIL normal roster: $Name" }
        foreach ($account in @($result.MissingAccounts)+@($result.RenamedAccounts)) {
            if ($account.Sid -cne $student.SID.Value -or $account.DeclaredName -cne $student.Name) { throw "FAIL declared identity: $Name" }
        }
        foreach ($account in @($result.RenamedAccounts)) {
            if ($account.ActualName -cne @($Actual | Where-Object {$_.SID.Value -ceq $student.SID.Value})[0].Name) { throw "FAIL renamed actual name: $Name" }
        }
        $rejected=$false
        try { & $module {param($c,$a) Test-LiveRoster $c $a} $rosterConfig $Actual | Out-Null }
        catch { if ($_.Exception.Message -notlike 'Локальный roster изменён*') { throw }; $rejected=$true }
        if ($rejected -ne $drift) { throw "FAIL strict roster: $Name" }
        if ((@($rosterConfig,$Actual) | ConvertTo-Json -Depth 5 -Compress) -cne $before) { throw "FAIL roster inputs changed: $Name" }
        "PASS pure roster strict/normal: $Name"
    }
    Test-RosterCase 'совпадающий SID/Name и builtin' @($student,$builtin) 0 0 0
    Test-RosterCase 'отсутствующий declared SID' @($builtin) 1 0 0
    Test-RosterCase 'переименование того же SID' @((New-AccountData $student.SID.Value 'new-name')) 0 1 0
    Test-RosterCase 'смена только регистра имени' @((New-AccountData $student.SID.Value 'обычный студент')) 0 1 0
    Test-RosterCase 'новый неописанный SID' @($student,(New-AccountData 'S-1-5-21-1-2-3-1002' 'new-user')) 0 0 1
    Test-RosterCase 'старое имя у нового SID не подменяет declared SID' @((New-AccountData 'S-1-5-21-1-2-3-1002' $student.Name)) 1 0 1
    Test-RosterCase 'успешно прочитанный пустой список' @() 1 0 0
    $guest=New-AccountData 'S-1-5-21-1-2-3-1002' 'shpctac0ffee'
    $other=New-AccountData 'S-1-5-21-1-2-3-1003' 'shpctac0ffef'
    $knownGuest=& $module {param($c,$a,$sid) Test-LiveRoster $c $a -ObservedGuestSid $sid} $rosterConfig @($student,$guest) $guest.SID.Value
    $withUnknown=& $module {param($c,$a,$sid) Test-LiveRoster $c $a -ObservedGuestSid $sid -AllowDrift} $rosterConfig @($student,$guest,$other) $guest.SID.Value
    if ($knownGuest.IdentityUnconfirmed -or -not $withUnknown.IdentityUnconfirmed -or
        @($withUnknown.UnlistedAccounts).Count -ne 1 -or $withUnknown.UnlistedAccounts[0].Sid -cne $other.SID.Value) {
        throw 'FAIL: исключение roster должно действовать только для точного наблюдённого SID'
    }
    'PASS: исключение roster действует только на подтверждённый SID наблюдаемого сеанса'
    $sshAccount = New-AccountData 'S-1-5-21-1-2-3-1004' 'sshd'
    $sshDirectory = Join-Path $temporary 'ssh-ownership-fixture'
    [void][IO.Directory]::CreateDirectory($sshDirectory)
    $sshJournal = Join-Path $sshDirectory 'examlab-recovery.resources.json'
    [IO.File]::WriteAllText($sshJournal, '{"Schema":1,"ServiceAccountSid":"S-1-5-21-1-2-3-1004"}')
    & $module {
        param($config, $ordinary, $account, $path)
        $sid = Get-ExamLabOwnedSshServiceSid $path @($account) { param($p) }
        if ($sid -cne $account.SID.Value -or (Test-LiveRoster $config @($ordinary,$account) -SshServiceSid $sid).IdentityUnconfirmed) {
            throw 'FAIL подтверждённая служебная учётная запись OpenSSH попала в обычный roster.'
        }
        $account.SID.Value = 'S-1-5-21-1-2-3-1005'
        if ((Get-ExamLabOwnedSshServiceSid $path @($account) { param($p) }) -or
            -not (Test-LiveRoster $config @($ordinary,$account) -SshServiceSid $sid -AllowDrift).IdentityUnconfirmed) {
            throw 'FAIL одноимённая чужая учётная запись OpenSSH была исключена из roster.'
        }
    } $rosterConfig $student $sshAccount $sshDirectory
    $inactive = [pscustomobject]@{Name='shpctac0ffee'; SID=$guest.SID; Enabled=$false}
    $similar = [pscustomobject]@{Name='SHPCTAC0FFEF'; SID=$other.SID; Enabled=$false}
    $profile = [pscustomobject]@{SID=$inactive.SID.Value; Loaded=$false; Special=$false}
    function Assert-InactiveGuestEvidence([bool]$Expected, [object[]]$Profiles, [int]$CreationCount) {
        $allowed = & $module { param($Account,$Profiles,$Count) Test-ExamLabInactiveGuestEvidence $Account $Profiles $Count } `
            $inactive $Profiles $CreationCount
        if ($allowed -ne $Expected) { throw 'FAIL подтверждение неактивного Guest' }
    }
    if (-not (& $module { param($Account) Test-ExamLabInactiveGuestAccount $Account } $inactive) -or
        (& $module { param($Account) Test-ExamLabInactiveGuestAccount $Account } $similar)) {
        throw 'FAIL неактивный Guest требует канонического регистра имени'
    }
    $inactive.Enabled = $true
    if (& $module { param($Account) Test-ExamLabInactiveGuestAccount $Account } $inactive) {
        throw 'FAIL неактивный Guest не может быть включён'
    }
    $inactive.Enabled = $false
    Assert-InactiveGuestEvidence $true @($profile) 1
    Assert-InactiveGuestEvidence $false @($profile) 0
    Assert-InactiveGuestEvidence $false @($profile) 2
    Assert-InactiveGuestEvidence $false @() 1
    & $module {
        param($account)
        if (!(Test-ExamLabInactiveGuestEvidence $account @() 1 -RemovalConfirmed) -or
            (Test-ExamLabInactiveGuestEvidence $account @() 0 -RemovalConfirmed)) { throw 'Проверка очищенного профиля' }
        $enabled = $account.PSObject.Copy()
        $enabled.Enabled = $true
        if (Test-ExamLabInactiveGuestEvidence $enabled @() 1 -RemovalConfirmed) { throw 'Guest вновь включён' }
    } $inactive
    Assert-InactiveGuestEvidence $false @($profile,$profile) 1
    $profile.Loaded = $true
    Assert-InactiveGuestEvidence $false @($profile) 1
    $profile.Loaded = $false
    $profile.SID = $similar.SID.Value
    Assert-InactiveGuestEvidence $false @($profile) 1
    $prefixOnly = New-AccountData 'S-1-5-21-1-2-3-1004' 'shpctac-teacher'
    $identified = @(Get-ExamLabGuestRosterEvidence -LocalAccounts @($student,$inactive,$similar,$prefixOnly) -OrdinaryAccounts @() -IdentifyOnly)
    if ($identified.Count -ne 2 -or @($identified | Where-Object VerifiedInactive).Count) {
        throw 'FAIL первая регистрация выявляет только точную форму Guest с любым регистром'
    }
    $repeatRoster = @([pscustomobject]@{Sid=$inactive.SID.Value; Name=$inactive.Name})
    $notDeclared = @(Get-ExamLabGuestRosterEvidence -LocalAccounts @($inactive,$similar) -OrdinaryAccounts $repeatRoster -IdentifyOnly)
    if ($notDeclared.Count -ne 1 -or $notDeclared[0].Sid -cne $similar.SID.Value) {
        throw 'FAIL ранее сохранённая обычная учётная запись не является остатком Guest'
    }
    $rosterException = & $module {param($c,$a,$sid) Test-LiveRoster $c $a -InactiveGuestSids @($sid) -AllowDrift} `
        $rosterConfig @($student,$inactive,$similar) $inactive.SID.Value
    if (-not $rosterException.IdentityUnconfirmed -or $rosterException.UnlistedAccounts.Count -ne 1 -or
        $rosterException.UnlistedAccounts[0].Sid -cne $similar.SID.Value) {
        throw 'FAIL только точный подтверждённый остаток исключается из списка расхождений'
    }
    'PASS остаточный Guest: отключённое каноническое имя, единственные профиль и событие, неизменный ordinary roster.'
    $setupAccount = [pscustomobject]@{Name='defaultuser0'; SID=$guest.SID; Enabled=$false}
    function Assert-SetupAccount([bool]$Expected) {
        $accepted = & $module { param($Account) Test-ExamLabSetupAccount $Account } $setupAccount
        if ($accepted -ne $Expected) { throw 'FAIL canonical inactive defaultuser0' }
    }
    Assert-SetupAccount $true
    $setupAccount.Enabled = $true
    Assert-SetupAccount $false
    $setupAccount.Enabled = $false
    $setupAccount.Name = 'DefaultUser0'
    Assert-SetupAccount $false
    $setupAccount.Name = 'defaultuser0'
    $setupAccount.SID = $builtin.SID
    Assert-SetupAccount $false
    $setupAccount.SID = $guest.SID
    $setupRoster = [pscustomobject]@{OrdinaryAccounts=@($rosterConfig.OrdinaryAccounts[0],
        [pscustomobject]@{Sid=$setupAccount.SID.Value;Name=$setupAccount.Name})}
    $declaredSetup = & $module { param($c,$a) Test-LiveRoster $c $a } $setupRoster @($student,$setupAccount)
    if ($declaredSetup.IdentityUnconfirmed -or (Get-ExamLabSetupAccountIssue -LocalAccounts @($student))) {
        throw 'FAIL defaultuser0 сохраняется в обычном roster, чистый список обходится без чтения Setup.'
    }
    $completeImage = 'IMAGE_STATE_COMPLETE'
    $stateIni = "[State]`r`nImageState=`"$completeImage`"`r`n"
    $setup = [pscustomobject]@{OOBEInProgress=0; SystemSetupInProgress=0; SetupType=0}
    function Assert-SetupCompletion([bool]$Expected, $Image, [string]$Ini, [object[]]$Profiles) {
        $issue = & $module { param($r,$i,$s,$p) Get-ExamLabSetupCompletionIssue $r $i $s $p } $Image $Ini $setup $Profiles
        if ((-not $issue) -ne $Expected) { throw 'FAIL Windows Setup/OOBE completion' }
    }
    Assert-SetupCompletion $true $completeImage $stateIni @([pscustomobject]@{Loaded=$false})
    Assert-SetupCompletion $true $completeImage $stateIni @()
    Assert-SetupCompletion $false 'IMAGE_STATE_UNDEPLOYABLE' $stateIni @()
    Assert-SetupCompletion $false $completeImage ($stateIni.Replace('[State]', '[Other]')) @()
    Assert-SetupCompletion $false $completeImage ($stateIni + 'ImageState=IMAGE_STATE_UNDEPLOYABLE') @()
    Assert-SetupCompletion $false $completeImage $stateIni @([pscustomobject]@{Loaded=$true})
    Assert-SetupCompletion $false $completeImage $stateIni @([pscustomobject]@{Loaded=$null})
    foreach ($flag in $setup.PSObject.Properties) {
        $flag.Value = 1
        Assert-SetupCompletion $false $completeImage $stateIni @()
        $flag.Value = 0
    }
    'PASS defaultuser0: канонический SID, два источника, флаги, незагруженный профиль и сохранение в roster.'
    $unset=[pscustomobject]@{EnableSharedPCMode=$null;EnableAccountManager=$null;AccountModel=$null;DeletionPolicy=$null;SetEduPolicies=$null;SetPowerPolicies=$null;RestrictLocalStorage=$null}
    if (-not (& $module {param($s) Test-SharedPCUnset $s} $unset)) { throw 'FAIL all-null SharedPC должен быть unset.' }
    $unset.DeletionPolicy=0
    if (& $module {param($s) Test-SharedPCUnset $s} $unset) { throw 'FAIL configured DeletionPolicy=0 не является unset.' }
    $unset.DeletionPolicy=$null; $unset.EnableSharedPCMode=$false
    if (& $module {param($s) Test-SharedPCUnset $s} $unset) { throw 'FAIL configured EnableSharedPCMode=false не является unset.' }
    'PASS SharedPC unset: all-null принят, configured 0/false отклонены без default/coercion'
    $target=[pscustomobject]@{State='Observed';Instance=[pscustomobject]@{EnableSharedPCMode=$true;EnableAccountManager=$true;AccountModel=2;DeletionPolicy=0;SetEduPolicies=$false;SetPowerPolicies=$false;RestrictLocalStorage=$false}}
    if (-not (& $module {param($s) Test-SharedPCTarget $s} $target)) { throw 'FAIL explicit SharedPC target.' }
    $mdmDenied = [pscustomobject]@{State='Unknown'; Count=$null; AccessDenied=$true}
    $mdmUnavailable = [pscustomobject]@{State='Unknown'; Count=$null; AccessDenied=$false}
    $mdmNoInstance = [pscustomobject]@{State='Unknown'; Count=0; AccessDenied=$false}
    $mdmManyInstances = [pscustomobject]@{State='Unknown'; Count=2; AccessDenied=$false}
    if (-not (& $module { param($s) Test-SharedPCGuestRosterReady $s } $target) -or
        (& $module { param($s) Test-SharedPCGuestRosterReady $s } $mdmDenied) -or
        (& $module { param($s) Test-SharedPCGuestRosterReady $s } $mdmNoInstance) -or
        -not (& $module { param($s) Test-SharedPCGuestRosterReady $s -AllowRecordedPreparation } $mdmDenied) -or
        -not (& $module { param($s) Test-SharedPCGuestRosterReady $s -AllowRecordedPreparation } $mdmNoInstance) -or
        (& $module { param($s) Test-SharedPCGuestRosterReady $s -AllowRecordedPreparation } $mdmUnavailable) -or
        (& $module { param($s) Test-SharedPCGuestRosterReady $s -AllowRecordedPreparation } $mdmManyInstances)) {
        throw 'FAIL сохранённая подготовка заменяет только отказ доступа или пустой ответ WMI Bridge'
    }
    $target.Instance.DeletionPolicy=$null
    if (& $module {param($s) Test-SharedPCGuestRosterReady $s -AllowRecordedPreparation} $target) {
        throw 'FAIL сохранённая подготовка не заменяет прочитанное расхождение Shared PC'
    }
    'PASS SharedPC target: explicit0 принят, null не приводится к0'
    $missing=Join-Path $temporary 'missing.json'
    if (& $module {param($p) Test-ExistingFile $p} $missing) { throw 'FAIL missing file должен быть absent.' }
    $isDirectoryRejected=$false
    try { & $module {param($p) Test-ExistingFile $p} $temporary | Out-Null } catch { $isDirectoryRejected=$true }
    if (-not $isDirectoryRejected) { throw 'FAIL directory вместо файла должен отказать.' }
    'PASS safety file presence: absent только missing; directory отказан (ACL errors Windows не испытывались)'
    $beforeExam=@(Get-ChildItem -LiteralPath $temporary -Recurse | ForEach-Object FullName)
    $blocked=$false
    try { Set-ExamLabMode -Mode exam } catch { $blocked=$_.Exception.Message -like 'Экзамен заблокирован*' }
    if (-not $blocked -or @(Compare-Object $beforeExam @(Get-ChildItem -LiteralPath $temporary -Recurse | ForEach-Object FullName)).Count) { throw 'FAIL exam должен отказать до platform/config/files.' }
    'PASS exam: ранний явный отказ до platform/config/files'
    $tokens=$null; $errors=$null
    $ast=(Get-ExamLabTestAst ((Join-Path $PSScriptRoot '../../../windows/runtime/ExamLab.psm1')) ([ref]$tokens) ([ref]$errors))
    $commands=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst]},$true) | ForEach-Object {$_.GetCommandName()})
    $exceptions=@($ast.FindAll({param($n)
        $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Read-Context' -and
        @($n.CommandElements | Where-Object {$_ -is [Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -eq 'AllowRosterDriftOnlyForNormal'}).Count -gt 0
    },$true))
    if ($exceptions.Count -ne 2) { throw 'FAIL roster drift exception должен иметь два вызова: до и после общего lock.' }
    foreach ($exception in $exceptions) {
    $caller=$exception.Parent
    while ($caller -and $caller -isnot [Management.Automation.Language.FunctionDefinitionAst]) { $caller=$caller.Parent }
    if (-not $caller -or $caller.Name -ne 'Set-ExamLabMode') { throw 'FAIL prepare/check не могут обходить strict roster.' }
    }
    'PASS roster exception: только normal route; exam проверен ранним отказом'
    foreach($name in @('netsh.exe','reg.exe','secedit.exe','Disable-NetFirewallRule','Set-NetFirewallProfile','Set-Acl','Save-Baseline','Restore-Baseline','New-CimInstance')) {
        if($name -in $commands){throw "FAIL global mutation/restore остался: $name"}
    }
    'PASS public module: global restore/FW/ACL reset/CSP root create calls отсутствуют'
    # Source guards проверяются через AST, native observations Windows не подменяются.
    function Get-ParsedSource([string]$RelativePath) {
        $sourceTokens=$null; $sourceErrors=$null
        $sourceAst=(Get-ExamLabTestAst ((Join-Path $PSScriptRoot $RelativePath)) ([ref]$sourceTokens) ([ref]$sourceErrors))
        if ($sourceErrors.Count) { throw "FAIL parse $RelativePath" }
        $sourceAst
    }
    function Get-FunctionNode($SourceAst,[string]$Name) {
        $nodes=@($SourceAst.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name},$true))
        if ($nodes.Count -ne 1) { throw "FAIL single function $Name" }
        $nodes[0]
    }
    function Get-CommandNodes($SourceAst,[string]$Name) {
        @($SourceAst.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq $Name},$true))
    }
    function Assert-CallBefore($SourceAst,[string]$Guard,[string[]]$Later) {
        $guardCalls=@(Get-CommandNodes $SourceAst $Guard)
        if ($guardCalls.Count -ne 1) { throw "FAIL one boundary call $Guard" }
        foreach ($name in $Later) {
            $laterCalls=@(Get-CommandNodes $SourceAst $name)
            if (-not $laterCalls.Count -or @($laterCalls | Where-Object {$_.Extent.StartOffset -lt $guardCalls[0].Extent.EndOffset}).Count) {
                throw "FAIL $Guard must precede $name"
            }
        }
    }
    $installAst=Get-ParsedSource '../../../setup/installer/Install-LocalPilot.ps1'
    $mainAst=Get-ParsedSource '../../../windows/runtime/ExamLab.psm1'
    $netAst=Get-ParsedSource '../../../windows/policies/network/ExamNetwork.psm1'
    $readContext=Get-FunctionNode $mainAst 'Read-Context'
    $setupGuards=@($readContext.FindAll({param($n)
        $n -is [Management.Automation.Language.IfStatementAst] -and
        $n.Clauses[0].Item1.Extent.Text -eq '-not $AllowRosterDriftOnlyForNormal' -and
        @(Get-CommandNodes $n.Clauses[0].Item2 'Get-ExamLabSetupAccountIssue').Count -eq 1 -and
        @(Get-CommandNodes $n.Clauses[0].Item2 'Get-ExamLabGuestRosterEvidence').Count -eq 1
    },$true))
    if ($setupGuards.Count -ne 1 -or @(Get-CommandNodes $readContext.Body 'Get-ExamLabSetupAccountIssue').Count -ne 1 -or
        @(Get-CommandNodes $readContext.Body 'Get-ExamLabGuestRosterEvidence').Count -ne 1) {
        throw 'FAIL Setup/OOBE проверяется только на строгом пути, автономный normal доступен.'
    }
    $observe=Get-FunctionNode $mainAst 'Get-ExamLabControllerObservation'
    Assert-CallBefore $observe.Body 'Get-ExamLabControllerPolicyReadback' @('Test-ExamLabWazuhRunning')
    foreach ($mutation in @('Restore-ExamLabControllerCollection','Open-ExamLabModeLock','Invoke-ExamLabFileTraceAssignment',
        'Start-ExamLabFileTraceExport','Stop-ExamLabOrphanedFileTrace')) {
        if (@(Get-CommandNodes $observe.Body $mutation).Count) { throw "FAIL наблюдение вызвало $mutation" }
    }
    $poll=Get-FunctionNode $mainAst 'Invoke-ExamLabControllerLoop'
    Assert-CallBefore $poll.Body 'Invoke-ControllerRequest' @('Set-ExamLabMode','Invoke-ExamLabFileTraceAssignment')
    foreach ($mutation in @('Restore-ExamLabControllerCollection','Start-ExamLabFileTraceExport','Stop-ExamLabOrphanedFileTrace')) {
        if (@(Get-CommandNodes $poll.Body $mutation).Count) { throw "FAIL опрос вызвал $mutation" }
    }
    $restore=Get-FunctionNode $mainAst 'Restore-ExamLabControllerCollection'
    Assert-CallBefore $restore.Body 'Test-ControllerActiveExam' @('Get-ExamLabControllerPolicyReadback','Get-ExamLabWazuhRunner')
    $setMode=Get-FunctionNode $mainAst 'Set-ExamLabMode'
    Assert-CallBefore $setMode.Body 'Open-ExamLabModeLock' @('Restore-ExamLabControllerCollection','Stop-ExamLabExtendedCollection',
        'Complete-ExamLabFileTraceNormal')
    'PASS режим: пригодность Wazuh читается, восстановление и остановка принадлежат назначению и normal.'
    $nativeSource=$null
    foreach ($sourceAst in @($installAst,$mainAst,$netAst)) {
        if ($sourceAst.Extent.Text -match 'QEMU|KVM|Red Hat|ExamLab-TestVM') { throw 'FAIL runtime must not depend on VM identity.' }
        $guard=Get-FunctionNode $sourceAst 'Assert-NativeAMD64'
        if ($null -eq $nativeSource) { $nativeSource=$guard.Extent.Text }
        elseif ($nativeSource -cne $guard.Extent.Text) { throw 'FAIL native AMD64 guards must use the same reviewed API contract.' }
        if ($guard.Extent.Text -notmatch '\[UInt16\]\$nativeMachine' -or $guard.Extent.Text -notmatch '\[UInt16\]\$processMachine') { throw 'FAIL native outputs require UInt16.' }
        $nativeCalls=@($guard.FindAll({param($n)
            $n -is [Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Member.Value -eq 'IsWow64Process2'
        },$true))
        if ($nativeCalls.Count -ne 1) { throw 'FAIL exactly one native architecture observation.' }
        foreach ($condition in @('$build -lt 19041 -or $product.ProductType -ne ''WinNT''','-not $detected','$nativeMachine -ne 0x8664')) {
            $checks=@($guard.FindAll({param($n)
                $n -is [Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -ceq $condition
            },$true))
            if ($checks.Count -ne 1 -or @($checks[0].Clauses[0].Item2.Statements | Where-Object {$_ -is [Management.Automation.Language.ThrowStatementAst]}).Count -ne 1) {
                throw "FAIL failclosed native branch: $condition"
            }
            if ($condition -like '$build*' -and $checks[0].Extent.EndOffset -gt $nativeCalls[0].Extent.StartOffset) { throw 'FAIL client/build floor must precede native API.' }
        }
        $nativeCatch=@($guard.FindAll({param($n) $n -is [Management.Automation.Language.TryStatementAst] -and $n.CatchClauses.Count -gt 0},$true))
        if ($nativeCatch.Count -ne 1 -or @($nativeCatch[0].CatchClauses[0].Body.Statements | Where-Object {$_ -is [Management.Automation.Language.ThrowStatementAst]}).Count -ne 1) { throw 'FAIL native API exception must fail closed.' }
    }
    $entry=@($installAst.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.TryStatementAst]})
    if ($entry.Count -ne 1) { throw 'FAIL installer entry boundary.' }
    Assert-CallBefore $entry[0].Body 'Assert-NativeAMD64' @('Import-Module','Assert-SafeDirectory','Open-ExamLabMaintenanceLock','Suspend-ExamLabPolling','Add-ExamLabInstallTask')
    $maintenanceAst=Get-ParsedSource '../../../setup/maintenance/ExamLabMaintenance.Core.ps1'
    $registerTask=Get-FunctionNode $maintenanceAst 'Add-ExamLabInstallTask'
    Assert-CallBefore $registerTask.Body 'Add-ExamLabInstallChange' @('New-ExamLabScheduledTask')
    $pause=Get-FunctionNode $maintenanceAst 'Suspend-ExamLabPolling'
    Assert-CallBefore $pause.Body 'Assert-ExamLabInactive' @('Disable-ScheduledTask','Stop-ScheduledTask')
    Assert-CallBefore (Get-FunctionNode $mainAst 'Assert-Host') 'Assert-NativeAMD64' @('Get-CimInstance')
    Assert-CallBefore (Get-FunctionNode $mainAst 'Read-Context') 'Assert-Host' @('Assert-SafePath','Import-Module','Get-LocalUser')
    Assert-CallBefore (Get-FunctionNode $netAst 'Read-NetContext') 'Assert-NativeAMD64' @('Assert-NetPath','Import-Module')
    foreach ($sourceAst in @($mainAst,$netAst)) {
        $topLevel=@($sourceAst.EndBlock.Statements | Where-Object {$_ -isnot [Management.Automation.Language.FunctionDefinitionAst]})
        foreach ($statement in $topLevel) {
            if (@(Get-CommandNodes $statement 'Assert-NativeAMD64').Count) { throw 'FAIL module import must remain pure.' }
        }
    }
    $applyHost=Get-FunctionNode $netAst 'Assert-NetApplyHost'
    foreach ($required in @('PartOfDomain','ProductType','19041','OMADM','dsregcmd.exe','AzureAdJoined','EnterpriseJoined','DomainJoined','WorkplaceJoined','MpsSvc','BFE')) {
        if (-not $applyHost.Extent.Text.Contains($required)) { throw "FAIL retained network host guard: $required" }
    }
    if ((Get-FunctionNode $mainAst 'Assert-Host').Extent.Text -notmatch 'S-1-5-18' -or
        $entry[0].Body.Extent.Text -notmatch 'IsInRole' -or $entry[0].Body.Extent.Text -notmatch 'PartOfDomain') { throw 'FAIL privilege/domain guards retained.' }
    'PASS source portability: native AMD64 failclosed/client floor/order, pure imports, no VM identity, retained privilege/MDM/domain guards; Windows API НЕ испытывались.'
    'Windows SharedPC/USB/filesystem/network НЕ испытывались.'
} finally {
    Remove-Module ExamLab -ErrorAction SilentlyContinue
    Remove-Module ExamNetwork -ErrorAction SilentlyContinue
    $env:ProgramFiles=$previousFiles; $env:ProgramData=$previousData
    Remove-Item -LiteralPath $temporary -Recurse -Force
}
