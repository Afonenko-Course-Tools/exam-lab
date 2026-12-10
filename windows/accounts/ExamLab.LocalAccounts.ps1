function Get-ExamLabAdministratorSids([switch]$IncludeBuiltIn, [string]$CompilerTempPath) {
    $ErrorActionPreference = 'Stop'
    if (-not ('ExamLabLocalGroup' -as [type])) {
        $typeDefinition = ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'native/ExamLabLocalGroup.cs')))
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            # Windows PowerShell's compiler writes temporary files.
            if (-not $CompilerTempPath) { throw 'A protected compiler directory is required in Windows PowerShell.' }
            $previousTemp = $env:TEMP
            $previousTmp = $env:TMP
            try {
                $env:TEMP = $CompilerTempPath
                $env:TMP = $CompilerTempPath
                Add-Type -TypeDefinition $typeDefinition
            } finally {
                $env:TEMP = $previousTemp
                $env:TMP = $previousTmp
            }
        } else {
            Add-Type -TypeDefinition $typeDefinition
        }
    }
    $members = [ExamLabLocalGroup]::GetAdministratorSids()
    if ($IncludeBuiltIn) { 'S-1-5-18'; 'S-1-5-32-544' }
    $members
}

function Get-ExamLabOwnedSshServiceSid([string]$Directory, [object[]]$LocalAccounts, [scriptblock]$AssertPath) {
    $account = $LocalAccounts | Where-Object Name -ceq 'sshd'
    if (-not $account) { return }
    $path = Join-Path $Directory 'examlab-recovery.resources.json'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return }
    & $AssertPath $path
    if ((Get-Item -LiteralPath $path -Force).Length -gt 4096) { throw 'Запись служебной учётной записи OpenSSH недостоверна.' }
    $record = [IO.File]::ReadAllText($path) | ConvertFrom-Json
    $proof = $record.PSObject.Properties['ServiceAccountSid']
    if ($record.Schema -eq 1 -and $proof -and $proof.Value -is [string] -and
        $proof.Value -cmatch '\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z' -and $proof.Value -ceq $account.SID.Value) {
        $proof.Value
    }
}

function Get-ExamLabOwnedRecoverySid([string]$StateDirectory, [object[]]$LocalAccounts, [scriptblock]$AssertPath) {
    $path = Join-Path $StateDirectory 'recovery-identity.json'
    if (-not (Test-Path -LiteralPath $path)) { return }
    & $AssertPath $path
    $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if ($item -isnot [IO.FileInfo] -or $item.Length -gt 1024) { throw 'Запись аварийной учётной записи недостоверна.' }
    $record = [IO.File]::ReadAllText($path) | ConvertFrom-Json
    $sidFormat = '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\z'
    if ($record -isnot [pscustomobject] -or @($record.PSObject.Properties).Count -ne 3 -or
        @($record.PSObject.Properties.Name | Where-Object { $_ -cnotin 'schema','id','sid' }).Count -or
        $record.schema -ne 1 -or $record.id -isnot [string] -or $record.id -cnotmatch '\A[a-f0-9]{32}\z' -or
        ($null -ne $record.sid -and ($record.sid -isnot [string] -or $record.sid -cnotmatch $sidFormat))) {
        throw 'Запись аварийной учётной записи недостоверна.'
    }
    $named = @($LocalAccounts | Where-Object { $_.Name -ieq 'ExamLab-Recovery' })
    if ($named.Count -eq 0 -and $null -eq $record.sid) { return }
    if ($named.Count -ne 1 -or $named[0].Name -cne 'ExamLab-Recovery' -or
        $named[0].Description -cne "ExamLabRecovery:$($record.id)" -or $named[0].SID.Value -cnotmatch $sidFormat -or
        ($null -ne $record.sid -and $named[0].SID.Value -cne $record.sid)) {
        throw 'Аварийная учётная запись не соответствует записи установки ExamLab.'
    }
    $named[0].SID.Value
}
