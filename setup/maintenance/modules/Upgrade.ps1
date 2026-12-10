# Обновление в normal и удаление подтверждённых старых корней.
# Загружается в области видимости основной точки входа.

function Invoke-ExamLabUpgradeNormal {
    $pcPath=Join-Path $examLabStatePath 'pc.json'
    if (-not (Test-Path -LiteralPath $pcPath)) { Assert-ExamLabInactive; return }
    Assert-ExamLabProtectedPath $pcPath
    $check=Get-ExamLabTaskCheck 'ExamLab-Local-normal'
    if (-not $check.Exists) {
        if (Test-Path -LiteralPath $examLabInstallChangesPath) {
            # До установки задач конфигурация могла быть только staged; recovery удалит её по journal.
            Assert-ExamLabInactive
            return
        }
        throw 'Existing ExamLab configuration requires its owned local normal task before upgrade.'
    }
    Assert-ExamLabTaskCheck $check -RequireOwnership
    # Poll stop releases operation.lock before the child SYSTEM task starts.
    $null=Suspend-ExamLabPolling -ForLocalNormal
    # Installed task still uses installed scripts and the unchanged pc.json revision.
    $normal=Invoke-ExamLabSystemTask 'normal'
    if ($normal.OwnSourceNormal -ne $true -or $normal.Normal.SourceCleanupCompleted -ne $true -or
        $normal.Conflicts.Count -or $normal.Normal.Collection.Errors.Count -or
        ($normal.Normal.PSObject.Properties['AutoLogon'] -and $normal.Normal.AutoLogon -cnotin 'NotPending','Restored')) {
        throw 'Existing configuration did not reach confirmed local normal; upgrade stopped before replacing pc.json.'
    }
    Assert-ExamLabInactive
}

function Get-ExamLabRetiredRootCandidates($Ownership, $Certificates, [string[]]$KeepSha256) {
    foreach ($pin in $KeepSha256) {if ($pin -notmatch '\A[0-9a-fA-F]{64}\z') {throw 'Invalid active root pin.'}}
    foreach ($certificate in $Certificates) {
        $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($certificate.RawData))
        $proof=$Ownership.Roots.PSObject.Properties[$sha]
        if ($proof -and $proof.Value -ceq 'Created' -and $KeepSha256 -notcontains $sha) {
            $certificate
        }
    }
}

function Remove-ExamLabRetiredOwnedRoots($Ownership, [string[]]$KeepSha256) {
    $records=[Collections.Generic.List[object]]::new()
    $store=[Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine')
    try {
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite -bor [Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
        foreach ($certificate in @(Get-ExamLabRetiredRootCandidates $Ownership $store.Certificates $KeepSha256)) {
            $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($certificate.RawData))
            try {
                $store.Remove($certificate)
                $Ownership.Roots.PSObject.Properties.Remove($sha)
                Save-ExamLabOwnership $Ownership
                $records.Add([pscustomobject]@{SHA256=$sha;Status='Removed'})
            } catch {
                $records.Add([pscustomobject]@{SHA256=$sha;Status='NeedsReview';Error=$_.Exception.Message})
                Write-Warning "Owned obsolete root retained or requires ledger review: $sha."
            }
        }
    } catch {
        $records.Add([pscustomobject]@{SHA256=$null;Status='NeedsReview';Error=$_.Exception.Message})
        Write-Warning 'Owned certificate retirement requires review; successful installation retained.'
    } finally {$store.Dispose()}
    Write-ExamLabMaintenanceJson (Join-Path $examLabReportsPath 'retired-owned-roots.json') @($records)
}

function Assert-ExamLabRestoredAutoLogonRecord($Record) {
    $fields=@('Schema','Sid','UserName','DomainName','Force','Pause','GuestName')
    if ($Record.Schema -eq 2) {$fields+='Values'}
    if (($Record.Schema -isnot [int] -and $Record.Schema -isnot [long]) -or $Record.Schema -notin 1,2 -or
        @($Record.PSObject.Properties).Count -ne $fields.Count -or
        @($Record.PSObject.Properties.Name | Where-Object {$_ -cnotin $fields}).Count -or
        $null -ne $Record.Pause -or $null -ne $Record.GuestName -or
        $Record.Sid -cnotmatch '\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z' -or
        ($null -ne $Record.DomainName -and $Record.DomainName -isnot [string]) -or
        ($Record.DomainName -and $Record.DomainName -ine $env:COMPUTERNAME -and $Record.DomainName -cne '.') -or
        ($null -ne $Record.Force -and ($Record.Force -isnot [string] -or $Record.Force -cne '0')) -or
        $Record.UserName -isnot [string] -or $Record.UserName -notmatch '\A[^\\/:*?"<>|\x00-\x1f]{1,64}\z') {
        throw 'Restored automatic logon ownership is invalid.'
    }
    if ($Record.Schema -eq 1) {return}
    if ($Record.Values -isnot [pscustomobject] -or @($Record.Values.PSObject.Properties).Count -ne 2 -or
        @($Record.Values.PSObject.Properties.Name | Where-Object {$_ -cnotin 'AutoAdminLogon','DefaultUserName'}).Count) {
        throw 'Restored automatic logon values are invalid.'
    }
    foreach ($name in 'AutoAdminLogon','DefaultUserName') {
        $entry=$Record.Values.$name
        $expected=if ($name -ceq 'AutoAdminLogon') {'1'} else {$Record.UserName}
        if ($entry -isnot [pscustomobject] -or @($entry.PSObject.Properties).Count -ne 2 -or
            @($entry.PSObject.Properties.Name | Where-Object {$_ -cnotin 'Original','Applied'}).Count) {throw 'Invalid automatic logon value record.'}
        foreach ($kind in 'Original','Applied') {
            $value=$entry.$kind
            if ($value -isnot [pscustomobject] -or @($value.PSObject.Properties).Count -ne 3 -or
                @($value.PSObject.Properties.Name | Where-Object {$_ -cnotin 'Present','Kind','Value'}).Count -or
                $value.Present -isnot [bool] -or -not $value.Present -or $value.Kind -cne 'String' -or
                $value.Value -isnot [string] -or $value.Value -cne $expected) {throw 'Automatic logon value has not been restored.'}
        }
    }
}

function Save-ExamLabUnownedLegacyWinRmReport {
    try {
        $rules=@(Get-NetFirewallRule -PolicyStore PersistentStore -Name 'ExamLab-WinRM-*' -ErrorAction SilentlyContinue)
        $report=[pscustomobject]@{
            Status=$(if ($rules.Count) {'NeedsReview'} else {'Absent'})
            Rules=@($rules | Select-Object -ExpandProperty Name)
            Reason='Legacy WinRM has no persistent ownership proof; rules, listeners and system service are preserved.'
        }
        if ($rules.Count) {Write-Warning 'Legacy WinRM rules require ownership review; no WinRM resources were removed.'}
    } catch {$report=[pscustomobject]@{Status='NeedsReview';Rules=@();Reason=$_.Exception.Message}}
    Write-ExamLabMaintenanceJson (Join-Path $examLabReportsPath 'uninstall-legacy-winrm.json') $report
}
