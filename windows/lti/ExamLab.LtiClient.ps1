$script:LtiUserPolicy = 'Software\Policies\Microsoft\Edge\AutoSelectCertificateForUrls'

function Read-ExamLabLtiConfiguration {
    $path = Join-Path $script:CodeRoot 'lti-client.json'
    if (-not (Test-ExistingFile $path)) { return }
    Assert-SafePath $path -Readable
    $configuration = [IO.File]::ReadAllText($path) | ConvertFrom-Json -DateKind String
    if ($null -eq $configuration) { return }
    if ($configuration -isnot [pscustomobject] -or @($configuration.PSObject.Properties).Count -ne 2 -or
        $configuration.issuerSha256 -isnot [string] -or $configuration.issuerSha256 -cnotmatch '\A[a-f0-9]{64}\z' -or
        $configuration.proofOrigin -isnot [string]) { throw 'lti-local-configuration-invalid' }
    $null = Get-LtiPilotProofOrigin $configuration.proofOrigin
    $configuration
}

function Read-ExamLabLtiProof([string]$Path) {
    Assert-SafePath $Path
    $proof = [IO.File]::ReadAllText($Path) | ConvertFrom-Json -DateKind String
    if ($proof.Schema -ne 1 -or $proof.KeyName -cnotmatch '\AExamLab-Lti-[a-f0-9]{32}\z' -or
        $proof.GuestSid -cnotmatch '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\z' -or
        $proof.GuestSessionId -cnotmatch '\A[a-f0-9]{64}\z' -or
        [IO.Path]::GetFileName($Path) -cne "lti-proof-$($proof.GuestSessionId).json" -or
        $proof.DeviceId -cnotmatch '\A[A-Za-z0-9._-]{1,64}\z' -or
        $proof.ExamId -cnotmatch '\A[A-Za-z0-9._-]{1,64}\z' -or
        ($proof.Revision -isnot [int] -and $proof.Revision -isnot [long]) -or $proof.Revision -lt 1 -or
        $proof.BootUtc -cnotmatch '\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z\z' -or
        $proof.Installed -isnot [bool] -or $proof.Retired -isnot [bool] -or
        ($proof.CertificateSha256 -and $proof.CertificateSha256 -cnotmatch '\A[A-F0-9]{64}\z') -or
        ($proof.Csr -and ($proof.Csr -isnot [string] -or $proof.Csr.Length -gt 8192))) {
        throw 'lti-local-proof-invalid'
    }
    $proof
}

function Test-ExamLabLtiProofOwner($Proof, $Guest) {
    return ($Proof -and $Guest -and $Proof.DeviceId -ceq $Guest.DeviceId -and $Proof.ExamId -ceq $Guest.ExamId -and
        $Proof.Revision -eq $Guest.Revision -and $Proof.BootUtc -ceq $Guest.BootUtc -and
        $Proof.GuestSessionId -ceq $Guest.GuestSessionId -and $Proof.GuestSid -ceq $Guest.GuestSid)
}

function Clear-ExamLabLtiProofsUnderLock([string]$BootUtc, $Guest, [switch]$GuestAbsent, [switch]$All) {
    $provider = [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
    $openOptions = [Security.Cryptography.CngKeyOpenOptions]::MachineKey -bor [Security.Cryptography.CngKeyOpenOptions]::Silent
    foreach ($file in Get-ChildItem -LiteralPath $script:DataRoot -Filter 'lti-proof-*.json' -Force) {
        if ($file.Name -cnotmatch '\Alti-proof-[a-f0-9]{64}\.json\z') { continue }
        try {
            $proof = Read-ExamLabLtiProof $file.FullName
            if ($All -or $GuestAbsent -or $proof.BootUtc -cne $BootUtc -or
                ($Guest -and -not (Test-ExamLabLtiProofOwner $proof $Guest))) {
                Remove-LtiPilotProof $proof $script:LtiUserPolicy $file.FullName $provider $openOptions
            } elseif ($proof.Retired -and $proof.CertificateSha256) {
                Remove-LtiPilotProof $proof $script:LtiUserPolicy $file.FullName $provider $openOptions -RetainRecord
            }
        } catch { Write-Warning 'Не завершена очистка локального сертификата Guest. Защищённая запись сохранена.' }
    }
}

function Get-ExamLabLtiGuest($Configuration, $Assignment, [string]$LocalGeneration, [string]$GuestSessionId) {
    if ($Assignment.mode -cne 'exam' -or $Assignment.examId -clike 'file-trace-*') { return }
    $state = Read-ControllerState $script:ControllerStateFile $Configuration.deviceId
    if ($state.LocalGeneration -cne $LocalGeneration -or -not (Test-ControllerActiveExam $state) -or
        $state.Assignment.revision -ne $Assignment.revision -or $state.Assignment.examId -cne $Assignment.examId) { return }
    $guest = Get-ExamLabControllerGuestBinding
    if (-not $guest -or $guest.Revision -ne $Assignment.revision -or $guest.GuestSessionId -cne $GuestSessionId) { return }
    [pscustomobject]@{
        DeviceId=$Configuration.deviceId; ExamId=$Assignment.examId; Revision=$Assignment.revision
        BootUtc=$guest.BootUtc; GuestSessionId=$guest.GuestSessionId; GuestSid=$guest.GuestSid
    }
}

function Get-ExamLabLtiProofRequest($Guest, [string]$StatePath, $Provider, $OpenOptions) {
    $proof = if (Test-ExistingFile $StatePath) { Read-ExamLabLtiProof $StatePath }
    if ($proof) {
        if (-not (Test-ExamLabLtiProofOwner $proof $Guest)) { throw 'lti-local-proof-conflict' }
        if ($proof.Installed -and $proof.ExpiresUtc -and
            [DateTimeOffset]::Parse($proof.ExpiresUtc) -le [DateTimeOffset]::UtcNow.AddMinutes(3)) {
            # Сохраняем ключ и старый сертификат до подтверждённой замены.
            $proof.Installed = $false
            Write-ControllerJson $StatePath $proof
        }
        if ($proof.Installed -or $proof.Retired -or
            ($proof.RetryUtc -and [DateTimeOffset]::Parse($proof.RetryUtc) -gt [DateTimeOffset]::UtcNow)) { return }
    } else {
        $proof = [pscustomobject][ordered]@{
            Schema=1; KeyName=('ExamLab-Lti-' + [Guid]::NewGuid().ToString('N'))
            DeviceId=$Guest.DeviceId; ExamId=$Guest.ExamId; Revision=$Guest.Revision
            BootUtc=$Guest.BootUtc; GuestSessionId=$Guest.GuestSessionId; GuestSid=$Guest.GuestSid
            Csr=$null; RetryUtc=$null; ExpiresUtc=$null; CertificateSha256=$null; PolicyValue=$null
            Installed=$false; Retired=$false
        }
        Write-ControllerJson $StatePath $proof
    }
    if (-not $proof.Csr) {
        $key = if (Test-LtiMachineKey $proof.KeyName $Provider $OpenOptions) {
            [Security.Cryptography.CngKey]::Open($proof.KeyName, $Provider, $OpenOptions)
        } else { New-LtiMachineKey $proof.KeyName $Provider }
        try {
            Initialize-LtiPilotNative
            Set-LtiPilotKeyAccess $key
            $proof.Csr = New-LtiCertificateRequest $key
        } finally { $key.Dispose() }
    } elseif (-not (Test-LtiMachineKey $proof.KeyName $Provider $OpenOptions)) {
        throw 'lti-local-proof-key-missing'
    }
    $proof.RetryUtc = [DateTimeOffset]::UtcNow.AddSeconds(30).ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    Write-ControllerJson $StatePath $proof
    $proof
}

function Complete-ExamLabLtiProof($Issued, $Policy, $Guest, $Proof, [string]$StatePath,
    $Provider, $OpenOptions, [scriptblock]$ReadGuest) {
    $certificate = [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificate($Issued.Leaf)
    try {
        $issuer = [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificate($Issued.Issuer)
        try {
            Assert-LtiPilotCertificate $certificate $issuer $Policy.issuerSha256 'ExamLab Guest'
            if (($certificate.NotAfter - $certificate.NotBefore).TotalMinutes -gt 17) { throw 'lti-certificate-lifetime-invalid' }
            Initialize-LtiPilotNative
            $mutationStarted = $false
            try {
                $Proof.ExpiresUtc = [DateTimeOffset]::new($certificate.NotAfter).ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture)
                $inputs = @($Proof, $Guest, $certificate, $issuer, $Policy.proofOrigin, $script:LtiUserPolicy,
                    $StatePath, $Provider, $OpenOptions)
                Install-LtiPilotGuestCertificate @inputs -MutationStarted ([ref]$mutationStarted)
                if (-not (Test-ExamLabLtiProofOwner $Proof (& $ReadGuest))) { throw 'lti-guest-changed' }
                $key = [Security.Cryptography.CngKey]::Open($Proof.KeyName, $Provider, $OpenOptions)
                try { Set-LtiPilotKeyAccess $key $Guest.GuestSid } finally { $key.Dispose() }
                if (-not (Test-ExamLabLtiProofOwner $Proof (& $ReadGuest))) { throw 'lti-guest-changed' }
                $Proof.Installed = $true
                Write-ControllerJson $StatePath $Proof
            } catch {
                if ($mutationStarted) {
                    $Proof.Retired = $true
                    try {
                        try { Write-ControllerJson $StatePath $Proof }
                        finally { Remove-LtiPilotProof $Proof $script:LtiUserPolicy $StatePath $Provider $OpenOptions -RetainRecord }
                    }
                    catch { Write-Warning 'Не завершена очистка локального сертификата Guest. Защищённая запись сохранена.' }
                }
                throw
            }
        } finally { $issuer.Dispose() }
    } finally { $certificate.Dispose() }
}

function Invoke-ExamLabLtiClient($Client, $Configuration, $Assignment, $Observation, [string]$LocalGeneration,
    [string]$BootUtc) {
    $readiness = $Observation.Readiness
    if ($Assignment.mode -cne 'exam' -or -not $readiness -or -not $readiness.machineReady -or -not $readiness.guestSessionId -or
        $readiness.revision -ne $Assignment.revision -or $readiness.bootUtc -cne $BootUtc) { return }
    $policy = Read-ExamLabLtiConfiguration
    if (-not $policy) { return }
    Assert-SafePath $script:DataRoot
    $lockPath = Join-Path $script:DataRoot 'operation.lock'
    Assert-SafePath $lockPath
    $provider = [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
    $openOptions = [Security.Cryptography.CngKeyOpenOptions]::MachineKey -bor [Security.Cryptography.CngKeyOpenOptions]::Silent
    $getGuest = { Get-ExamLabLtiGuest $Configuration $Assignment $LocalGeneration $readiness.guestSessionId }
    $lock = Open-ExamLabModeLock $lockPath
    try {
        $guest = & $getGuest
        if (-not $guest -or $guest.BootUtc -cne $BootUtc) { return }
        Clear-ExamLabLtiProofsUnderLock $BootUtc $guest
        $path = Join-Path $script:DataRoot "lti-proof-$($guest.GuestSessionId).json"
        $request = Get-ExamLabLtiProofRequest $guest $path $provider $openOptions
        if (-not $request) { return }
    } finally { $lock.Dispose() }

    $issued = Invoke-ControllerLtiCertificate $Client $Configuration $request
    $lock = Open-ExamLabModeLock $lockPath
    try {
        $guest = & $getGuest
        if (-not (Test-ExamLabLtiProofOwner $request $guest) -or -not (Test-ExistingFile $path)) { return }
        $proof = Read-ExamLabLtiProof $path
        if ($proof.Installed -or $proof.Retired -or $proof.KeyName -cne $request.KeyName -or $proof.Csr -cne $request.Csr -or
            -not (Test-ExamLabLtiProofOwner $proof $guest)) { return }
        Complete-ExamLabLtiProof $issued $policy $guest $proof $path $provider $openOptions $getGuest
        'lti-installed'
    } finally { $lock.Dispose() }
}

function Clear-ExamLabLtiIdleProofs([string]$BootUtc) {
    if (-not @(Get-ChildItem -LiteralPath $script:DataRoot -Filter 'lti-proof-*.json' -Force).Count) { return }
    $lockPath = Join-Path $script:DataRoot 'operation.lock'
    Assert-SafePath $lockPath
    $lock = Open-ExamLabModeLock $lockPath
    try {
        $clearAll = $true
        try { $clearAll = -not (Read-ExamLabLtiConfiguration) }
        finally { Clear-ExamLabLtiProofsUnderLock $BootUtc -GuestAbsent:(Test-ControllerNoGuestSession) -All:$clearAll }
    } finally { $lock.Dispose() }
}
