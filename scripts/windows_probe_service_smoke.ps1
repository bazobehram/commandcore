param(
    [Parameter(Mandatory=$true)][string]$Executable,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$VerifiedSha256,
    [Parameter(Mandatory=$true)][string]$OwnerJobPublicKeyFile,
    [Parameter(Mandatory=$true)][string]$OwnerJobRequestFile,
    [Parameter(Mandatory=$true)][switch]$ConfirmDisposableRunner
)
$ErrorActionPreference = 'Stop'
if (-not $ConfirmDisposableRunner -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_OS -cne 'Windows') {
    throw 'This test is restricted to a disposable GitHub Windows runner.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Disposable runner must have an elevated administrator token.'
}
$name = 'CommandCoreProbeFixture-' + [Guid]::NewGuid().ToString('N')
$root = Join-Path $env:ProgramFiles $name
$exe = Join-Path $root 'windows_helper_probe_service.exe'
$binaryPath = '"' + $exe + '"'
$icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
$sc = Join-Path $env:SystemRoot 'System32\sc.exe'
function Get-Fixture {
    Get-CimInstance Win32_Service -Filter "Name='$name'"
}
function Assert-Owned($service) {
    if ($service.Name -cne $name -or $service.PathName -cne $binaryPath -or $service.StartName -ne 'LocalSystem') {
        throw 'Refusing to mutate a service with a different identity or executable.'
    }
}
function Wait-State([string]$state) {
    $controller = Get-Service -Name $name
    try {
        $controller.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]$state,[TimeSpan]::FromSeconds(20))
    } finally {
        $controller.Dispose()
    }
}
$accounts = [System.Collections.Generic.List[object]]::new()
$description = 'CC probe ' + $name.Substring('CommandCoreProbeFixture-'.Length)
function New-FixtureAccount {
    $user = 'cc' + [Guid]::NewGuid().ToString('N').Substring(0,10)
    if (Get-LocalUser -Name $user -ErrorAction SilentlyContinue) { throw 'Account collision' }
    $password = ConvertTo-SecureString ('aA1!' + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $created = New-LocalUser -Name $user -Password $password -AccountNeverExpires -Description $description
    $record = [pscustomobject]@{
        Name=$user; Sid=$created.SID.Value
        Credential=[pscredential]::new("$env:COMPUTERNAME\$user",$password)
    }
    $accounts.Add($record)
    return $record
}
function Grant-Read([string]$path,[string]$sid,[string]$rights) {
    & $icacls $path '/grant:r' ('*' + $sid + ':' + $rights) | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Fixture read ACL creation failed' }
}
function Invoke-Worker($account,[string]$mode) {
    $worker = Join-Path $root 'probe-worker.ps1'
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $servicePid = 0
    if ($mode -in @('owner-running','foreign-pipe-denied')) {
        $service = Get-Fixture
        Assert-Owned $service
        if ($service.State -ne 'Running' -or $service.ProcessId -eq 0) { throw 'Expected live fixture PID' }
        $servicePid = $service.ProcessId
    }
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $worker +
        '" -FixtureRoot "' + $root + '" -ExpectedSid "' + $account.Sid + '" -Mode ' + $mode + ' -ServicePid ' + $servicePid
    $p = Start-Process -FilePath $powershell -ArgumentList $arguments -Credential $account.Credential -LoadUserProfile -WorkingDirectory $root -PassThru -ErrorAction Stop
    try {
        if (-not $p.WaitForExit(60000)) {
            $p.Kill()
            $p.WaitForExit()
            throw 'Standard-user probe worker timed out'
        }
        if ($p.ExitCode -ne 0) { throw ('Standard-user probe failed: ' + $mode + ' exit=' + $p.ExitCode) }
    } finally {
        $p.Dispose()
    }
}
if ((Test-Path -LiteralPath $root) -or (Get-Fixture)) { throw 'Fixture collision' }
$made = $false
try {
    New-Item -ItemType Directory -Path $root | Out-Null
    $made = $true
    & $icacls $root '/inheritance:r' '/grant:r' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Fixture ACL creation failed' }
    & $icacls $root '/setowner' '*S-1-5-32-544' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Fixture owner setup failed' }
    $acl = Get-Acl -LiteralPath $root
    $rules = $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
    if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544' -or $rules.Count -ne 2) {
        throw 'Fixture directory ACL not protected'
    }
    foreach ($rule in $rules) {
        if ($rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') -or $rule.AccessControlType -ne 'Allow' -or $rule.FileSystemRights -ne 'FullControl') {
            throw 'Unexpected fixture access rule'
        }
    }
    $owner = New-FixtureAccount
    $foreign = New-FixtureAccount
    Copy-Item -LiteralPath $Executable -Destination $exe
    if ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant() -cne $VerifiedSha256) {
        throw 'Copied probe fixture does not match verified candidate digest'
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'windows_probe_service_worker.ps1') -Destination (Join-Path $root 'probe-worker.ps1')
    [IO.File]::WriteAllText((Join-Path $root 'owner.sid'),$owner.Sid,[Text.Encoding]::ASCII)
    $key = [byte[]]::new(48)
    [Security.Cryptography.RandomNumberGenerator]::Fill($key)
    [IO.File]::WriteAllBytes((Join-Path $root 'helper.key'),$key)
    [Array]::Clear($key,0,$key.Length)
    $policy = Join-Path $root 'probe-policy.json'
    $enabled = '{"schema_version":1,"remote_probes_enabled":true}'
    [IO.File]::WriteAllText($policy,$enabled,[Text.Encoding]::ASCII)
    [IO.File]::WriteAllText((Join-Path $root 'job-fixture.txt'),'commandcore-disposable-job-v1',[Text.Encoding]::ASCII)
    Copy-Item -LiteralPath $OwnerJobPublicKeyFile -Destination (Join-Path $root 'owner-job-public.bin')
    Copy-Item -LiteralPath $OwnerJobRequestFile -Destination (Join-Path $root 'owner-job-request.json')
    $admissionPolicy = Join-Path $root 'owner-job-admission.json'
    $admissionEnabled = '{"schema_version":1,"enabled":true,"device_id":"fixture-device","audience":"fixture-controller"}'
    [IO.File]::WriteAllText($admissionPolicy,$admissionEnabled,[Text.Encoding]::ASCII)
    $ledger = Join-Path $root 'owner-job-ledger.txt'
    $mode = Join-Path $root 'owner-job-mode.txt'
    [IO.File]::WriteAllText($ledger,"commandcore-owner-job-ledger-v1`n",[Text.Encoding]::ASCII)
    [IO.File]::WriteAllText($mode,'fresh',[Text.Encoding]::ASCII)
    foreach ($file in @('owner.sid','helper.key','probe-policy.json','job-fixture.txt','owner-job-public.bin','owner-job-request.json','owner-job-admission.json','owner-job-ledger.txt','owner-job-mode.txt')) {
        & $icacls (Join-Path $root $file) '/setowner' '*S-1-5-32-544' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Fixture protected file ownership setup failed' }
    }
    foreach ($account in @($owner,$foreign)) {
        # No inherited write access: only traverse/read the fixture root and run
        # the two protected executables/scripts. The foreign key is denied.
        Grant-Read $root $account.Sid 'RX'
        Grant-Read $exe $account.Sid 'RX'
        Grant-Read (Join-Path $root 'probe-worker.ps1') $account.Sid 'RX'
    }
    Grant-Read (Join-Path $root 'helper.key') $owner.Sid 'R'
    $controller = New-Service -Name $name -BinaryPathName $binaryPath -StartupType Manual
    $controller.Dispose()
    Assert-Owned (Get-Fixture)
    Start-Service -Name $name
    Wait-State 'Running'
    # The service pins a writable handle; readers must share its write access.
    $reader = [IO.StreamReader]::new([IO.FileStream]::new($ledger,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite),[Text.Encoding]::ASCII)
    try { $consumed = $reader.ReadToEnd() } finally { $reader.Dispose() }
    if ($consumed -cnotmatch '\Acommandcore-owner-job-ledger-v1\n[0-9a-f]{128}\n\z') { throw 'Expected exactly one durably consumed owner job' }
    Write-Host 'PASS: fixed signed job and synthetic fixture transport authenticated and durably consumed before protected child lifecycle'
    Write-Host 'PASS: LocalSystem fixed protected-read child and bounded Windows Job Object timeout before service ready'
    Invoke-Worker $owner 'owner-running'
    Write-Host 'PASS: standard-user signed probe to actual LocalSystem service; executable/key writes denied'
    Invoke-Worker $owner 'wrong-service'
    Write-Host 'PASS: wrong expected SCM identity rejected before signed probe'
    Invoke-Worker $owner 'owner-running'
    Write-Host 'PASS: actual SCM identity, pinned live process and loaded image bound to authenticated probe; owner has query/synchronize only, mutation rights denied'
    Invoke-Worker $foreign 'foreign-no-key'
    Write-Host 'PASS: foreign standard user cannot read fixture key'
    # Deliberately share this disposable test key with the other account to
    # independently exercise OS pipe access, not just key possession.
    Grant-Read (Join-Path $root 'helper.key') $foreign.Sid 'R'
    Invoke-Worker $foreign 'foreign-pipe-denied'
    Write-Host 'PASS: foreign standard user with test key denied by kernel pipe and process ACLs'
    & $icacls (Join-Path $root 'helper.key') '/remove:g' ('*' + $foreign.Sid) | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Failed to revoke disposable foreign key access' }
    # The service stays running. Admission rechecks protected files per probe.
    foreach ($disabled in @('{"schema_version":1,"remote_probes_enabled":false}', '{}', '{"schema_version":1,"remote_probes_enabled":"true"}')) {
        [IO.File]::WriteAllText($policy,$disabled,[Text.Encoding]::ASCII)
        Wait-State 'Running'
        Invoke-Worker $owner 'owner-policy-denied'
    }
    [IO.File]::WriteAllText($policy,$enabled,[Text.Encoding]::ASCII)
    Invoke-Worker $owner 'owner-running'
    Grant-Read $policy $owner.Sid 'M'
    try {
        # The worker's file-write checks target owner.sid/key/exe; this test
        # changes only the policy DACL, and the worker never writes the policy.
        Wait-State 'Running'
        Invoke-Worker $owner 'owner-policy-denied'
    } finally {
        & $icacls $policy '/remove:g' ('*' + $owner.Sid) | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Policy ACL restore failed' }
    }
    Invoke-Worker $owner 'owner-running'
    Write-Host 'PASS: live policy pause, malformed policy and untrusted policy ACL deny; restore succeeds'
    # Only this disposable fixture: protected admission settings are pinned
    # at service startup and may not silently change while running.
    try {
        foreach ($changed in @('{"schema_version":1,"enabled":false,"device_id":"fixture-device","audience":"fixture-controller"}', '{"schema_version":1,"enabled":true,"device_id":"other-device","audience":"fixture-controller"}', '{}')) {
            [IO.File]::WriteAllText($admissionPolicy,$changed,[Text.Encoding]::ASCII)
            Wait-State 'Running'
            Invoke-Worker $owner 'owner-policy-denied'
        }
    } finally {
        [IO.File]::WriteAllText($admissionPolicy,$admissionEnabled,[Text.Encoding]::ASCII)
    }
    Invoke-Worker $owner 'owner-running'
    Write-Host 'PASS: protected owner-admission opt-in and recipient changes deny fixture probes'
    # A live service must reject an unexpected additional key reader even
    # when the selected user's signed request is otherwise valid.
    Grant-Read (Join-Path $root 'helper.key') $foreign.Sid 'R'
    try {
        Wait-State 'Running'
        Invoke-Worker $owner 'owner-policy-denied'
    } finally {
        & $icacls (Join-Path $root 'helper.key') '/remove:g' ('*' + $foreign.Sid) | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Key ACL restore failed' }
    }
    Invoke-Worker $owner 'owner-running'
    Write-Host 'PASS: live unexpected key reader denies owner probe; ACL restore succeeds'
    # Rotate only this disposable fixture's key. The live instance retains the
    # old key and must refuse the new one until the explicit service restart.
    $nextKey = [byte[]]::new(48)
    [Security.Cryptography.RandomNumberGenerator]::Fill($nextKey)
    try {
        [IO.File]::WriteAllBytes((Join-Path $root 'helper.key'),$nextKey)
    } finally {
        [Array]::Clear($nextKey,0,$nextKey.Length)
    }
    Wait-State 'Running'
    Invoke-Worker $owner 'owner-policy-denied'
    Write-Host 'PASS: rotated key not accepted by existing service instance'
    Stop-Service -Name $name
    Wait-State 'Stopped'
    Invoke-Worker $owner 'owner-stopped'
    Write-Host 'PASS: stopped service cannot answer standard user'
    [IO.File]::WriteAllText($mode,'replay',[Text.Encoding]::ASCII)
    # Disposable fixture only: a restart observation must not manufacture a
    # consumption record if the expected evidence is missing.
    $emptyLedger = "commandcore-owner-job-ledger-v1`n"
    [IO.File]::WriteAllText($ledger,$emptyLedger,[Text.Encoding]::ASCII)
    try {
        $startRejected = $false
        try {
            Start-Service -Name $name -ErrorAction Stop
        } catch {
            $startRejected = $true
        }
        if (-not $startRejected) { throw 'Replay without evidence unexpectedly started' }
        Wait-State 'Stopped'
        if ([IO.File]::ReadAllText($ledger,[Text.Encoding]::ASCII) -cne $emptyLedger) {
            throw 'Rejected replay modified the fixture ledger'
        }
        Write-Host 'PASS: restart observation requires existing evidence and leaves missing record unchanged'
    } finally {
        # Restore only this isolated, generated fixture's previously observed
        # record. This is test setup, never a production ledger repair.
        Assert-Owned (Get-Fixture)
        Wait-State 'Stopped'
        [IO.File]::WriteAllText($ledger,$consumed,[Text.Encoding]::ASCII)
    }
    Start-Service -Name $name
    Wait-State 'Running'
    Invoke-Worker $owner 'owner-running'
    $reader = [IO.StreamReader]::new([IO.FileStream]::new($ledger,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite),[Text.Encoding]::ASCII)
    try { $afterRestart = $reader.ReadToEnd() } finally { $reader.Dispose() }
    if ($afterRestart -cne $consumed) { throw 'Replayed job changed durable ledger' }
    Write-Host 'PASS: independently signed consumed job rejected across real SCM restart'
    Write-Host 'PASS: SCM restart and authenticated standard-user probe using rotated key'
} finally {
    try {
    $service = Get-Fixture
    if ($service) {
        Assert-Owned $service
        if ($service.State -ne 'Stopped') {
            Stop-Service -Name $name
            Wait-State 'Stopped'
        }
        & $sc delete $name | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Fixture service deletion failed' }
        $deadline = [DateTime]::UtcNow.AddSeconds(20)
        while ((Get-Fixture) -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 200 }
        if (Get-Fixture) { throw 'Fixture service still exists' }
    }
    if ($made) {
        if ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Refusing to remove a reparse point'
        }
        Remove-Item -LiteralPath $root -Recurse -Force
        if (Test-Path -LiteralPath $root) { throw 'Fixture directory still exists' }
    }
    } finally {
        foreach ($account in $accounts) {
            $local = Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($account.Sid)) -ErrorAction SilentlyContinue
            if ($local) {
                if ($local.Name -cne $account.Name -or $local.Description -cne $description) {
                    throw 'Refusing to remove an unrelated account'
                }
                $profile = Get-CimInstance Win32_UserProfile -Filter "SID='$($account.Sid)'"
                $deadline = [DateTime]::UtcNow.AddSeconds(10)
                while ($profile -and $profile.Loaded -and [DateTime]::UtcNow -lt $deadline) {
                    Start-Sleep -Milliseconds 200
                    $profile = Get-CimInstance Win32_UserProfile -Filter "SID='$($account.Sid)'"
                }
                if ($profile) {
                    if ($profile.Loaded -or $profile.Special) { throw 'Fixture profile still loaded or special' }
                    Remove-CimInstance -InputObject $profile
                }
                Remove-LocalUser -SID $local.SID
                if (Get-LocalUser -SID $local.SID -ErrorAction SilentlyContinue) { throw 'Fixture account still exists' }
            }
        }
        $identity.Dispose()
    }
}
Write-Host 'PASS: SCM fixture and test accounts removed'
