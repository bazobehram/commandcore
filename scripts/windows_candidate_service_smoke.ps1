param(
    [Parameter(Mandatory=$true)][string]$Executable,
    [Parameter(Mandatory=$true)][string]$Client,
    [Parameter(Mandatory=$true)][switch]$ConfirmDisposableRunner
)
$ErrorActionPreference = 'Stop'
if (-not $ConfirmDisposableRunner -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_OS -cne 'Windows') {
    throw 'Disposable GitHub Windows runner required'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Elevated disposable runner required'
}
$Executable = (Resolve-Path -LiteralPath $Executable).Path
$Client = (Resolve-Path -LiteralPath $Client).Path
$systemDrive = (Get-CimInstance Win32_OperatingSystem).SystemDrive
$root = (& $Client '--root' | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Read-only system-volume ACL preflight failed; see the earlier sanitized runner ACL observation' }
$parent = Join-Path ($systemDrive + '\') 'CommandCore'
if ($root -cne (Join-Path $parent 'Helper')) { throw 'Unexpected candidate root' }
$name = 'CommandCoreWindowsHelperCandidate'
$exe = Join-Path $root 'commandcore-windows-helper-service.exe'
$probe = Join-Path $root 'windows_helper_candidate_probe.exe'
$binaryPath = '"' + $exe + '"'
$icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
$sc = Join-Path $env:SystemRoot 'System32\sc.exe'
$description = 'CC candidate CI ' + [Guid]::NewGuid().ToString('N')
$account = $null
$madeParent = $false
$madeRoot = $false
$madeService = $false
$files = @('commandcore-windows-helper-service.exe','windows_helper_candidate_probe.exe','owner.sid','helper.key','probe-policy.json','owner-job-public.bin','owner-job-admission.json','owner-job-ledger.txt')

function Get-Candidate { Get-CimInstance Win32_Service -Filter "Name='$name'" }
function Assert-OwnedService($service) {
    if (-not $service -or $service.Name -cne $name -or $service.PathName -cne $binaryPath -or $service.StartName -ne 'LocalSystem') {
        throw 'Unexpected service identity'
    }
}
function Wait-State([string]$state) {
    $controller = Get-Service -Name $name
    try {
        $controller.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]$state,[TimeSpan]::FromSeconds(20))
    } finally { $controller.Dispose() }
}
function Assert-NotLinked([string]$path) {
    if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Unexpected reparse point'
    }
}
function Set-Owner([string]$path) {
    & $icacls $path '/setowner' '*S-1-5-32-544' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Ownership setup failed' }
}
function Protect-Directory([string]$path) {
    Assert-NotLinked $path
    & $icacls $path '/inheritance:r' '/grant:r' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Directory DACL setup failed' }
    Set-Owner $path
    $acl = Get-Acl -LiteralPath $path
    $rules = $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
    if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544' -or $rules.Count -ne 2) {
        throw 'Unexpected directory DACL'
    }
    foreach ($rule in $rules) {
        if ($rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') -or $rule.AccessControlType -ne 'Allow' -or $rule.FileSystemRights -ne 'FullControl') {
            throw 'Unexpected directory rule'
        }
    }
}
function Grant-Read([string]$path,[string]$sid,[string]$rights) {
    & $icacls $path '/grant:r' ('*' + $sid + ':' + $rights) | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Selected user read ACL setup failed' }
}
function Invoke-Probe([string]$mode) {
    Assert-OwnedService (Get-Candidate)
    $p = Start-Process -FilePath $probe -ArgumentList @('--probe',$account.SID.Value,$mode) -Credential $credential -LoadUserProfile -WorkingDirectory $root -PassThru -ErrorAction Stop
    try {
        if (-not $p.WaitForExit(60000)) {
            $p.Kill()
            $p.WaitForExit()
            throw 'Candidate client timed out'
        }
        if ($p.ExitCode -ne 0) { throw ('Candidate client failed: ' + $mode + ' exit=' + $p.ExitCode) }
    } finally { $p.Dispose() }
}
function Copy-Verified([string]$source,[string]$target) {
    $hash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    Copy-Item -LiteralPath $source -Destination $target
    if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -cne $hash) { throw 'Candidate copy digest mismatch' }
}
if ((Test-Path -LiteralPath $parent) -or (Get-Candidate)) { throw 'Candidate test resource collision' }
try {
    New-Item -ItemType Directory -Path $parent | Out-Null
    $madeParent = $true
    Protect-Directory $parent
    New-Item -ItemType Directory -Path $root | Out-Null
    $madeRoot = $true
    Protect-Directory $root
    $user = 'cc' + [Guid]::NewGuid().ToString('N').Substring(0,10)
    if (Get-LocalUser -Name $user -ErrorAction SilentlyContinue) { throw 'Account collision' }
    $password = ConvertTo-SecureString ('aA1!' + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $account = New-LocalUser -Name $user -Password $password -AccountNeverExpires -Description $description
    if (@(Get-LocalGroupMember -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')) | Where-Object { $_.SID.Value -eq $account.SID.Value }).Count -ne 0) {
        throw 'Disposable worker unexpectedly belongs to Administrators'
    }
    $credential = [pscredential]::new("$env:COMPUTERNAME\$user",$password)
    Copy-Verified $Executable $exe
    Copy-Verified $Client $probe
    [IO.File]::WriteAllText((Join-Path $root 'owner.sid'),$account.SID.Value,[Text.Encoding]::ASCII)
    $key = [byte[]]::new(48)
    [Security.Cryptography.RandomNumberGenerator]::Fill($key)
    try { [IO.File]::WriteAllBytes((Join-Path $root 'helper.key'),$key) }
    finally { [Array]::Clear($key,0,$key.Length) }
    $policy = Join-Path $root 'probe-policy.json'
    $enabled = '{"schema_version":1,"remote_probes_enabled":true}'
    [IO.File]::WriteAllText($policy,$enabled,[Text.Encoding]::ASCII)
    # Ephemeral public key only; no private key is written or supplied to the worker.
    python -c 'import sys; from pathlib import Path; from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat; Path(sys.argv[1]).write_bytes(Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw,PublicFormat.Raw))' (Join-Path $root 'owner-job-public.bin')
    if ($LASTEXITCODE -ne 0) { throw 'Ephemeral owner public key setup failed' }
    [IO.File]::WriteAllText((Join-Path $root 'owner-job-admission.json'),'{"schema_version":1,"enabled":true,"device_id":"candidate-ci","audience":"candidate-ci"}',[Text.Encoding]::ASCII)
    $ledger = Join-Path $root 'owner-job-ledger.txt'
    $emptyLedger = "commandcore-owner-job-ledger-v1`n"
    [IO.File]::WriteAllText($ledger,$emptyLedger,[Text.Encoding]::ASCII)
    foreach ($file in $files) { Set-Owner (Join-Path $root $file) }
    foreach ($path in @($parent,$root,$exe,$probe)) { Grant-Read $path $account.SID.Value 'RX' }
    Grant-Read (Join-Path $root 'helper.key') $account.SID.Value 'R'
    $controller = New-Service -Name $name -BinaryPathName $binaryPath -StartupType Manual
    $madeService = $true
    $controller.Dispose()
    Assert-OwnedService (Get-Candidate)
    Start-Service -Name $name
    Wait-State 'Running'
    Invoke-Probe 'running'
    Write-Host 'PASS: actual candidate SCM startup and authenticated standard-user probe with fixed process identity'
    try {
        foreach ($disabled in @('{"schema_version":1,"remote_probes_enabled":false}','{}')) {
            [IO.File]::WriteAllText($policy,$disabled,[Text.Encoding]::ASCII)
            Wait-State 'Running'
            Invoke-Probe 'policy-denied'
        }
    } finally { [IO.File]::WriteAllText($policy,$enabled,[Text.Encoding]::ASCII) }
    Invoke-Probe 'running'
    Stop-Service -Name $name
    Wait-State 'Stopped'
    Invoke-Probe 'stopped'
    Start-Service -Name $name
    Wait-State 'Running'
    Invoke-Probe 'running'
    Stop-Service -Name $name
    Wait-State 'Stopped'
    if ([IO.File]::ReadAllText($ledger,[Text.Encoding]::ASCII) -cne $emptyLedger) {
        throw 'Probe unexpectedly changed durable owner-job ledger'
    }
    Write-Host 'PASS: candidate policy denial, restore, stop/restart and unchanged ledger'
} finally {
    try {
        if ($madeService) {
            $service = Get-Candidate
            Assert-OwnedService $service
            if ($service.State -ne 'Stopped') { Stop-Service -Name $name; Wait-State 'Stopped' }
            & $sc delete $name | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Candidate test service deletion failed' }
            $deadline = [DateTime]::UtcNow.AddSeconds(20)
            while ((Get-Candidate) -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 200 }
            if (Get-Candidate) { throw 'Candidate test service remains' }
        }
        if ($madeRoot) {
            Assert-NotLinked $parent
            Assert-NotLinked $root
            if ((Get-Acl -LiteralPath $root).GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544') { throw 'Unexpected cleanup owner' }
            foreach ($item in @(Get-ChildItem -LiteralPath $root -Force)) {
                if ($item.Name -cnotin $files -or $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected cleanup inventory' }
            }
            foreach ($file in $files) {
                $path = Join-Path $root $file
                if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
            }
            Remove-Item -LiteralPath $root
        }
        if ($madeParent) {
            Assert-NotLinked $parent
            if ((Get-Acl -LiteralPath $parent).GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544' -or @(Get-ChildItem -LiteralPath $parent -Force).Count -ne 0) {
                throw 'Unexpected candidate parent cleanup state'
            }
            Remove-Item -LiteralPath $parent
        }
    } finally {
        if ($account) {
            $local = Get-LocalUser -SID $account.SID -ErrorAction SilentlyContinue
            if ($local) {
                if ($local.Name -cne $account.Name -or $local.Description -cne $description) { throw 'Unexpected test account identity' }
                $profile = Get-CimInstance Win32_UserProfile -Filter "SID='$($account.SID.Value)'"
                $deadline = [DateTime]::UtcNow.AddSeconds(10)
                while ($profile -and $profile.Loaded -and [DateTime]::UtcNow -lt $deadline) {
                    Start-Sleep -Milliseconds 200
                    $profile = Get-CimInstance Win32_UserProfile -Filter "SID='$($account.SID.Value)'"
                }
                if ($profile) {
                    if ($profile.Loaded -or $profile.Special) { throw 'Unexpected test account profile state' }
                    Remove-CimInstance -InputObject $profile
                }
                Remove-LocalUser -SID $local.SID
                if (Get-LocalUser -SID $local.SID -ErrorAction SilentlyContinue) { throw 'Candidate test account remains' }
            }
        }
        $identity.Dispose()
    }
}
Write-Host 'PASS: disposable candidate service, account and exact test files removed'
