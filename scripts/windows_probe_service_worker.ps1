# Invoked only by the disposable runner SCM fixture, with a real local user token.
param(
    [Parameter(Mandatory=$true)][string]$FixtureRoot,
    [Parameter(Mandatory=$true)][string]$ExpectedSid,
    [Parameter(Mandatory=$true)][ValidateSet('owner-running','owner-stopped','owner-policy-denied','wrong-service','foreign-no-key','foreign-pipe-denied')][string]$Mode,
    [uint32]$ServicePid = 0
)
$ErrorActionPreference = 'Stop'
function Assert-AccessDenied([scriptblock]$operation) {
    try { & $operation; throw 'Expected access denied' }
    catch {
        $err = $_.Exception
        while ($err.InnerException) { $err = $err.InnerException }
        if ($err -isnot [UnauthorizedAccessException]) { throw }
    }
}
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($identity.User.Value -cne $ExpectedSid -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 11 }
    $exe = Join-Path $FixtureRoot 'windows_helper_probe_service.exe'
    $key = Join-Path $FixtureRoot 'helper.key'
    Assert-AccessDenied { [IO.File]::Open($exe,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::ReadWrite).Dispose() }
    Assert-AccessDenied { [IO.File]::Open($key,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::ReadWrite).Dispose() }
    $protectedJobFile = Join-Path $FixtureRoot 'job-fixture.txt'
    Assert-AccessDenied { [IO.File]::OpenRead($protectedJobFile).Dispose() }
    foreach ($name in @('owner-job-public.bin','owner-job-request.json','owner-job-admission.json','owner-job-ledger.txt','owner-job-mode.txt')) {
        $protected = Join-Path $FixtureRoot $name
        Assert-AccessDenied { [IO.File]::Open($protected,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite).Dispose() }
        Assert-AccessDenied { [IO.File]::Open($protected,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::ReadWrite).Dispose() }
    }
    $policy = Join-Path $FixtureRoot 'owner.sid'
    Assert-AccessDenied { [IO.File]::Open($policy,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::ReadWrite).Dispose() }
    if ($Mode -eq 'foreign-no-key') {
        Assert-AccessDenied { [IO.File]::OpenRead($key).Dispose() }
        exit 0
    }
    $keyFile = [IO.File]::OpenRead($key)
    try { if ($keyFile.Length -ne 48) { exit 12 } } finally { $keyFile.Dispose() }
    $arg = if ($Mode -eq 'foreign-pipe-denied') { '--pipe-denied' } elseif ($Mode -eq 'wrong-service') { '--wrong-service' } else { '--probe' }
    # A credential-launched worker need not share the runner's console or
    # interactive desktop. Start the native child without a console and keep
    # its actual signed 32-bit exit code (including Windows loader failures).
    function Invoke-NativeFixture([string]$argument) {
        $info = New-Object System.Diagnostics.ProcessStartInfo
        $info.FileName = $exe
        $info.Arguments = $argument
        $info.WorkingDirectory = $FixtureRoot
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $process = [Diagnostics.Process]::Start($info)
        try {
            if (-not $process.WaitForExit(10000)) {
                $process.Kill()
                $process.WaitForExit()
                return 13
            }
            return [int]$process.ExitCode
        } finally { $process.Dispose() }
    }
    # Distinguish an executable/loader failure from an IPC failure before
    # contacting the service. The native fixture independently checks its SID.
    $identityCode = Invoke-NativeFixture ('--check-user ' + $ExpectedSid)
    if ($identityCode -ne 42) {
        if ($identityCode -eq 0) { exit 16 }
        exit $identityCode
    }
    if ((Invoke-NativeFixture '--job-fixture-check') -ne 44) { exit 17 }
    if ($Mode -in @('owner-running','foreign-pipe-denied')) {
        if ($ServicePid -eq 0) { exit 18 }
        $checkMode = if ($Mode -eq 'owner-running') { '--process-access-owner' } else { '--process-access-foreign' }
        $accessCode = Invoke-NativeFixture ($checkMode + ' ' + $ServicePid)
        if ($accessCode -ne 0) { exit $accessCode }
    } elseif ($ServicePid -ne 0) { exit 18 }
    $actual = Invoke-NativeFixture $arg
    $expected = if ($Mode -eq 'owner-stopped') { 1 } elseif ($Mode -eq 'owner-policy-denied') { 27 } elseif ($Mode -eq 'wrong-service') { 34 } else { 0 }
    if ($actual -ne $expected) {
        if ($actual -eq 0) { exit 14 }
        exit $actual
    }
    exit 0
} catch {
    # Never output the fixture key, password, or the exception's command text.
    exit 15
}
