# Invoked only by the disposable runner SCM fixture, with a real local user token.
param(
    [Parameter(Mandatory=$true)][string]$FixtureRoot,
    [Parameter(Mandatory=$true)][string]$ExpectedSid,
    [Parameter(Mandatory=$true)][ValidateSet('owner-running','owner-stopped','owner-policy-denied','foreign-no-key','foreign-pipe-denied')][string]$Mode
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
    $policy = Join-Path $FixtureRoot 'owner.sid'
    Assert-AccessDenied { [IO.File]::Open($policy,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::ReadWrite).Dispose() }
    if ($Mode -eq 'foreign-no-key') {
        Assert-AccessDenied { [IO.File]::OpenRead($key).Dispose() }
        exit 0
    }
    $keyFile = [IO.File]::OpenRead($key)
    try { if ($keyFile.Length -ne 48) { exit 12 } } finally { $keyFile.Dispose() }
    $arg = if ($Mode -eq 'foreign-pipe-denied') { '--pipe-denied' } else { '--probe' }
    $process = Start-Process -FilePath $exe -ArgumentList $arg -PassThru -NoNewWindow
    try {
        if (-not $process.WaitForExit(10000)) { $process.Kill(); $process.WaitForExit(); exit 13 }
        $expected = if ($Mode -eq 'owner-stopped') { 1 } elseif ($Mode -eq 'owner-policy-denied') { 27 } else { 0 }
        if ($process.ExitCode -ne $expected) {
            if ($process.ExitCode -ge 20 -and $process.ExitCode -le 31) { exit $process.ExitCode }
            exit 14
        }
    } finally { $process.Dispose() }
    exit 0
} catch {
    # Never output the fixture key, password, or the exception's command text.
    exit 15
}
