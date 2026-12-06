param(
    [Parameter(Mandatory=$true)][string]$Executable,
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
function Invoke-Probe([bool]$expected) {
    # The separate process verifies the signed response rather than just a pipe connection.
    $p = Start-Process -FilePath $exe -ArgumentList '--probe' -PassThru -NoNewWindow
    try {
        if (-not $p.WaitForExit(10000)) {
            $p.Kill()
            throw 'Probe client timed out'
        }
        if (($p.ExitCode -eq 0) -ne $expected) { throw 'Unexpected probe result' }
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
    Copy-Item -LiteralPath $Executable -Destination $exe
    [IO.File]::WriteAllText((Join-Path $root 'owner.sid'),$identity.User.Value,[Text.Encoding]::ASCII)
    $key = [byte[]]::new(48)
    [Security.Cryptography.RandomNumberGenerator]::Fill($key)
    [IO.File]::WriteAllBytes((Join-Path $root 'helper.key'),$key)
    [Array]::Clear($key,0,$key.Length)
    $controller = New-Service -Name $name -BinaryPathName $binaryPath -StartupType Manual
    $controller.Dispose()
    Assert-Owned (Get-Fixture)
    Start-Service -Name $name
    Wait-State 'Running'
    Invoke-Probe $true
    Write-Host 'PASS: actual LocalSystem SCM service and authenticated probe'
    Stop-Service -Name $name
    Wait-State 'Stopped'
    Invoke-Probe $false
    Write-Host 'PASS: stopped service cannot answer'
    Start-Service -Name $name
    Wait-State 'Running'
    Invoke-Probe $true
    Write-Host 'PASS: SCM restart and authenticated probe'
} finally {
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
    $identity.Dispose()
}
Write-Host 'PASS: SCM fixture removed'
