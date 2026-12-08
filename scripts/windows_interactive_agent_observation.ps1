# Operator-only read-only observations of an actual signed Agent in an isolated VM.
# No installation, task start, credentials output, network request or release approval.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ExpectedOrigin,
    [Parameter(Mandatory)][ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+(?:-rc[0-9]+)?$')][string]$ExpectedVersion,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedSha256,
    [string]$PreviousObservation,
    [switch]$RequireReboot,
    [switch]$ConfirmDisposableVM
)
$ErrorActionPreference = 'Stop'
function Deny([string]$Code) {
    Write-Output ('BLOCKED: ' + $Code)
    exit 2
}
if ($env:CI -eq 'true' -or $env:GITHUB_ACTIONS -eq 'true') { Deny 'not_interactive_ci' }
if (!$ConfirmDisposableVM) { Deny 'explicit_disposable_vm_consent_required' }
if ($env:OS -cne 'Windows_NT') { Deny 'windows_only' }
if ($RequireReboot -and !$PreviousObservation) { Deny 'previous_observation_required' }
try {
    $uri = [Uri]$ExpectedOrigin
    if (!$uri.IsAbsoluteUri -or $uri.Scheme -cne 'https' -or $uri.UserInfo -or
        $uri.AbsolutePath -cne '/' -or $uri.Query -or $uri.Fragment -or
        $ExpectedOrigin -cne $uri.GetLeftPart([UriPartial]::Authority)) { Deny 'invalid_origin' }
    # Only literal private IPv4 / loopback test controller origins. Never prod.
    $ip = $null
    if ($uri.Host -cne 'localhost') {
        if (![Net.IPAddress]::TryParse($uri.Host, [ref]$ip) -or
            $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { Deny 'isolated_origin_required' }
        $b = $ip.GetAddressBytes()
        if (!($b[0] -eq 127 -or $b[0] -eq 10 -or
            ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
            ($b[0] -eq 192 -and $b[1] -eq 168))) { Deny 'isolated_origin_required' }
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    $session = [Diagnostics.Process]::GetCurrentProcess().SessionId
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
        $session -le 0 -or ![Environment]::UserInteractive) { Deny 'standard_interactive_user_required' }
    $logon = @($identity.Groups | ForEach-Object { $_.Value } | Where-Object { $_ -match '^S-1-5-5-\d+-\d+$' })
    if ($logon.Count -ne 1) { Deny 'unique_logon_identity_unavailable' }
    . (Join-Path $PSScriptRoot 'windows_interactive_vm_platform_validation.ps1')
    . (Join-Path $PSScriptRoot 'windows_interactive_vm_task_shape.ps1')
    $sys = Get-CimInstance Win32_ComputerSystem
    $os = Get-CimInstance Win32_OperatingSystem
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    $platform = Test-CommandCoreVmPlatform -OperatingSystem $env:OS -BuildNumber ([string]$os.BuildNumber) -ProductType ([string]$os.ProductType) -CpuArchitecture ([string]$cpu.Architecture) -Manufacturer ([string]$sys.Manufacturer) -Model ([string]$sys.Model) -Native64Bit ([Environment]::Is64BitOperatingSystem -and [Environment]::Is64BitProcess)
    if ($platform -cne 'valid') { Deny $platform }
    function Read-LocalJson([string]$Path) {
        $item = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $item.Length -le 0 -or $item.Length -gt 1048576) { Deny 'invalid_local_record' }
        return (Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json)
    }
    function Hash-Text([string]$Value) {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Value)))).Replace('-','').ToLowerInvariant() }
        finally { $sha.Dispose() }
    }
    $local = [Environment]::GetFolderPath('LocalApplicationData')
    $root = Join-Path $local 'CommandCore\Agent'
    $stateRoot = Join-Path $local 'CommandCore\State'
    $binary = Join-Path $root ('releases\' + $ExpectedVersion + '\commandcore-agent.exe')
    $statePath = Join-Path $stateRoot 'agent.json'
    $active = Read-LocalJson (Join-Path $root 'active.json')
    $state = Read-LocalJson $statePath
    $health = Read-LocalJson (Join-Path $stateRoot 'health.json')
    if ($active.version -cne $ExpectedVersion -or $active.binary -cne $binary -or
        $active.state -cne $statePath -or
        $state.control_url -cne $ExpectedOrigin -or $state.agent_url -cne ('wss://' + $uri.Authority + '/agent') -or
        [string]$state.device_id -notmatch '^[a-fA-F0-9-]{36}$' -or
        $health.device_id -cne $state.device_id -or $health.version -cne $ExpectedVersion -or
        $health.implementation -cne 'rust' -or $health.connected -isnot [bool] -or !$health.connected) { Deny 'agent_identity_or_health_mismatch' }
    $item = Get-Item -LiteralPath $binary
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedSha256) { Deny 'installed_binary_mismatch' }
    $user = $identity.Name.Substring($identity.Name.LastIndexOf('\') + 1)
    $aliases = @($identity.Name,$identity.User.Value,$user,([Environment]::MachineName + '\' + $user),('.\' + $user))
    $launcher = Join-Path $root 'run-agent.ps1'
    $expectedArgs = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $launcher + '"'
    $task = Get-ScheduledTask -TaskName 'CommandCore Agent' -TaskPath '\' -ErrorAction Stop
    if ((Test-CommandCoreVmTaskShape -Task $task -AllowedUsers $aliases -ExpectedDescription 'Managed by CommandCore user installer' -ExpectedArguments $expectedArgs) -cne 'owned' -or
        [string]$task.State -cne 'Running') { Deny 'expected_agent_task_not_running' }
    $pidValue = [int]$health.pid
    if ($pidValue -le 0) { Deny 'invalid_health_pid' }
    $process = Get-Process -Id $pidValue -ErrorAction Stop
    $native = Get-CimInstance Win32_Process -Filter ('ProcessId = ' + $pidValue)
    $owner = Invoke-CimMethod -InputObject $native -MethodName GetOwnerSid
    if ($owner.ReturnValue -ne 0 -or $owner.Sid -cne $identity.User.Value -or
        $process.SessionId -ne $session -or $process.Path -ine $binary) { Deny 'agent_process_identity_mismatch' }
    $started = ([DateTimeOffset]$process.StartTime).ToUnixTimeMilliseconds()
    $taskStart = ([DateTimeOffset](Get-ScheduledTaskInfo -TaskName 'CommandCore Agent' -TaskPath '\').LastRunTime).ToUnixTimeMilliseconds()
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $observed = [double]$health.observed_at_unix * 1000
    $boot = ([DateTimeOffset]$os.LastBootUpTime).ToUnixTimeMilliseconds()
    if ([double]::IsNaN($observed) -or [double]::IsInfinity($observed) -or $taskStart -lt $boot -or
        $started -lt ($taskStart - 2000) -or $observed -lt ($started - 2000) -or $observed -gt ($now + 2000) -or
        $process.HasExited) { Deny 'agent_observation_stale_or_inconsistent' }
    $receipt = [ordered]@{
        schema_version=1; status='LOCAL_OBSERVATION_ONLY'; origin=$ExpectedOrigin; version=$ExpectedVersion
        artifact_sha256=$ExpectedSha256; user_sha256=(Hash-Text $identity.User.Value)
        logon_sha256=(Hash-Text $logon[0]); device_sha256=(Hash-Text ([string]$state.device_id))
        boot_ms=$boot; captured_ms=$now; process_started_ms=$started; task_started_ms=$taskStart
        new_logon_observed=$false; reboot_observed=$false
        server_connectivity_independently_verified=$false; release_accepted=$false
    }
    if ($PreviousObservation) {
        $before = Read-LocalJson $PreviousObservation
        if ($before.schema_version -ne 1 -or $before.status -cne 'LOCAL_OBSERVATION_ONLY' -or
            $before.origin -cne $receipt.origin -or $before.version -cne $receipt.version -or
            $before.artifact_sha256 -cne $receipt.artifact_sha256 -or
            $before.user_sha256 -cne $receipt.user_sha256 -or $before.device_sha256 -cne $receipt.device_sha256 -or
            $before.logon_sha256 -eq $receipt.logon_sha256 -or [long]$before.captured_ms -ge $now -or
            $taskStart -le [long]$before.captured_ms -or $started -le [long]$before.captured_ms) { Deny 'new_logon_or_identity_not_observed' }
        $receipt.new_logon_observed = $true
        $receipt.reboot_observed = $boot -gt [long]$before.boot_ms
        if ($RequireReboot -and !$receipt.reboot_observed) { Deny 'reboot_not_observed' }
    }
    $receipt | ConvertTo-Json -Compress
} catch {
    # Do not expose credentials, account identifiers, paths or raw exceptions.
    Deny 'local_agent_observation_failed'
}
