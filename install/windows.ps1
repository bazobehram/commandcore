# Native normal-user installer template. Release packaging pins the verifier
# hash from an independently verified signed manifest. Never execute a download
# before checking that pin. Windows acceptance is still required before release.
[CmdletBinding()]
param(
    [string]$Server = 'https://commandcore.example.com',
    [string]$ManifestUrl = '',
    [string]$ReleasePublicKey = '__COMMANDCORE_RELEASE_PUBLIC_KEY__',
    [string]$VerifierUrl = '__COMMANDCORE_VERIFIER_URL__',
    [string]$VerifierSha256 = '__COMMANDCORE_VERIFIER_SHA256__',
    [switch]$NoEnroll,
    [switch]$NoTask,
    [switch]$Upgrade,
    [switch]$PrepareFullControl,
    [switch]$NoFullControlPreparation,
    [string]$HelperBinary = '',
    [string]$OwnerSid = ''
)
$ErrorActionPreference = 'Stop'
function Get-ReleaseFile([string]$Url, [string]$Output) {
    $parsed = [Uri]$Url
    if ($parsed.Scheme -ne 'https' -or $parsed.UserInfo -or $parsed.Fragment) { throw 'Release download requires HTTPS without credentials.' }
    $curl = Get-Command curl.exe -ErrorAction Stop
    & $curl.Source --disable --globoff --proto '=https' --tlsv1.2 --happy-eyeballs-timeout-ms 250 --connect-timeout 15 --max-time 60 --max-filesize 134217728 --fail --silent --user-agent CommandCore-release-downloader/1 --output $Output --url $Url
    if ($LASTEXITCODE -ne 0) {
        $stage = switch ($LASTEXITCODE) { 6 {'DNS'} 7 {'TCP'} 22 {'HTTP'} 28 {'deadline'} 35 {'TLS'} 60 {'TLS'} default {'transport'} }
        throw ('Release download failed: stage=' + $stage + ' curl_exit=' + $LASTEXITCODE)
    }
}
Set-StrictMode -Version Latest
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ($PrepareFullControl) {
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Installing the Windows Privileged Helper (-PrepareFullControl) requires an elevated Administrator session.'
    }
    if ([string]::IsNullOrWhiteSpace($OwnerSid)) {
        $loggedOn = (Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).UserName
        if ($loggedOn) {
            try {
                $OwnerSid = ([Security.Principal.NTAccount]::new($loggedOn)).Translate([Security.Principal.SecurityIdentifier]).Value
            } catch { }
        }
    }
    if ($OwnerSid -notmatch '^(S-1-5-21-|S-1-12-1-)\d+-\d+-\d+-\d+$') {
        throw 'A valid local/domain/cloud user SID (-OwnerSid) is required for FULL_CONTROL helper setup.'
    }
    $installDir = Join-Path $env:ProgramFiles 'CommandCore'
    $legacyHelperExe = Join-Path $installDir 'commandcore-windows-helper-service.exe'
    $unifiedAgentExe = Join-Path $installDir 'commandcore-agent.exe'
    $dataDir = Join-Path $env:ProgramData 'CommandCore'
    $icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
    $sc = Join-Path $env:SystemRoot 'System32\sc.exe'
    $svcName = 'CommandCorePrivilegedHelper'
    $useUnifiedSubcommand = $false
    $helperExe = $legacyHelperExe

    if ($HelperBinary) {
        $resolvedHelper = (Resolve-Path -LiteralPath $HelperBinary -ErrorAction Stop).Path
        New-Item -ItemType Directory -Path $installDir -Force | Out-Null
        if ([IO.Path]::GetFileName($resolvedHelper) -ieq 'commandcore-windows-helper-service.exe') {
            $helperExe = $legacyHelperExe
            $useUnifiedSubcommand = $false
        } else {
            $helperExe = $unifiedAgentExe
            $useUnifiedSubcommand = $true
        }
        Copy-Item -LiteralPath $resolvedHelper -Destination $helperExe -Force
    } elseif (Test-Path -LiteralPath $unifiedAgentExe -PathType Leaf) {
        $helperExe = $unifiedAgentExe
        $useUnifiedSubcommand = $true
    } elseif (-not (Test-Path -LiteralPath $legacyHelperExe -PathType Leaf)) {
        throw 'A verified CommandCore binary (-HelperBinary) is required for -PrepareFullControl.'
    }
    & $icacls $installDir '/inheritance:r' '/grant:r' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Failed to secure CommandCore helper directory ACL.' }
    & $icacls $installDir '/setowner' '*S-1-5-32-544' | Out-Null

    New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
    & $icacls $dataDir '/inheritance:r' '/grant:r' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Failed to secure CommandCore ProgramData directory ACL.' }
    & $icacls $dataDir '/setowner' '*S-1-5-32-544' | Out-Null

    $keyPath = Join-Path $dataDir 'helper.key'
    if (-not (Test-Path -LiteralPath $keyPath -PathType Leaf)) {
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        try {
            $bytes = New-Object byte[] 24
            $rng.GetBytes($bytes)
            $hexKey = -join ($bytes | ForEach-Object { $_.ToString('x2') })
            [IO.File]::WriteAllText($keyPath, $hexKey, [Text.UTF8Encoding]::new($false))
        } finally {
            $rng.Dispose()
        }
    }
    & $icacls $keyPath '/inheritance:r' '/grant:r' '*S-1-5-18:F' '*S-1-5-32-544:F' ('*' + $OwnerSid + ':R') | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Failed to secure helper.key ACL.' }
    & $icacls $keyPath '/setowner' '*S-1-5-32-544' | Out-Null

    $policyPath = Join-Path $dataDir 'agent-policy.json'
    $policyMap = [ordered]@{
        configured_max_permission_profile = 'FULL_CONTROL'
        remote_jobs_enabled = $true
        owner_sid = $OwnerSid
    }
    if ($ReleasePublicKey -and -not $ReleasePublicKey.StartsWith('__COMMANDCORE_')) {
        try {
            $srvUri = [Uri]$Server
            if ($srvUri.IsAbsoluteUri -and $srvUri.Scheme -eq 'https' -and -not $srvUri.UserInfo) {
                $policyMap['update_public_key_b64'] = $ReleasePublicKey.Trim()
                $policyMap['update_manifest_origins'] = @($srvUri.GetLeftPart([UriPartial]::Authority).ToLowerInvariant())
            }
        } catch { }
    }
    $policyJson = $policyMap | ConvertTo-Json -Depth 4
    [IO.File]::WriteAllText($policyPath, $policyJson, [Text.UTF8Encoding]::new($false))
    & $icacls $policyPath '/inheritance:r' '/grant:r' '*S-1-5-18:F' '*S-1-5-32-544:F' '*S-1-5-32-545:R' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Failed to secure agent-policy.json ACL.' }
    & $icacls $policyPath '/setowner' '*S-1-5-32-544' | Out-Null

    $existingSvc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($existingSvc) {
        if ($existingSvc.Status -ne 'Stopped') {
            Stop-Service -Name $svcName -Force -ErrorAction Stop
        }
        & $sc delete $svcName | Out-Null
        Start-Sleep -Seconds 2
    }
    $binPath = if ($useUnifiedSubcommand) { '"' + $helperExe + '" windows-privileged-helper' } else { '"' + $helperExe + '"' }
    New-Service -Name $svcName -BinaryPathName $binPath -DisplayName 'CommandCore Privileged Helper' -Description 'Authenticated LocalSystem privileged helper for CommandCore FULL_CONTROL' -StartupType Automatic -ErrorAction Stop | Out-Null
    & $sc failure $svcName 'reset=' '86400' 'actions=' 'restart/5000/restart/15000/restart/60000' | Out-Null
    Start-Service -Name $svcName -ErrorAction Stop
    $controller = Get-Service -Name $svcName -ErrorAction Stop
    try {
        $controller.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(20))
    } finally {
        $controller.Dispose()
    }
    Write-Output ('Installed and started ' + $svcName + ' for owner SID ' + $OwnerSid + '. FULL_CONTROL local capability is ready.')
    return
}
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run in a normal user session. Privileged helper setup is separate.'
}
if (!$ReleasePublicKey -or $ReleasePublicKey.StartsWith('__COMMANDCORE_')) { throw 'Use the packaged installer with its pinned release public key.' }
if ($VerifierSha256 -notmatch '^[a-f0-9]{64}$') { throw 'A packaged native verifier hash is required.' }
if (!$ManifestUrl) { $ManifestUrl = $Server.TrimEnd('/') + '/releases/agent/manifest.json' }
foreach ($value in @($Server, $ManifestUrl, $VerifierUrl)) {
    $uri = [Uri]$value
    if (!$uri.IsAbsoluteUri -or $uri.Scheme -ne 'https' -or $uri.UserInfo -or $uri.Fragment) {
        throw 'HTTPS URLs without userinfo/fragments are required.'
    }
}
$arch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
$arch = switch ($arch) { 'X64' { 'x86_64' } 'Arm64' { 'arm64' } default { throw 'Unsupported architecture.' } }
# Only x86_64 has a build/acceptance path at present; do not silently claim ARM.
if ($arch -ne 'x86_64') { throw 'Windows ARM64 is not yet supported.' }
$root = Join-Path $env:LOCALAPPDATA 'CommandCore\Agent'
$stateRoot = Join-Path $env:LOCALAPPDATA 'CommandCore\State'
$marker = Join-Path $root '.commandcore-install'
$activePath = Join-Path $root 'active.json'
$taskName = 'CommandCore Agent'
$taskDescription = 'Managed by CommandCore user installer'
# A normal enrollment must never silently reuse credentials for another
# controller (including an earlier private deployment). Preserve the state
# for explicit migration; never echo its contents or delete it here.
$serverUri = [Uri]$Server
if ($serverUri.AbsolutePath -cne '/' -or $serverUri.Query) {
    throw 'Use an HTTPS server origin without a path or query.'
}
$expectedOrigin = $serverUri.GetLeftPart([UriPartial]::Authority)
$expectedAgent = 'wss://' + $serverUri.Authority + '/agent'
function Get-ReviewedEnrollmentDevice([string]$Path) {
    try {
        $item = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $item.Length -le 0 -or $item.Length -gt 1048576) { throw 'invalid identity file' }
        $saved = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -ErrorAction Stop
        $device = [string]$saved.device_id
        if ($device -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' -or
            [string]$saved.control_url -cne $expectedOrigin -or
            [string]$saved.agent_url -cne $expectedAgent) { throw 'different or invalid enrollment' }
        return $device
    } catch {
        throw 'Existing enrollment is invalid or belongs to another server. Preserve it and migrate explicitly.'
    }
}
$enrollmentPath = Join-Path $stateRoot 'agent.json'
$pendingPath = Join-Path $stateRoot 'enrollment.pending.json'
$enrolledDevice = $null
if (!$NoEnroll) {
    if (Test-Path -LiteralPath $enrollmentPath) {
        $enrolledDevice = Get-ReviewedEnrollmentDevice $enrollmentPath
    }
    if (Test-Path -LiteralPath $pendingPath) {
        $null = Get-ReviewedEnrollmentDevice $pendingPath
    }
}

if ((Test-Path -LiteralPath $root) -and !(Test-Path -LiteralPath $marker -PathType Leaf)) {
    throw 'Refusing an unrelated installation directory.'
}
# A no-task installation never reads or modifies Scheduled Tasks. This
# permits a standard-user signed-install smoke without requiring that optional
# Windows module; normal interactive installations still enforce task ownership.
$oldTask = $null
if (!$NoTask) {
    $oldTask = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($oldTask -and $oldTask.Description -ne $taskDescription) {
        throw 'Refusing an unrelated scheduled task.'
    }
}
$previous = if (Test-Path -LiteralPath $activePath) { Get-Content -LiteralPath $activePath -Raw } else { $null }
if ($previous -and (!$Upgrade -or $NoTask -or !(Test-Path -LiteralPath (Join-Path $stateRoot 'agent.json')))) {
    throw 'Use -Upgrade with the existing identity and interactive logon task.'
}
# Upgrade is safe only if the exact existing managed task can be restored.
# Its description alone does not establish ownership.
if ($oldTask -and !$previous) { throw 'Refusing an orphaned managed scheduled task.' }
$oldTaskXml = $null
$priorLauncherBytes = $null
$priorLauncherPath = Join-Path $root 'run-agent.ps1'
if ($previous) {
    if (!(Test-Path -LiteralPath $priorLauncherPath -PathType Leaf)) {
        throw 'Upgrade requires the existing managed Agent launcher.'
    }
    if ((Get-Item -LiteralPath $priorLauncherPath).Length -gt 1048576) {
        throw 'Refusing unexpected managed Agent launcher size.'
    }
    $priorLauncherBytes = [IO.File]::ReadAllBytes($priorLauncherPath)
    if (!$oldTask) { throw 'Upgrade requires an existing managed interactive logon task.' }
    # Start-Process -Credential may inherit USERNAME from a different caller.
    # Authorize only aliases of the authenticated Windows token.
    $actualUser = $identity.Name.Substring($identity.Name.LastIndexOf('\') + 1)
    $allowedUsers = @($identity.Name, $identity.User.Value, $actualUser,
        ([Environment]::MachineName + '\' + $actualUser), ('.\' + $actualUser))
    $expectedLauncherArguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $priorLauncherPath + '"'
    if ([string]$oldTask.Principal.UserId -notin $allowedUsers -or
        [string]$oldTask.Principal.LogonType -ne 'Interactive' -or
        [string]$oldTask.Principal.RunLevel -ne 'Limited' -or
        $oldTask.Triggers.Count -ne 1 -or
        $oldTask.Triggers[0].CimClass.CimClassName -ne 'MSFT_TaskLogonTrigger' -or
        [string]$oldTask.Triggers[0].UserId -notin $allowedUsers -or
        $oldTask.Actions.Count -ne 1 -or
        [string]$oldTask.Actions[0].Execute -notmatch '(?i)(^|\\)powershell\.exe$' -or
        [string]$oldTask.Actions[0].Arguments -cne $expectedLauncherArguments) {
        throw 'Refusing to upgrade an unowned or unexpected scheduled task.'
    }
    # Fail closed if task export is unavailable. This backup is never logged.
    $oldTaskXml = Export-ScheduledTask -TaskName $taskName -ErrorAction Stop
    if ([string]::IsNullOrWhiteSpace($oldTaskXml)) {
        throw 'Managed task backup required before upgrade.'
    }
}
$temp = Join-Path ([IO.Path]::GetTempPath()) ('commandcore-install-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null
$activated = $false
$complete = $false
$oldTaskStopped = $false
$taskReplaceAttempted = $false
$createdRelease = $null
try {
    $verifier = Join-Path $temp 'release-verifier.exe'
    Get-ReleaseFile $VerifierUrl $verifier
    if ((Get-FileHash -LiteralPath $verifier -Algorithm SHA256).Hash.ToLowerInvariant() -cne $VerifierSha256) {
        throw 'Native verifier checksum mismatch; nothing was executed.'
    }
    $manifest = Join-Path $temp 'manifest.json'
    Get-ReleaseFile $ManifestUrl $manifest
    $metadataText = & $verifier verify-release $manifest --public-key $ReleasePublicKey --platform windows --architecture $arch
    if ($LASTEXITCODE -ne 0) { throw 'Manifest signature/metadata verification failed.' }
    $metadata = $metadataText | ConvertFrom-Json
    if ($previous) {
        $oldVersion = ($previous | ConvertFrom-Json).version
        & $verifier verify-release $manifest --public-key $ReleasePublicKey --platform windows --architecture $arch --newer-than $oldVersion | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Upgrade must be newer than the installed release.' }
    }
    # The native verifier is this release's Agent executable. Bind selection to
    # the packaged pin, preventing a replayed older signed manifest from choosing
    # a different Agent on a clean machine. Download a newer packaged installer
    # for a newer release; existing identity remains untouched during upgrade.
    if ($metadata.sha256 -cne $VerifierSha256) { throw 'Manifest differs from this packaged release. Download the current installer.' }
    $artifact = $verifier
    & $verifier verify-release $manifest --public-key $ReleasePublicKey --platform windows --architecture $arch --artifact $artifact | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Artifact integrity verification failed.' }
    foreach ($path in @($root, $stateRoot)) {
        $existingDirectory = Test-Path -LiteralPath $path -PathType Container
        if ($previous -or $existingDirectory) {
            # A clean reinstall after uninstall may retain the identity State
            # directory. Validate its secured ACL without resetting ownership:
            # the normal user cannot necessarily call SetOwner twice.
            # Existing, properly managed directories must keep their secured
            # owner/DACL intact. Reapplying SetOwner/Set-Acl on an upgrade can
            # require privileges unavailable to the normal user. Fail closed
            # on any drift rather than elevating or silently weakening ACLs.
            if (!$existingDirectory) {
                throw 'Existing Agent installation requires protected directories.'
            }
            $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
            if (!$acl.AreAccessRulesProtected -or
                [string]$acl.GetOwner([Security.Principal.SecurityIdentifier]) -ne $identity.User.Value) {
                throw 'Managed Agent directory ownership or inheritance changed.'
            }
            $allowedSids = @($identity.User.Value, 'S-1-5-18')
            $fullControl = [Security.AccessControl.FileSystemRights]::FullControl
            $verifiedSids = @{}
            foreach ($rule in $acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier])) {
                $sid = [string]$rule.IdentityReference.Value
                if ($rule.IsInherited -or $sid -notin $allowedSids -or
                    $rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
                    ($rule.FileSystemRights -band $fullControl) -ne $fullControl) {
                    throw 'Unexpected managed Agent directory permissions.'
                }
                $verifiedSids[$sid] = $true
            }
            if (!$verifiedSids.ContainsKey($identity.User.Value) -or
                !$verifiedSids.ContainsKey('S-1-5-18')) {
                throw 'Managed Agent directory permissions are incomplete.'
            }
        } else {
            New-Item -ItemType Directory -Path $path -Force | Out-Null
            $acl = [Security.AccessControl.DirectorySecurity]::new()
            $acl.SetAccessRuleProtection($true, $false)
            $acl.SetOwner($identity.User)
            foreach ($sid in @($identity.User.Value, 'S-1-5-18')) {
                $rule = [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),
                    'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
                $acl.AddAccessRule($rule)
            }
            Set-Acl -LiteralPath $path -AclObject $acl
        }
    }
    Set-Content -LiteralPath $marker -Value 'commandcore-agent'
    $release = Join-Path $root ('releases\' + $metadata.version)
    $binary = Join-Path $release 'commandcore-agent.exe'
    if (Test-Path -LiteralPath $release) { throw 'Version already exists; refusing overwrite.' }
    New-Item -ItemType Directory -Path $release | Out-Null
    $createdRelease = $release
    Copy-Item -LiteralPath $artifact -Destination $binary
    Copy-Item -LiteralPath $manifest -Destination (Join-Path $release 'manifest.json')
    if (!$NoEnroll -and !(Test-Path -LiteralPath (Join-Path $stateRoot 'agent.json'))) {
        & $binary enroll $Server --state (Join-Path $stateRoot 'agent.json') --no-connect
        if ($LASTEXITCODE -ne 0) { throw 'Enrollment did not complete.' }
    }
    if (!$NoEnroll) {
        $currentDevice = Get-ReviewedEnrollmentDevice $enrollmentPath
        if ($enrolledDevice -and $enrolledDevice -cne $currentDevice) {
            throw 'Existing enrollment identity changed during installation.'
        }
        $enrolledDevice = $currentDevice
    }
    $next = Join-Path $root 'active.new.json'
    @{version=$metadata.version; binary=$binary; state=(Join-Path $stateRoot 'agent.json')} | ConvertTo-Json | Set-Content -LiteralPath $next
    if ($oldTask) {
        Stop-ScheduledTask -TaskName $taskName -ErrorAction Stop
        $oldTaskStopped = $true
    }
    Move-Item -LiteralPath $next -Destination $activePath -Force
    $activated = $true
    if (!$NoTask) {
        $launcher = Join-Path $root 'run-agent.ps1'
        @'
$ErrorActionPreference = 'Stop'
$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'active.json') -Raw | ConvertFrom-Json
$resolved = [IO.Path]::GetFullPath($config.binary)
$allowed = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'releases')) + [IO.Path]::DirectorySeparatorChar
if (!$resolved.StartsWith($allowed, [StringComparison]::OrdinalIgnoreCase)) { throw 'Invalid installed executable path.' }
$env:COMMANDCORE_AGENT_STATE = $config.state
& $resolved run --state $config.state
exit $LASTEXITCODE
'@ | Set-Content -LiteralPath $launcher
        # This applies only to the child PowerShell process executing our owned
        # launcher. Machine/user execution policy is never changed.
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $launcher + '"')
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
        $taskPrincipal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
        $taskReplaceAttempted = $true
        Register-ScheduledTask -TaskName $taskName -Description $taskDescription -Action $action -Trigger $trigger -Principal $taskPrincipal -Settings $settings -Force -ErrorAction Stop | Out-Null
        if (Test-Path -LiteralPath (Join-Path $stateRoot 'agent.json')) {
            $activationTime = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            Start-ScheduledTask -TaskName $taskName
            $deadline = (Get-Date).AddSeconds(45)
            $healthy = $false
            while ((Get-Date) -lt $deadline) {
                try {
                    $health = Get-Content -LiteralPath (Join-Path $stateRoot 'health.json') -Raw | ConvertFrom-Json
                    if ($health.connected -eq $true -and $health.version -eq $metadata.version -and $health.observed_at_unix -gt $activationTime -and ($NoEnroll -or [string]$health.device_id -ceq $enrolledDevice)) { $healthy = $true; break }
                } catch { }
                Start-Sleep -Milliseconds 500
            }
            if (!$healthy) { throw 'No fresh authenticated connection health.' }
        }
    }
    # Persist update trust alongside agent state (never overrides ProgramData\CommandCore\agent-policy.json)
    try {
        New-Item -ItemType Directory -Path $stateRoot -Force | Out-Null
        $trustPath = Join-Path $stateRoot 'update-trust.json'
        $trustDoc = [ordered]@{
            update_public_key_b64 = $ReleasePublicKey.Trim()
            update_manifest_origins = @($expectedOrigin.ToLowerInvariant())
        } | ConvertTo-Json -Depth 4
        [IO.File]::WriteAllText($trustPath, $trustDoc, [Text.UTF8Encoding]::new($false))
    } catch { }
    $complete = $true
    $fullControlReady = $false
    if (!$NoTask -and !$NoEnroll -and !$NoFullControlPreparation -and [Environment]::UserInteractive -and $PSCommandPath) {
        $helperSvc = Get-Service -Name 'CommandCorePrivilegedHelper' -ErrorAction SilentlyContinue
        $needsHelper = (!$helperSvc) -or ($helperSvc.Status -ne 'Running') -or $Upgrade
        if ($needsHelper) {
            try {
                Write-Output 'Requesting one-time Administrator approval (UAC) to enable local FULL_CONTROL capability...'
                $elevArgs = @(
                    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'),
                    '-PrepareFullControl',
                    '-HelperBinary', ('"' + $binary + '"'),
                    '-OwnerSid', $identity.User.Value,
                    '-Server', $Server,
                    '-ReleasePublicKey', $ReleasePublicKey
                )
                $proc = Start-Process -FilePath 'powershell.exe' -ArgumentList $elevArgs -Verb RunAs -Wait -PassThru
                if ($proc.ExitCode -eq 0) {
                    $fullControlReady = $true
                    Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
                    Start-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
                } else {
                    Write-Warning ('FULL_CONTROL helper preparation exited with code ' + $proc.ExitCode + '. Agent remains connected in STANDARD mode.')
                }
            } catch {
                Write-Warning ('Administrator approval was declined or unavailable (' + $_.Exception.Message + '). Agent remains connected in STANDARD mode.')
            }
        } else {
            $fullControlReady = $true
        }
    }
    if ($fullControlReady) {
        Write-Output ('Installed signed user Agent ' + $metadata.version + '. FULL_CONTROL local capability is ready.')
    } else {
        Write-Output ('Installed signed user Agent ' + $metadata.version + '. FULL_CONTROL remains disabled.')
    }
} finally {
    if (!$complete) {
        if ($previous -and ($activated -or $oldTaskStopped -or $taskReplaceAttempted)) {
            if ($taskReplaceAttempted) {
                Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
                # Restore the exact saved task, not only active.json.
                Register-ScheduledTask -TaskName $taskName -Xml $oldTaskXml -Force -ErrorAction Stop | Out-Null
            }
            if ($activated) {
                Set-Content -LiteralPath $activePath -Value $previous -NoNewline -ErrorAction Stop
                # The task XML points at the same launcher path. Restore its
                # original bytes too, before restarting the previous Agent.
                [IO.File]::WriteAllBytes($priorLauncherPath, $priorLauncherBytes)
            }
            if ($oldTaskStopped) {
                Start-ScheduledTask -TaskName $taskName -ErrorAction Stop
            }
            Write-Warning 'Upgrade failed; restored previous Agent activation and managed task.'
        } elseif (!$previous -and $activated) {
            if ($taskReplaceAttempted) {
                $newTask = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
                if ($newTask) {
                    # Use the authenticated token even during rollback.
                    $rollbackUser = $identity.Name.Substring($identity.Name.LastIndexOf('\') + 1)
                    $owners = @($identity.Name, $identity.User.Value, $rollbackUser,
                        ([Environment]::MachineName + '\' + $rollbackUser), ('.\' + $rollbackUser))
                    if ($newTask.Description -ne $taskDescription -or
                        [string]$newTask.Principal.UserId -notin $owners) {
                        throw 'Refusing to remove an unowned scheduled task.'
                    }
                    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction Stop
                }
            }
            Remove-Item -LiteralPath $activePath -Force -ErrorAction Stop
        }
        if ($createdRelease -and (Test-Path -LiteralPath $createdRelease)) {
            Remove-Item -LiteralPath $createdRelease -Recurse -Force -ErrorAction Stop
        }
        $nextPath = Join-Path $root 'active.new.json'
        if (Test-Path -LiteralPath $nextPath) {
            Remove-Item -LiteralPath $nextPath -Force -ErrorAction Stop
        }
    }
    $resolvedTemp = [IO.Path]::GetFullPath($temp)
    $allowedTemp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    if (!$resolvedTemp.StartsWith($allowedTemp, [StringComparison]::OrdinalIgnoreCase) -or !(Split-Path $resolvedTemp -Leaf).StartsWith('commandcore-install-')) { throw 'Unsafe temporary cleanup path.' }
    Remove-Item -LiteralPath $resolvedTemp -Recurse -Force
}
