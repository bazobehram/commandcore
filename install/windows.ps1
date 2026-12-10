# Native normal-user installer template. Release packaging pins the verifier
# hash from an independently verified signed manifest. Never execute a download
# before checking that pin.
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
    [switch]$Repair,
    [switch]$Reenroll,
    [switch]$EnableFullControl,
    [switch]$ResetLocalPolicyToStandard,
    [switch]$PrepareFullControl,
    [switch]$NoFullControlPreparation,
    [string]$HelperBinary = '',
    [string]$OwnerSid = '',
    [string]$DiagnosticPath = ''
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
function Protect-DiagnosticText([string]$Raw) {
    if ([string]::IsNullOrWhiteSpace($Raw)) { return '' }
    $clean = [regex]::Replace($Raw, '(?i)(bearer|token|secret|key|password)\s*[:=]\s*\S+', '$1=[REDACTED]')
    $clean = [regex]::Replace($clean, '\b[0-9a-fA-F]{40,}\b', '[REDACTED_HEX]')
    if ($clean.Length -gt 600) { $clean = $clean.Substring(0, 600) }
    return $clean.Trim()
}
function Write-PrepDiagnostic(
    [string]$Path,
    [bool]$Ok,
    [string]$Stage,
    [string]$Mode,
    [string]$ErrorMessage = '',
    [string]$ServiceStatus = '',
    [int]$Win32ExitCode = 0,
    [bool]$RolledBack = $false
) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    try {
        $doc = [ordered]@{
            schema_version = 1
            ok = $Ok
            mode = $Mode
            stage = $Stage
            error = (Protect-DiagnosticText $ErrorMessage)
            service_status = $ServiceStatus
            win32_exit_code = $Win32ExitCode
            rolled_back = $RolledBack
            observed_at_utc = [DateTimeOffset]::UtcNow.ToString('o')
        } | ConvertTo-Json -Depth 4
        [IO.File]::WriteAllText($Path, $doc, [Text.UTF8Encoding]::new($false))
    } catch { }
}
function Invoke-IcaclsChecked([string[]]$IcaclsArgs, [string]$FailureMessage) {
    $icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
    & $icacls @IcaclsArgs | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw ($FailureMessage + ' (icacls exit=' + $LASTEXITCODE + ')')
    }
}
function Assert-NotReparsePoint([string]$Path, [string]$Label) {
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw ('Refusing reparse point for ' + $Label + '.')
        }
    }
}
function Stop-AndDeleteService([string]$ServiceName) {
    $sc = Join-Path $env:SystemRoot 'System32\sc.exe'
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if (-not $svc) { return }
    if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        $deadline = (Get-Date).AddSeconds(20)
        while ((Get-Date) -lt $deadline) {
            $cur = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
            if (-not $cur -or $cur.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped) { break }
            Start-Sleep -Milliseconds 250
        }
    }
    & $sc delete $ServiceName | Out-Null
    $delDeadline = (Get-Date).AddSeconds(15)
    while ((Get-Date) -lt $delDeadline) {
        if (-not (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 250
    }
}
function Stop-ManagedAgentProcesses([string]$AgentRoot) {
    try {
        $releasesPrefix = [IO.Path]::GetFullPath((Join-Path $AgentRoot 'releases')) + [IO.Path]::DirectorySeparatorChar
        $procs = Get-CimInstance Win32_Process -Filter "Name='commandcore-agent.exe'" -ErrorAction SilentlyContinue
        foreach ($p in @($procs)) {
            $exe = [string]$p.ExecutablePath
            if ($exe -and $exe.StartsWith($releasesPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                Stop-Process -Id ([int]$p.ProcessId) -Force -ErrorAction SilentlyContinue
            }
        }
        Start-Sleep -Milliseconds 300
    } catch { }
}
function Test-LocalHealthRevoked([string]$StateRoot, [string]$DeviceId) {
    if ([string]::IsNullOrWhiteSpace($DeviceId)) { return $false }
    $hf = Join-Path $StateRoot 'health.json'
    if (!(Test-Path -LiteralPath $hf -PathType Leaf)) { return $false }
    try {
        $h = Get-Content -LiteralPath $hf -Raw | ConvertFrom-Json -ErrorAction Stop
        if ($h.PSObject.Properties['device_id'] -and [string]$h.device_id -ceq $DeviceId) {
            if (($h.PSObject.Properties['revoked'] -and $h.revoked -eq $true) -or
                ($h.PSObject.Properties['detail'] -and [string]$h.detail -ceq 'device_revoked')) {
                return $true
            }
        }
    } catch { }
    return $false
}
function Read-AgentHealthSnapshot([string]$StateRoot, [string]$BinaryPath) {
    $snap = $null
    $healthFile = Join-Path $StateRoot 'health.json'
    if (Test-Path -LiteralPath $healthFile -PathType Leaf) {
        try {
            $snap = Get-Content -LiteralPath $healthFile -Raw | ConvertFrom-Json -ErrorAction Stop
        } catch { }
    }
    $caps = $null
    if ($BinaryPath -and (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
        try {
            $prevState = $env:COMMANDCORE_AGENT_STATE
            $env:COMMANDCORE_AGENT_STATE = (Join-Path $StateRoot 'agent.json')
            try {
                $capsRaw = & $BinaryPath capabilities 2>$null
                if ($LASTEXITCODE -eq 0 -and $capsRaw) {
                    $caps = ($capsRaw | Out-String) | ConvertFrom-Json -ErrorAction Stop
                }
            } finally {
                if ($null -eq $prevState) { Remove-Item Env:COMMANDCORE_AGENT_STATE -ErrorAction SilentlyContinue }
                else { $env:COMMANDCORE_AGENT_STATE = $prevState }
            }
        } catch { }
    }
    $localMax = if ($caps -and $caps.PSObject.Properties['local_max_permission_profile']) { [string]$caps.local_max_permission_profile }
        elseif ($snap -and $snap.PSObject.Properties['local_max_permission_profile']) { [string]$snap.local_max_permission_profile }
        else { 'UNKNOWN' }
    $configuredMax = if ($caps -and $caps.PSObject.Properties['configured_max_permission_profile']) { [string]$caps.configured_max_permission_profile }
        elseif ($snap -and $snap.PSObject.Properties['configured_max_permission_profile']) { [string]$snap.configured_max_permission_profile }
        else { 'UNKNOWN' }
    $helperOk = if ($caps -and $caps.PSObject.Properties['privileged_helper']) { [bool]$caps.privileged_helper }
        elseif ($snap -and $snap.PSObject.Properties['privileged_helper']) { [bool]$snap.privileged_helper }
        else { $false }
    $policyErr = if ($caps -and $caps.PSObject.Properties['policy_error'] -and $caps.policy_error) { [string]$caps.policy_error }
        elseif ($snap -and $snap.PSObject.Properties['policy_error'] -and $snap.policy_error) { [string]$snap.policy_error }
        else { '' }
    $trustOk = if ($caps -and $caps.PSObject.Properties['agent_update_trust_configured']) { [bool]$caps.agent_update_trust_configured }
        elseif ($snap -and $snap.PSObject.Properties['agent_update_trust_configured']) { [bool]$snap.agent_update_trust_configured }
        else { $false }
    $remoteJobs = if ($caps -and $caps.PSObject.Properties['remote_jobs_enabled']) { [bool]$caps.remote_jobs_enabled }
        elseif ($snap -and $snap.PSObject.Properties['remote_jobs_enabled']) { [bool]$snap.remote_jobs_enabled }
        else { ([string]::IsNullOrEmpty($policyErr)) }
    return [pscustomobject]@{
        connected = [bool]($snap -and $snap.connected -eq $true)
        local_max = $localMax
        configured_max = $configuredMax
        privileged_helper = $helperOk
        policy_error = $policyErr
        update_trust_configured = $trustOk
        remote_jobs_enabled = $remoteJobs
    }
}
Set-StrictMode -Version Latest
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ($PrepareFullControl) {
    $prepStage = 'validate_admin'
    $prepMode = if ($ResetLocalPolicyToStandard) { 'reset_to_standard' } else { 'prepare_full_control' }
    $installDir = Join-Path $env:ProgramFiles 'CommandCore'
    $legacyHelperExe = Join-Path $installDir 'commandcore-windows-helper-service.exe'
    $unifiedAgentExe = Join-Path $installDir 'commandcore-agent.exe'
    $dataDir = Join-Path $env:ProgramData 'CommandCore'
    $keyPath = Join-Path $dataDir 'helper.key'
    $policyPath = Join-Path $dataDir 'agent-policy.json'
    $sc = Join-Path $env:SystemRoot 'System32\sc.exe'
    $svcName = 'CommandCorePrivilegedHelper'

    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        $msg = 'Installing the Windows Privileged Helper (-PrepareFullControl) requires an elevated Administrator session.'
        Write-PrepDiagnostic -Path $DiagnosticPath -Ok $false -Stage $prepStage -Mode $prepMode -ErrorMessage $msg
        throw $msg
    }
    if ($ResetLocalPolicyToStandard) {
        try {
            $prepStage = 'stop_and_remove_service'
            Stop-AndDeleteService -ServiceName $svcName
            $prepStage = 'remove_policy_and_key'
            foreach ($p in @($policyPath, $keyPath, $unifiedAgentExe, $legacyHelperExe)) {
                if (Test-Path -LiteralPath $p -PathType Leaf) {
                    Remove-Item -LiteralPath $p -Force -ErrorAction Stop
                }
            }
            $prepStage = 'complete'
            Write-PrepDiagnostic -Path $DiagnosticPath -Ok $true -Stage $prepStage -Mode $prepMode -ServiceStatus 'Removed'
            Write-Output 'Removed CommandCorePrivilegedHelper and reset local Windows policy to STANDARD.'
            return
        } catch {
            Write-PrepDiagnostic -Path $DiagnosticPath -Ok $false -Stage $prepStage -Mode $prepMode -ErrorMessage $_.Exception.Message
            throw
        }
    }

    $backupDir = Join-Path ([IO.Path]::GetTempPath()) ('commandcore-prep-bak-' + [Guid]::NewGuid().ToString('N'))
    $hadPolicy = $false
    $hadKey = $false
    $hadExe = $false
    $hadSvc = $false
    $oldSvcPath = $null
    $policyBak = Join-Path $backupDir 'agent-policy.json'
    $keyBak = Join-Path $backupDir 'helper.key'
    $exeBak = Join-Path $backupDir 'helper.exe'
    $helperExe = $legacyHelperExe
    $useUnifiedSubcommand = $false
    $mutated = $false

    try {
        $prepStage = 'validate_sid'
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

        $prepStage = 'resolve_binary'
        $resolvedHelper = $null
        if ($HelperBinary) {
            $resolvedHelper = (Resolve-Path -LiteralPath $HelperBinary -ErrorAction Stop).Path
            if ([IO.Path]::GetFileName($resolvedHelper) -ieq 'commandcore-windows-helper-service.exe') {
                $helperExe = $legacyHelperExe
                $useUnifiedSubcommand = $false
            } else {
                $helperExe = $unifiedAgentExe
                $useUnifiedSubcommand = $true
            }
        } elseif (Test-Path -LiteralPath $unifiedAgentExe -PathType Leaf) {
            $helperExe = $unifiedAgentExe
            $useUnifiedSubcommand = $true
        } elseif (-not (Test-Path -LiteralPath $legacyHelperExe -PathType Leaf)) {
            throw 'A verified CommandCore binary (-HelperBinary) is required for -PrepareFullControl.'
        }

        $prepStage = 'backup_existing_state'
        New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
        $existingCim = Get-CimInstance Win32_Service -Filter "Name='$svcName'" -ErrorAction SilentlyContinue
        if ($existingCim) {
            $hadSvc = $true
            $oldSvcPath = [string]$existingCim.PathName
        }
        if (Test-Path -LiteralPath $policyPath -PathType Leaf) {
            try {
                Copy-Item -LiteralPath $policyPath -Destination $policyBak -Force -ErrorAction Stop
                $hadPolicy = $true
            } catch { }
        }
        if (Test-Path -LiteralPath $keyPath -PathType Leaf) {
            try {
                Copy-Item -LiteralPath $keyPath -Destination $keyBak -Force -ErrorAction Stop
                $hadKey = $true
            } catch { }
        }
        if (Test-Path -LiteralPath $helperExe -PathType Leaf) {
            try {
                Copy-Item -LiteralPath $helperExe -Destination $exeBak -Force -ErrorAction Stop
                $hadExe = $true
            } catch { }
        }

        $prepStage = 'stop_existing_service'
        $mutated = $true
        Stop-AndDeleteService -ServiceName $svcName

        $prepStage = 'install_binary'
        Assert-NotReparsePoint $installDir 'CommandCore Program Files directory'
        New-Item -ItemType Directory -Path $installDir -Force | Out-Null
        if ($resolvedHelper) {
            Assert-NotReparsePoint $helperExe 'CommandCore helper executable'
            Copy-Item -LiteralPath $resolvedHelper -Destination $helperExe -Force -ErrorAction Stop
        }

        $prepStage = 'acl_program_files'
        Invoke-IcaclsChecked @($installDir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-32-545:(OI)(CI)RX') 'Failed to secure CommandCore helper directory ACL.'
        Invoke-IcaclsChecked @($installDir, '/setowner', '*S-1-5-32-544') 'Failed to set owner on CommandCore helper directory.'
        Invoke-IcaclsChecked @($helperExe, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F', '*S-1-5-32-545:RX') 'Failed to secure CommandCore helper binary ACL.'
        Invoke-IcaclsChecked @($helperExe, '/setowner', '*S-1-5-32-544') 'Failed to set owner on CommandCore helper binary.'

        $prepStage = 'acl_program_data'
        Assert-NotReparsePoint $dataDir 'CommandCore ProgramData directory'
        New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
        Invoke-IcaclsChecked @($dataDir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-32-545:(OI)(CI)RX') 'Failed to secure CommandCore ProgramData directory ACL.'
        Invoke-IcaclsChecked @($dataDir, '/setowner', '*S-1-5-32-544') 'Failed to set owner on CommandCore ProgramData directory.'

        $prepStage = 'helper_key'
        Assert-NotReparsePoint $keyPath 'helper.key'
        $needNewKey = $true
        if (Test-Path -LiteralPath $keyPath -PathType Leaf) {
            try {
                $existingKeyText = ([IO.File]::ReadAllText($keyPath, [Text.UTF8Encoding]::new($false))).Trim()
                if ($existingKeyText.Length -ge 32) { $needNewKey = $false }
            } catch { }
        }
        if ($needNewKey) {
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
        Invoke-IcaclsChecked @($keyPath, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F', ('*' + $OwnerSid + ':R')) 'Failed to secure helper.key ACL.'
        Invoke-IcaclsChecked @($keyPath, '/setowner', '*S-1-5-32-544') 'Failed to set owner on helper.key.'

        $prepStage = 'agent_policy'
        Assert-NotReparsePoint $policyPath 'agent-policy.json'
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
        Invoke-IcaclsChecked @($policyPath, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F', '*S-1-5-32-545:R') 'Failed to secure agent-policy.json ACL.'
        Invoke-IcaclsChecked @($policyPath, '/setowner', '*S-1-5-32-544') 'Failed to set owner on agent-policy.json.'

        $prepStage = 'register_service'
        $binPath = if ($useUnifiedSubcommand) { '"' + $helperExe + '" windows-privileged-helper' } else { '"' + $helperExe + '"' }
        New-Service -Name $svcName -BinaryPathName $binPath -DisplayName 'CommandCore Privileged Helper' -Description 'Authenticated LocalSystem privileged helper for CommandCore FULL_CONTROL' -StartupType Automatic -ErrorAction Stop | Out-Null
        & $sc failure $svcName 'reset=' '86400' 'actions=' 'restart/5000/restart/15000/restart/60000' | Out-Null

        $prepStage = 'start_service'
        Start-Service -Name $svcName -ErrorAction Stop
        $prepStage = 'verify_service_running'
        $controller = Get-Service -Name $svcName -ErrorAction Stop
        try {
            $controller.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(20))
        } finally {
            $controller.Dispose()
        }
        Start-Sleep -Milliseconds 500
        $cim = Get-CimInstance Win32_Service -Filter "Name='$svcName'" -ErrorAction Stop
        if (-not $cim) {
            throw 'CommandCorePrivilegedHelper service registration disappeared after start.'
        }
        if ($cim.State -ne 'Running' -or $cim.StartName -ne 'LocalSystem') {
            throw ('CommandCorePrivilegedHelper did not remain running as LocalSystem (state=' + [string]$cim.State + ', exit=' + [string]$cim.ExitCode + ').')
        }
        $prepStage = 'complete'
        Write-PrepDiagnostic -Path $DiagnosticPath -Ok $true -Stage $prepStage -Mode $prepMode -ServiceStatus 'Running' -Win32ExitCode 0
        Write-Output ('Installed and started ' + $svcName + ' for owner SID ' + $OwnerSid + '. FULL_CONTROL local capability is ready.')
        return
    } catch {
        $errText = $_.Exception.Message
        $svcState = ''
        $win32Exit = 0
        try {
            $failedCim = Get-CimInstance Win32_Service -Filter "Name='$svcName'" -ErrorAction SilentlyContinue
            if ($failedCim) {
                $svcState = [string]$failedCim.State
                $win32Exit = [int]$failedCim.ExitCode
            }
        } catch { }
        $rolledBack = $false
        if ($mutated) {
            try {
                Stop-AndDeleteService -ServiceName $svcName
                if ($hadPolicy -and (Test-Path -LiteralPath $policyBak -PathType Leaf)) {
                    Copy-Item -LiteralPath $policyBak -Destination $policyPath -Force -ErrorAction SilentlyContinue
                    & (Join-Path $env:SystemRoot 'System32\icacls.exe') $policyPath '/inheritance:r' '/grant:r' '*S-1-5-18:F' '*S-1-5-32-544:F' '*S-1-5-32-545:R' | Out-Null
                    & (Join-Path $env:SystemRoot 'System32\icacls.exe') $policyPath '/setowner' '*S-1-5-32-544' | Out-Null
                } elseif (Test-Path -LiteralPath $policyPath -PathType Leaf) {
                    Remove-Item -LiteralPath $policyPath -Force -ErrorAction SilentlyContinue
                }
                if ($hadKey -and (Test-Path -LiteralPath $keyBak -PathType Leaf)) {
                    Copy-Item -LiteralPath $keyBak -Destination $keyPath -Force -ErrorAction SilentlyContinue
                    if ($OwnerSid) {
                        & (Join-Path $env:SystemRoot 'System32\icacls.exe') $keyPath '/inheritance:r' '/grant:r' '*S-1-5-18:F' '*S-1-5-32-544:F' ('*' + $OwnerSid + ':R') | Out-Null
                    }
                    & (Join-Path $env:SystemRoot 'System32\icacls.exe') $keyPath '/setowner' '*S-1-5-32-544' | Out-Null
                } elseif (Test-Path -LiteralPath $keyPath -PathType Leaf) {
                    Remove-Item -LiteralPath $keyPath -Force -ErrorAction SilentlyContinue
                }
                if ($hadExe -and (Test-Path -LiteralPath $exeBak -PathType Leaf)) {
                    Copy-Item -LiteralPath $exeBak -Destination $helperExe -Force -ErrorAction SilentlyContinue
                } elseif ((Test-Path -LiteralPath $helperExe -PathType Leaf) -and -not $hadExe) {
                    Remove-Item -LiteralPath $helperExe -Force -ErrorAction SilentlyContinue
                }
                if ($hadSvc -and $oldSvcPath) {
                    try {
                        New-Service -Name $svcName -BinaryPathName $oldSvcPath -DisplayName 'CommandCore Privileged Helper' -StartupType Automatic -ErrorAction SilentlyContinue | Out-Null
                        Start-Service -Name $svcName -ErrorAction SilentlyContinue
                    } catch { }
                }
                $rolledBack = $true
            } catch { }
        }
        Write-PrepDiagnostic -Path $DiagnosticPath -Ok $false -Stage $prepStage -Mode $prepMode -ErrorMessage $errText -ServiceStatus $svcState -Win32ExitCode $win32Exit -RolledBack $rolledBack
        throw
    } finally {
        if (Test-Path -LiteralPath $backupDir) {
            Remove-Item -LiteralPath $backupDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
if ($EnableFullControl) {
    $Repair = $true
    $NoFullControlPreparation = $false
}
if ($ResetLocalPolicyToStandard) {
    $Repair = $true
    $NoFullControlPreparation = $true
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
$revokedLocalDetected = $false
if (!$NoEnroll -and $enrolledDevice) {
    if (Test-LocalHealthRevoked -StateRoot $stateRoot -DeviceId $enrolledDevice) {
        $revokedLocalDetected = $true
    } elseif ($previous) {
        try {
            $prevBin = [string](($previous | ConvertFrom-Json -ErrorAction Stop).binary)
            $relPrefix = [IO.Path]::GetFullPath((Join-Path $root 'releases')) + [IO.Path]::DirectorySeparatorChar
            if ($prevBin -and (Test-Path -LiteralPath $prevBin -PathType Leaf) -and
                [IO.Path]::GetFullPath($prevBin).StartsWith($relPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                $chkOut = & $prevBin check-identity --state $enrollmentPath 2>$null
                if ($LASTEXITCODE -eq 0 -and $chkOut) {
                    $chk = ($chkOut | Out-String) | ConvertFrom-Json -ErrorAction Stop
                    if ($chk.PSObject.Properties['status'] -and [string]$chk.status -ceq 'revoked') {
                        $revokedLocalDetected = $true
                    }
                }
            }
        } catch { }
    }
}
$reenrollingRevoked = (!$NoEnroll -and !$NoTask -and [bool]$enrolledDevice -and ($Reenroll -or $revokedLocalDetected))
if ($previous -and ((!$Upgrade -and !$Repair -and !$reenrollingRevoked) -or $NoTask -or !(Test-Path -LiteralPath (Join-Path $stateRoot 'agent.json')))) {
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
    if (!$NoEnroll -and $enrolledDevice -and !$revokedLocalDetected) {
        try {
            $chkNewRaw = & $verifier check-identity --state $enrollmentPath 2>$null
            if ($LASTEXITCODE -eq 0 -and $chkNewRaw) {
                $chkNew = ($chkNewRaw | Out-String) | ConvertFrom-Json -ErrorAction Stop
                if ($chkNew.PSObject.Properties['status'] -and [string]$chkNew.status -ceq 'revoked') {
                    $revokedLocalDetected = $true
                    $reenrollingRevoked = (!$NoTask)
                }
            }
        } catch { }
    }
    $sameVersionRepair = $false
    if ($previous) {
        $oldVersion = [string](($previous | ConvertFrom-Json).version)
        if (($Repair -or $reenrollingRevoked) -and $metadata.version -ceq $oldVersion) {
            $sameVersionRepair = $true
        } else {
            & $verifier verify-release $manifest --public-key $ReleasePublicKey --platform windows --architecture $arch --newer-than $oldVersion | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Upgrade must be newer than the installed release.' }
        }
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
    if ($sameVersionRepair -and (Test-Path -LiteralPath $release)) {
        if ($oldTask) {
            Stop-ScheduledTask -TaskName $taskName -ErrorAction Stop
            $oldTaskStopped = $true
        }
        Stop-ManagedAgentProcesses -AgentRoot $root
        $needsBinaryReplace = $true
        if (Test-Path -LiteralPath $binary -PathType Leaf) {
            if ((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $VerifierSha256) {
                $needsBinaryReplace = $false
            }
        }
        if ($needsBinaryReplace) {
            Copy-Item -LiteralPath $artifact -Destination $binary -Force
        }
        Copy-Item -LiteralPath $manifest -Destination (Join-Path $release 'manifest.json') -Force
    } else {
        if (Test-Path -LiteralPath $release) { throw 'Version already exists; refusing overwrite.' }
        New-Item -ItemType Directory -Path $release | Out-Null
        $createdRelease = $release
        Copy-Item -LiteralPath $artifact -Destination $binary
        Copy-Item -LiteralPath $manifest -Destination (Join-Path $release 'manifest.json')
    }
    # Persist update trust BEFORE starting the agent so initial registration advertises it.
    $trustPath = Join-Path $stateRoot 'update-trust.json'
    $trustDoc = [ordered]@{
        update_public_key_b64 = $ReleasePublicKey.Trim()
        update_manifest_origins = @($expectedOrigin.ToLowerInvariant())
    } | ConvertTo-Json -Depth 4
    [IO.File]::WriteAllText($trustPath, $trustDoc, [Text.UTF8Encoding]::new($false))

    if (!$NoEnroll -and $enrolledDevice -and ($Reenroll -or $revokedLocalDetected)) {
        $reasonLabel = if ($revokedLocalDetected) { 'was permanently revoked on ' + $expectedOrigin } else { 'is being replaced via -Reenroll for ' + $expectedOrigin }
        Write-Output ('Existing local identity (' + $enrolledDevice + ') ' + $reasonLabel + '. Clearing old credentials and starting fresh enrollment...')
        if ($oldTask -and !$oldTaskStopped) {
            Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
            $oldTaskStopped = $true
        }
        Stop-ManagedAgentProcesses -AgentRoot $root
        foreach ($stale in @('agent.json', 'enrollment.pending.json', 'health.json', 'agent.lock')) {
            $sp = Join-Path $stateRoot $stale
            if (Test-Path -LiteralPath $sp -PathType Leaf) {
                Remove-Item -LiteralPath $sp -Force -ErrorAction Stop
            }
        }
        $enrolledDevice = $null
    }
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
    if ($oldTask -and !$oldTaskStopped) {
        Stop-ScheduledTask -TaskName $taskName -ErrorAction Stop
        $oldTaskStopped = $true
    }
    Stop-ManagedAgentProcesses -AgentRoot $root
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
    $complete = $true

    $prepDiag = $null
    $uacAttempted = $false
    $uacDeclined = $false
    $uacSucceeded = $false
    $shouldInvokeUac = $false
    if (!$NoTask -and !$NoEnroll -and [Environment]::UserInteractive -and $PSCommandPath) {
        if ($ResetLocalPolicyToStandard) {
            $shouldInvokeUac = $true
        } elseif (!$NoFullControlPreparation) {
            $helperSvc = Get-Service -Name 'CommandCorePrivilegedHelper' -ErrorAction SilentlyContinue
            $preSnap = Read-AgentHealthSnapshot -StateRoot $stateRoot -BinaryPath $binary
            $shouldInvokeUac = (!$helperSvc) -or ($helperSvc.Status -ne 'Running') -or $Upgrade -or $Repair -or ($preSnap.local_max -ne 'FULL_CONTROL') -or (-not $preSnap.privileged_helper) -or (-not [string]::IsNullOrEmpty($preSnap.policy_error))
        }
    }
    if ($shouldInvokeUac) {
        $uacAttempted = $true
        $handoffDir = Join-Path $temp 'uac-handoff'
        New-Item -ItemType Directory -Path $handoffDir -Force | Out-Null
        # Allow Administrators to read the staged script/binary and write sanitized diagnostics
        # even when a standard user authorizes over-the-shoulder UAC with a separate Admin account.
        try {
            $hAcl = Get-Acl -LiteralPath $handoffDir -ErrorAction Stop
            $hAcl.SetAccessRuleProtection($true, $false)
            foreach ($sid in @($identity.User.Value, 'S-1-5-18', 'S-1-5-32-544')) {
                $hRule = [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),
                    'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
                $hAcl.AddAccessRule($hRule)
            }
            Set-Acl -LiteralPath $handoffDir -AclObject $hAcl
        } catch { }
        $handoffScript = Join-Path $handoffDir 'commandcore-install.ps1'
        $handoffBinary = Join-Path $handoffDir 'commandcore-agent.exe'
        $handoffDiag = Join-Path $handoffDir 'prep-result.json'
        Copy-Item -LiteralPath $PSCommandPath -Destination $handoffScript -Force
        Copy-Item -LiteralPath $binary -Destination $handoffBinary -Force
        if ((Get-FileHash -LiteralPath $handoffBinary -Algorithm SHA256).Hash.ToLowerInvariant() -cne $VerifierSha256) {
            throw 'Staged helper binary checksum mismatch.'
        }
        try {
            if ($ResetLocalPolicyToStandard) {
                Write-Output 'Requesting Administrator approval (UAC) to remove privileged helper and reset local policy to STANDARD...'
                $elevArgs = @(
                    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $handoffScript + '"'),
                    '-PrepareFullControl',
                    '-ResetLocalPolicyToStandard',
                    '-DiagnosticPath', ('"' + $handoffDiag + '"')
                )
            } else {
                Write-Output 'Requesting one-time Administrator approval (UAC) to enable local FULL_CONTROL capability...'
                $elevArgs = @(
                    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $handoffScript + '"'),
                    '-PrepareFullControl',
                    '-HelperBinary', ('"' + $handoffBinary + '"'),
                    '-OwnerSid', $identity.User.Value,
                    '-Server', $Server,
                    '-ReleasePublicKey', ('"' + $ReleasePublicKey + '"'),
                    '-DiagnosticPath', ('"' + $handoffDiag + '"')
                )
            }
            $proc = Start-Process -FilePath 'powershell.exe' -ArgumentList $elevArgs -Verb RunAs -Wait -PassThru
            if (Test-Path -LiteralPath $handoffDiag -PathType Leaf) {
                try {
                    Copy-Item -LiteralPath $handoffDiag -Destination (Join-Path $stateRoot 'full-control-prep.json') -Force
                    $prepDiag = Get-Content -LiteralPath $handoffDiag -Raw | ConvertFrom-Json -ErrorAction Stop
                } catch { }
            }
            if ($proc.ExitCode -eq 0) {
                $uacSucceeded = $true
            } else {
                $detail = if ($prepDiag -and $prepDiag.PSObject.Properties['stage'] -and $prepDiag.stage) { ' stage=' + $prepDiag.stage + ' detail=' + [string]$prepDiag.error } else { '' }
                Write-Warning ('Administrator helper setup exited with code ' + $proc.ExitCode + '.' + $detail)
            }
        } catch {
            $uacDeclined = $true
            Write-Warning ('Administrator approval was declined or unavailable (' + (Protect-DiagnosticText $_.Exception.Message) + ').')
        }
        # Always restart the Agent task after UAC attempt so live policy, helper probe,
        # and capabilities are freshly re-verified and reported to the server.
        $recheckTime = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        Stop-ManagedAgentProcesses -AgentRoot $root
        Start-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        $recheckDeadline = (Get-Date).AddSeconds(30)
        while ((Get-Date) -lt $recheckDeadline) {
            try {
                $h2 = Get-Content -LiteralPath (Join-Path $stateRoot 'health.json') -Raw | ConvertFrom-Json
                if ($h2.connected -eq $true -and $h2.observed_at_unix -gt $recheckTime) { break }
            } catch { }
            Start-Sleep -Milliseconds 500
        }
    }

    $finalSnap = Read-AgentHealthSnapshot -StateRoot $stateRoot -BinaryPath $binary
    if ($finalSnap.policy_error) {
        Write-Warning ('Installed signed user Agent ' + $metadata.version + ', but local policy validation failed (' + $finalSnap.policy_error + '). Effective local permission is ' + $finalSnap.local_max + ' and remote jobs are disabled. Open Workspace -> Device Access -> Repair local setup to fix or reset C:\ProgramData\CommandCore\agent-policy.json.')
    } elseif ($finalSnap.local_max -eq 'FULL_CONTROL' -and $finalSnap.privileged_helper) {
        Write-Output ('Installed signed user Agent ' + $metadata.version + '. Effective local permission: FULL_CONTROL (privileged helper running; update trust configured=' + $finalSnap.update_trust_configured + ').')
    } elseif ($finalSnap.local_max -eq 'STANDARD') {
        $reason = if ($ResetLocalPolicyToStandard) { 'Local policy reset to STANDARD.' }
            elseif ($NoFullControlPreparation) { 'FULL_CONTROL preparation skipped by user choice.' }
            elseif ($uacDeclined) { 'Administrator UAC prompt declined or unavailable.' }
            elseif ($uacAttempted -and -not $uacSucceeded) { 'Administrator helper setup did not complete; partial changes were rolled back.' }
            else { 'FULL_CONTROL remains disabled.' }
        Write-Output ('Installed signed user Agent ' + $metadata.version + '. Effective local permission: STANDARD (privileged helper not active; update trust configured=' + $finalSnap.update_trust_configured + '). ' + $reason)
    } else {
        Write-Warning ('Installed signed user Agent ' + $metadata.version + '. Effective local permission: ' + $finalSnap.local_max + ' (privileged helper=' + $finalSnap.privileged_helper + '; update trust configured=' + $finalSnap.update_trust_configured + ').')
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
