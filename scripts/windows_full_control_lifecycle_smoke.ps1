<#
Disposable Windows CI acceptance gate for real FULL_CONTROL helper lifecycle:
1. Standard-mode baseline without Administrator (update trust configured, remote_jobs_enabled=true)
2. Partial elevation failure rollback (does NOT poison STANDARD mode; writes sanitized diagnostics)
3. Successful elevation via install/windows.ps1 -PrepareFullControl (real LocalSystem SCM + named pipe + ACLs)
4. Concurrent capability/helper probes (verifies pipe concurrency headroom)
5. Invalid/corrupt agent-policy.json fails closed (READ_ONLY + local_remote_jobs_disabled)
6. Existing-device repair/recovery preserves device identity and restores FULL_CONTROL
7. Clean reset to STANDARD preserves device identity and update trust
8. Live STANDARD/FULL_CONTROL roundtrip, revocation, actual complete uninstall and new identity
#>
param(
    [Parameter(Mandatory=$true)][string]$Binary,
    [Parameter(Mandatory=$true)][switch]$ConfirmDisposableRunner
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not $ConfirmDisposableRunner -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_OS -cne 'Windows') {
    throw 'Disposable GitHub Windows runner required.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Elevated disposable runner required.'
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$installer = Join-Path $repoRoot 'install\windows.ps1'
$resolvedBinary = (Resolve-Path -LiteralPath $Binary -ErrorAction Stop).Path
$svcName = 'CommandCorePrivilegedHelper'
$dataDir = Join-Path $env:ProgramData 'CommandCore'
$installDir = Join-Path $env:ProgramFiles 'CommandCore'
$icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
$sc = Join-Path $env:SystemRoot 'System32\sc.exe'
$pubKey = 'YjnNiMtQFxG7MhHwXLK4SDD2AiyTjgFVvqoS0t/whWE='
$serverOrigin = 'https://commandcore.app'

$workDir = Join-Path ([IO.Path]::GetTempPath()) ('cc-win-fc-smoke-' + [Guid]::NewGuid().ToString('N'))
$userName = 'ccfc' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
$account = $null
$credential = $null

function Invoke-AsStandardUser([string]$ExePath, [string[]]$ArgList, [string]$StatePath) {
    $outFile = Join-Path $workDir ('out-' + [Guid]::NewGuid().ToString('N') + '.txt')
    $errFile = Join-Path $workDir ('err-' + [Guid]::NewGuid().ToString('N') + '.txt')
    $runnerScript = Join-Path $workDir ('run-' + [Guid]::NewGuid().ToString('N') + '.ps1')
    $escapedArgs = ($ArgList | ForEach-Object { "'" + $_.Replace("'", "''") + "'" }) -join ', '
    @"
`$ErrorActionPreference = 'Stop'
`$env:COMMANDCORE_AGENT_STATE = '$StatePath'
& '$ExePath' @($escapedArgs)
exit `$LASTEXITCODE
"@ | Set-Content -LiteralPath $runnerScript -Encoding UTF8
    $proc = Start-Process -FilePath 'powershell.exe' `
        -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $runnerScript) `
        -Credential $credential -LoadUserProfile -WorkingDirectory $workDir `
        -RedirectStandardOutput $outFile -RedirectStandardError $errFile -PassThru -ErrorAction Stop
    try {
        if (-not $proc.WaitForExit(45000)) {
            $proc.Kill()
            $proc.WaitForExit()
            throw 'Standard-user command timed out.'
        }
        $stdout = if (Test-Path -LiteralPath $outFile) { Get-Content -LiteralPath $outFile -Raw } else { '' }
        $stderr = if (Test-Path -LiteralPath $errFile) { Get-Content -LiteralPath $errFile -Raw } else { '' }
        return [pscustomobject]@{
            ExitCode = $proc.ExitCode
            Stdout = $stdout
            Stderr = $stderr
        }
    } finally {
        $proc.Dispose()
    }
}

function Get-UserCapabilities([string]$ExePath, [string]$StatePath) {
    $res = Invoke-AsStandardUser -ExePath $ExePath -ArgList @('capabilities') -StatePath $StatePath
    if ($res.ExitCode -ne 0) {
        throw ('capabilities exited ' + $res.ExitCode + ': ' + $res.Stderr)
    }
    return ($res.Stdout | ConvertFrom-Json -ErrorAction Stop)
}

function Assert-Eq($Actual, $Expected, [string]$Label) {
    if ($Actual -ne $Expected) {
        throw ('ASSERT FAILED [' + $Label + ']: expected=' + [string]$Expected + ' actual=' + [string]$Actual)
    }
}

try {
    New-Item -ItemType Directory -Path $workDir -Force | Out-Null
    $password = ConvertTo-SecureString ('aA1!' + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $account = New-LocalUser -Name $userName -Password $password -AccountNeverExpires -Description 'CommandCore CI FULL_CONTROL smoke'
    $ownerSid = $account.SID.Value
    $credential = [pscredential]::new("$env:COMPUTERNAME\$userName", $password)

    # Grant the disposable user RX/W on the work directory so the user can execute the copied binary and read state.
    & $icacls $workDir '/inheritance:r' '/grant:r' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' ('*' + $ownerSid + ':(OI)(CI)F') | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Failed to ACL smoke workDir.' }

    $userBin = Join-Path $workDir 'commandcore-agent.exe'
    Copy-Item -LiteralPath $resolvedBinary -Destination $userBin -Force

    $userStateDir = Join-Path $workDir 'State'
    New-Item -ItemType Directory -Path $userStateDir -Force | Out-Null
    $deviceId = [Guid]::NewGuid().ToString()
    $statePath = Join-Path $userStateDir 'agent.json'
    @{
        device_id = $deviceId
        control_url = $serverOrigin
        agent_url = 'wss://commandcore.app/agent'
    } | ConvertTo-Json | Set-Content -LiteralPath $statePath -Encoding UTF8
    $trustPath = Join-Path $userStateDir 'update-trust.json'
    @{
        update_public_key_b64 = $pubKey
        update_manifest_origins = @($serverOrigin)
    } | ConvertTo-Json | Set-Content -LiteralPath $trustPath -Encoding UTF8

    Write-Output '=== CASE 1: Standard baseline without Administrator ==='
    $caps1 = Get-UserCapabilities -ExePath $userBin -StatePath $statePath
    Assert-Eq $caps1.configured_max_permission_profile 'STANDARD' 'case1.configured_max'
    Assert-Eq $caps1.local_max_permission_profile 'STANDARD' 'case1.local_max'
    Assert-Eq $caps1.privileged_helper $false 'case1.privileged_helper'
    Assert-Eq $caps1.remote_jobs_enabled $true 'case1.remote_jobs_enabled'
    Assert-Eq $caps1.policy_error $null 'case1.policy_error'
    Assert-Eq $caps1.agent_update_trust_configured $true 'case1.update_trust'

    Write-Output '=== CASE 2: Partial elevation failure rolls back cleanly without poisoning STANDARD ==='
    $badBin = Join-Path $workDir 'broken-helper.exe'
    # Copy cmd.exe (not a valid Windows SCM service) so Start-Service fails cleanly
    Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\where.exe') -Destination $badBin -Force
    $diag2 = Join-Path $workDir 'diag-case2.json'
    $failedAsExpected = $false
    try {
        & $installer -PrepareFullControl -HelperBinary $badBin -OwnerSid $ownerSid -Server $serverOrigin -ReleasePublicKey $pubKey -DiagnosticPath $diag2
    } catch {
        $failedAsExpected = $true
    }
    Assert-Eq $failedAsExpected $true 'case2.failed_as_expected'
    if (-not (Test-Path -LiteralPath $diag2 -PathType Leaf)) { throw 'case2 diagnostic JSON missing' }
    $d2 = Get-Content -LiteralPath $diag2 -Raw | ConvertFrom-Json
    Assert-Eq $d2.ok $false 'case2.diag.ok'
    Assert-Eq $d2.rolled_back $true 'case2.diag.rolled_back'
    if ([string]::IsNullOrWhiteSpace($d2.stage)) { throw 'case2 diag stage empty' }
    if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) { throw 'case2 leaked service after rollback' }
    if (Test-Path -LiteralPath (Join-Path $dataDir 'agent-policy.json')) { throw 'case2 leaked agent-policy.json after rollback' }
    if (Test-Path -LiteralPath (Join-Path $dataDir 'helper.key')) { throw 'case2 leaked helper.key after rollback' }
    $caps2 = Get-UserCapabilities -ExePath $userBin -StatePath $statePath
    Assert-Eq $caps2.local_max_permission_profile 'STANDARD' 'case2.post_rollback_local_max'
    Assert-Eq $caps2.remote_jobs_enabled $true 'case2.post_rollback_remote_jobs'
    Assert-Eq $caps2.policy_error $null 'case2.post_rollback_policy_error'
    Assert-Eq $caps2.agent_update_trust_configured $true 'case2.post_rollback_update_trust'

    Write-Output '=== CASE 3: Successful FULL_CONTROL elevation (real SCM + ACLs + named pipe) ==='
    $diag3 = Join-Path $workDir 'diag-case3.json'
    & $installer -PrepareFullControl -HelperBinary $resolvedBinary -OwnerSid $ownerSid -Server $serverOrigin -ReleasePublicKey $pubKey -DiagnosticPath $diag3
    $d3 = Get-Content -LiteralPath $diag3 -Raw | ConvertFrom-Json
    Assert-Eq $d3.ok $true 'case3.diag.ok'
    Assert-Eq $d3.stage 'complete' 'case3.diag.stage'
    Assert-Eq $d3.service_status 'Running' 'case3.diag.service_status'
    foreach ($aclTarget in @($dataDir, (Join-Path $dataDir 'agent-policy.json'), (Join-Path $dataDir 'helper.key'))) {
        $acl = Get-Acl -LiteralPath $aclTarget
        Assert-Eq $acl.AreAccessRulesProtected $true ('case3.acl.protected:' + $aclTarget)
        Assert-Eq $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value 'S-1-5-32-544' ('case3.acl.owner:' + $aclTarget)
    }
    $caps3 = Get-UserCapabilities -ExePath $userBin -StatePath $statePath
    Assert-Eq $caps3.configured_max_permission_profile 'FULL_CONTROL' 'case3.configured_max'
    Assert-Eq $caps3.local_max_permission_profile 'FULL_CONTROL' 'case3.local_max'
    Assert-Eq $caps3.privileged_helper $true 'case3.privileged_helper'
    Assert-Eq $caps3.remote_jobs_enabled $true 'case3.remote_jobs_enabled'
    Assert-Eq $caps3.policy_error $null 'case3.policy_error'
    Assert-Eq $caps3.agent_update_trust_configured $true 'case3.update_trust'

    Write-Output '=== CASE 4: Concurrent helper probes keep service healthy ==='
    $jobs = 1..4 | ForEach-Object {
        Start-Job -ScriptBlock {
            param($exe, $st, $cred, $wd)
            $outF = Join-Path $wd ('conc-' + [Guid]::NewGuid().ToString('N') + '.txt')
            $scF = Join-Path $wd ('conc-' + [Guid]::NewGuid().ToString('N') + '.ps1')
            "`$env:COMMANDCORE_AGENT_STATE='$st'; & '$exe' capabilities; exit `$LASTEXITCODE" | Set-Content -LiteralPath $scF -Encoding UTF8
            $p = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$scF) -Credential $cred -LoadUserProfile -WorkingDirectory $wd -RedirectStandardOutput $outF -PassThru -Wait
            if ($p.ExitCode -ne 0) { throw ('concurrent exit ' + $p.ExitCode) }
            $c = Get-Content -LiteralPath $outF -Raw | ConvertFrom-Json
            if ($c.privileged_helper -ne $true -or $c.local_max_permission_profile -ne 'FULL_CONTROL') {
                throw ('concurrent probe failed: ' + ($c | ConvertTo-Json -Compress))
            }
        } -ArgumentList $userBin, $statePath, $credential, $workDir
    }
    $jobs | Wait-Job -Timeout 60 | Receive-Job | Out-Null
    $jobs | Remove-Job -Force
    Assert-Eq (Get-Service -Name $svcName).Status 'Running' 'case4.service_still_running'

    Write-Output '=== CASE 5: Corrupt/untrusted agent-policy.json still fails closed ==='
    $policyPath = Join-Path $dataDir 'agent-policy.json'
    [IO.File]::WriteAllText($policyPath, '{corrupt', [Text.UTF8Encoding]::new($false))
    $caps5 = Get-UserCapabilities -ExePath $userBin -StatePath $statePath
    Assert-Eq $caps5.configured_max_permission_profile 'READ_ONLY' 'case5.configured_max'
    Assert-Eq $caps5.local_max_permission_profile 'READ_ONLY' 'case5.local_max'
    Assert-Eq $caps5.remote_jobs_enabled $false 'case5.remote_jobs_enabled'
    Assert-Eq $caps5.policy_error 'invalid_or_unreadable_or_untrusted' 'case5.policy_error'
    Assert-Eq $caps5.privileged_helper $false 'case5.privileged_helper'
    Assert-Eq $caps5.agent_update_trust_configured $true 'case5.update_trust_preserved'

    Write-Output '=== CASE 5b: Valid JSON with untrusted writable ACL still fails closed ==='
    $validPolicyJson = @{ configured_max_permission_profile = 'FULL_CONTROL'; remote_jobs_enabled = $true; owner_sid = $ownerSid } | ConvertTo-Json
    [IO.File]::WriteAllText($policyPath, $validPolicyJson, [Text.UTF8Encoding]::new($false))
    & $icacls $policyPath '/grant' '*S-1-5-32-545:M' | Out-Null
    $caps5b = Get-UserCapabilities -ExePath $userBin -StatePath $statePath
    Assert-Eq $caps5b.configured_max_permission_profile 'READ_ONLY' 'case5b.configured_max'
    Assert-Eq $caps5b.local_max_permission_profile 'READ_ONLY' 'case5b.local_max'
    Assert-Eq $caps5b.remote_jobs_enabled $false 'case5b.remote_jobs_enabled'
    Assert-Eq $caps5b.policy_error 'invalid_or_unreadable_or_untrusted' 'case5b.policy_error'
    Assert-Eq $caps5b.privileged_helper $false 'case5b.privileged_helper'

    Write-Output '=== CASE 6: Existing-device repair recovers FULL_CONTROL while preserving identity ==='
    $diag6 = Join-Path $workDir 'diag-case6.json'
    & $installer -PrepareFullControl -HelperBinary $resolvedBinary -OwnerSid $ownerSid -Server $serverOrigin -ReleasePublicKey $pubKey -DiagnosticPath $diag6
    $d6 = Get-Content -LiteralPath $diag6 -Raw | ConvertFrom-Json
    Assert-Eq $d6.ok $true 'case6.diag.ok'
    $caps6 = Get-UserCapabilities -ExePath $userBin -StatePath $statePath
    Assert-Eq $caps6.local_max_permission_profile 'FULL_CONTROL' 'case6.local_max'
    Assert-Eq $caps6.privileged_helper $true 'case6.privileged_helper'
    Assert-Eq $caps6.remote_jobs_enabled $true 'case6.remote_jobs_enabled'
    Assert-Eq $caps6.policy_error $null 'case6.policy_error'
    Assert-Eq ((Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json).device_id) $deviceId 'case6.device_id_preserved'

    Write-Output '=== CASE 7: Clean reset to STANDARD preserves device identity & update trust ==='
    $diag7 = Join-Path $workDir 'diag-case7.json'
    & $installer -PrepareFullControl -ResetLocalPolicyToStandard -DiagnosticPath $diag7
    $d7 = Get-Content -LiteralPath $diag7 -Raw | ConvertFrom-Json
    Assert-Eq $d7.ok $true 'case7.diag.ok'
    if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) { throw 'case7 service still present' }
    $caps7 = Get-UserCapabilities -ExePath $userBin -StatePath $statePath
    Assert-Eq $caps7.local_max_permission_profile 'STANDARD' 'case7.local_max'
    Assert-Eq $caps7.privileged_helper $false 'case7.privileged_helper'
    Assert-Eq $caps7.remote_jobs_enabled $true 'case7.remote_jobs_enabled'
    Assert-Eq $caps7.policy_error $null 'case7.policy_error'
    Assert-Eq $caps7.agent_update_trust_configured $true 'case7.update_trust'
    Assert-Eq ((Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json).device_id) $deviceId 'case7.device_id_preserved'

    Write-Output '=== CASE 8: Real Windows revocation, single-instance lock, complete uninstall, and clean reinstall with new device_id ==='
    $serverScript = Join-Path $workDir 'ci_lifecycle_server.py'
    $portFile = Join-Path $workDir 'ci_server_port.txt'
    $dbPath = Join-Path $workDir 'ci_lifecycle.sqlite3'
    $apiToken = 'ci-win-lifecycle-token-0123456789abcdef0123456789'
    @'
import os, socket, sys
from pathlib import Path
port_file = Path(sys.argv[1])
db_path = sys.argv[2]
token = sys.argv[3]
s = socket.socket()
s.bind(("127.0.0.1", 0))
port = s.getsockname()[1]
s.close()
os.environ["COMMANDCORE_DB"] = db_path
os.environ["COMMANDCORE_API_TOKEN"] = token
os.environ["COMMANDCORE_SESSION_SECRET"] = "ci-win-session-secret-0123456789abcdef0123456789"
os.environ["COMMANDCORE_PUBLIC_BOOTSTRAP_ENABLED"] = "true"
os.environ["COMMANDCORE_BOOTSTRAP_SUBJECT"] = "ci-win-owner"
os.environ["COMMANDCORE_PUBLIC_BASE_URL"] = f"http://127.0.0.1:{port}"
os.environ["COMMANDCORE_OAUTH_ENABLED"] = "false"
os.environ["COMMANDCORE_PRIVATE_OWNER_SUBJECT"] = ""
import uvicorn
from commandcore_server import main as m
port_file.write_text(str(port), encoding="ascii")
uvicorn.run(m.app, host="127.0.0.1", port=port, log_level="error")
'@ | Set-Content -LiteralPath $serverScript -Encoding UTF8
    $srvProc = Start-Process -FilePath 'python' -ArgumentList @($serverScript, $portFile, $dbPath, $apiToken) -PassThru -WindowStyle Hidden
    try {
        $srvDeadline = (Get-Date).AddSeconds(20)
        while ((Get-Date) -lt $srvDeadline -and -not (Test-Path -LiteralPath $portFile)) { Start-Sleep -Milliseconds 200 }
        if (-not (Test-Path -LiteralPath $portFile)) { throw 'case8 server failed to start' }
        $srvPort = (Get-Content -LiteralPath $portFile -Raw).Trim()
        $srvUrl = 'http://127.0.0.1:' + $srvPort
        $wsUrl = 'ws://127.0.0.1:' + $srvPort + '/agent'
        $hWait = (Get-Date).AddSeconds(15)
        while ((Get-Date) -lt $hWait) {
            try { $hz = Invoke-RestMethod -Uri ($srvUrl + '/healthz') -TimeoutSec 2; if ($hz) { break } } catch { }
            Start-Sleep -Milliseconds 250
        }
        $headers = @{ Authorization = ('Bearer ' + $apiToken) }
        $tokResp = Invoke-RestMethod -Method Post -Uri ($srvUrl + '/api/enrollment-tokens') -Headers $headers -ContentType 'application/json' -Body '{"ttl_seconds":300}'
        $enrollTok1 = [string]$tokResp.token

        $liveAppData = Join-Path $workDir 'LiveLocalAppData'
        $liveBase = Join-Path $liveAppData 'CommandCore'
        $liveStateDir = Join-Path $liveBase 'State'
        New-Item -ItemType Directory -Path $liveStateDir -Force | Out-Null
        & $icacls $liveStateDir '/inheritance:r' '/grant:r' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' ('*' + $ownerSid + ':(OI)(CI)F') | Out-Null
        $liveStatePath = Join-Path $liveStateDir 'agent.json'
        $liveHealthPath = Join-Path $liveStateDir 'health.json'

        $e1 = Invoke-AsStandardUser -ExePath $userBin -ArgList @('enroll', $enrollTok1, '--control-url', $srvUrl, '--agent-url', $wsUrl, '--state', $liveStatePath, '--insecure') -StatePath $liveStatePath
        Assert-Eq $e1.ExitCode 0 'case8.enroll1'
        $devId1 = [string]((Get-Content -LiteralPath $liveStatePath -Raw | ConvertFrom-Json).device_id)
        Invoke-RestMethod -Method Post -Uri ($srvUrl + '/api/devices/' + $devId1 + '/approve') -Headers $headers | Out-Null

        # Prepare the real helper while the server remains STANDARD.
        & $installer -PrepareFullControl -HelperBinary $resolvedBinary -OwnerSid $ownerSid -Server $serverOrigin -ReleasePublicKey $pubKey -DiagnosticPath (Join-Path $workDir 'diag-case8.json')
        # Start live agent #1 as disposable standard user
        $runScript1 = Join-Path $workDir 'run-live1.ps1'
        "`$env:COMMANDCORE_AGENT_STATE='$liveStatePath'; `$env:COMMANDCORE_AGENT_HEALTH_FILE='$liveHealthPath'; & '$userBin' run --state '$liveStatePath'; exit `$LASTEXITCODE" | Set-Content -LiteralPath $runScript1 -Encoding UTF8
        $agent1 = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$runScript1) -Credential $credential -LoadUserProfile -WorkingDirectory $workDir -PassThru
        try {
            $cWait = (Get-Date).AddSeconds(20)
            $connected1 = $false
            while ((Get-Date) -lt $cWait) {
                if (Test-Path -LiteralPath $liveHealthPath) {
                    try {
                        $hj = Get-Content -LiteralPath $liveHealthPath -Raw | ConvertFrom-Json
                        if ($hj.connected -eq $true -and [string]$hj.device_id -ceq $devId1) { $connected1 = $true; break }
                    } catch { }
                }
                Start-Sleep -Milliseconds 250
            }
            Assert-Eq $connected1 $true 'case8.agent1_connected'

            # Exercise panel API changes against a real native Agent and LocalSystem helper.
            $deviceWait = (Get-Date).AddSeconds(15)
            $liveDevice = $null
            while ((Get-Date) -lt $deviceWait) {
                $deviceList = Invoke-RestMethod -Uri ($srvUrl + '/api/devices') -Headers $headers
                $matching = @($deviceList.devices | Where-Object { $_.id -ceq $devId1 -and $_.status -eq 'online' })
                if ($matching.Count -eq 1 -and $matching[0].capabilities.privileged_helper -eq $true) { $liveDevice = $matching[0]; break }
                Start-Sleep -Milliseconds 250
            }
            if (!$liveDevice) { throw 'case8 real helper capability not observed by server' }
            Assert-Eq $liveDevice.permission_profile 'STANDARD' 'case8.initial_standard'
            Assert-Eq $liveDevice.capabilities.privileged_helper $true 'case8.live_helper'
            function Invoke-LiveMcp([string]$Name, [hashtable]$Arguments) {
                $mcpHeaders = @{ Authorization=('Bearer ' + $apiToken); Accept='application/json, text/event-stream'; 'MCP-Protocol-Version'='2026-07-28'; 'Mcp-Method'='tools/call'; 'Mcp-Name'=$Name }
                $body = @{ jsonrpc='2.0'; id=1; method='tools/call'; params=@{name=$Name; arguments=$Arguments; _meta=@{'io.modelcontextprotocol/protocolVersion'='2026-07-28'; 'io.modelcontextprotocol/clientInfo'=@{name='windows-lifecycle-ci';version='1.0'}; 'io.modelcontextprotocol/clientCapabilities'=@{}}} } | ConvertTo-Json -Depth 12 -Compress
                $reply = Invoke-RestMethod -Method Post -Uri ($srvUrl + '/mcp') -Headers $mcpHeaders -ContentType 'application/json' -Body $body -TimeoutSec 30
                if (!$reply.PSObject.Properties['result'] -or !$reply.result -or
                    ($reply.result.PSObject.Properties['isError'] -and $reply.result.isError)) { throw 'Live MCP fixture request failed.' }
                return $reply.result.structuredContent
            }
            $selection = (Invoke-LiveMcp 'devices.select' @{device=$devId1}).selection_id
            foreach ($profile in @('STANDARD', 'FULL_CONTROL', 'STANDARD', 'FULL_CONTROL')) {
                $setProfile = Invoke-RestMethod -Method Post -Uri ($srvUrl + '/api/devices/' + $devId1 + '/permissions') -Headers $headers -ContentType 'application/json' -Body (@{profile=$profile} | ConvertTo-Json -Compress)
                Assert-Eq $setProfile.device.permission_profile $profile ('case8.panel.' + $profile)
                $who = Invoke-LiveMcp 'shell.exec' @{selection_id=$selection;command='whoami /user /fo csv /nh'}
                $expectedSid = if ($profile -eq 'FULL_CONTROL') { 'S-1-5-18' } else { $ownerSid }
                if ([string]$who.stdout -notmatch ('"' + [regex]::Escape($expectedSid) + '"')) {
                    throw ('case8 remote execution identity mismatch under ' + $profile)
                }
            }
            # Duplicate instance against the SAME state file must exit cleanly (0) without displacing agent1
            $dup = Invoke-AsStandardUser -ExePath $userBin -ArgList @('run', '--state', $liveStatePath) -StatePath $liveStatePath
            Assert-Eq $dup.ExitCode 0 'case8.dup_exits_0'
            Assert-Eq $agent1.HasExited $false 'case8.agent1_still_running'

            # Revoke device_id_1 -> agent1 must stop retrying and exit 0 on its own
            Invoke-RestMethod -Method Post -Uri ($srvUrl + '/api/devices/' + $devId1 + '/revoke') -Headers $headers | Out-Null
            if (-not $agent1.WaitForExit(20000)) {
                $agent1.Kill()
                throw 'case8 agent1 did not stop after permanent revocation'
            }
            Assert-Eq $agent1.ExitCode 0 'case8.agent1_clean_exit_on_revoke'
            $hRev = Get-Content -LiteralPath $liveHealthPath -Raw | ConvertFrom-Json
            Assert-Eq $hRev.connected $false 'case8.health_disconnected'
            Assert-Eq $hRev.revoked $true 'case8.health_revoked'

            # check-identity authoritatively reports revoked
            $chk = Invoke-AsStandardUser -ExePath $userBin -ArgList @('check-identity', '--state', $liveStatePath) -StatePath $liveStatePath
            Assert-Eq $chk.ExitCode 0 'case8.check_identity_exit'
            Assert-Eq ([string](($chk.Stdout | ConvertFrom-Json).status)) 'revoked' 'case8.check_identity_revoked'

            # Re-launching agent on revoked state must immediately exit 0 instead of looping
            $relaunch = Invoke-AsStandardUser -ExePath $userBin -ArgList @('run', '--state', $liveStatePath) -StatePath $liveStatePath
            Assert-Eq $relaunch.ExitCode 0 'case8.revoked_relaunch_exits_0'
        } finally {
            if (-not $agent1.HasExited) { $agent1.Kill(); $agent1.WaitForExit() }
            $agent1.Dispose()
        }

        # Run the actual complete uninstall against the isolated identity and
        # real helper. Signed user files and a real task are separately tested
        # in windows_real_task_uninstall_probe.ps1. Never delete the identity
        # manually before proving the product uninstaller removed it.
        $uninstaller = Join-Path $repoRoot 'install\uninstall-windows.ps1'
        $previousAppData = $env:LOCALAPPDATA
        try {
            $env:LOCALAPPDATA = $liveAppData
            & $uninstaller -Complete
        } finally {
            $env:LOCALAPPDATA = $previousAppData
        }
        if ((Test-Path -LiteralPath $liveBase) -or (Get-Service -Name $svcName -ErrorAction SilentlyContinue) -or
            (Test-Path -LiteralPath (Join-Path $dataDir 'agent-policy.json')) -or
            (Test-Path -LiteralPath (Join-Path $dataDir 'helper.key')) -or
            (Test-Path -LiteralPath (Join-Path $installDir 'commandcore-agent.exe')) -or
            (Test-Path -LiteralPath (Join-Path $installDir 'commandcore-windows-helper-service.exe'))) {
            throw 'case8 complete uninstall left identity or helper artifacts'
        }

        # Fresh enrollment must use a new ID; recreate only the fixture directory.
        New-Item -ItemType Directory -Path $liveStateDir -Force | Out-Null
        & $icacls $liveStateDir '/inheritance:r' '/grant:r' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' ('*' + $ownerSid + ':(OI)(CI)F') | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'case8 fresh state ACL failed' }
        $tokResp2 = Invoke-RestMethod -Method Post -Uri ($srvUrl + '/api/enrollment-tokens') -Headers $headers -ContentType 'application/json' -Body '{"ttl_seconds":300}'
        $e2 = Invoke-AsStandardUser -ExePath $userBin -ArgList @('enroll', [string]$tokResp2.token, '--control-url', $srvUrl, '--agent-url', $wsUrl, '--state', $liveStatePath, '--insecure') -StatePath $liveStatePath
        Assert-Eq $e2.ExitCode 0 'case8.enroll2'
        $devId2 = [string]((Get-Content -LiteralPath $liveStatePath -Raw | ConvertFrom-Json).device_id)
        if ($devId2 -ceq $devId1) { throw 'case8 re-enrollment reused revoked device_id' }
        Invoke-RestMethod -Method Post -Uri ($srvUrl + '/api/devices/' + $devId2 + '/approve') -Headers $headers | Out-Null
        $chk2 = Invoke-AsStandardUser -ExePath $userBin -ArgList @('check-identity', '--state', $liveStatePath) -StatePath $liveStatePath
        Assert-Eq ([string](($chk2.Stdout | ConvertFrom-Json).status)) 'active' 'case8.new_identity_active'
    } finally {
        if ($srvProc -and -not $srvProc.HasExited) { $srvProc.Kill(); $srvProc.WaitForExit() }
        if ($srvProc) { $srvProc.Dispose() }
    }

    Write-Output 'WINDOWS_FULL_CONTROL_LIFECYCLE_SMOKE=PASS'
} finally {
    try {
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($svc) {
            if ($svc.Status -ne 'Stopped') { Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue }
            & $sc delete $svcName | Out-Null
            Start-Sleep -Seconds 1
        }
    } catch { }
    foreach ($p in @((Join-Path $dataDir 'agent-policy.json'), (Join-Path $dataDir 'helper.key'), (Join-Path $installDir 'commandcore-agent.exe'), (Join-Path $installDir 'commandcore-windows-helper-service.exe'))) {
        try { if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue } } catch { }
    }
    try { if (Test-Path -LiteralPath $dataDir) { Remove-Item -LiteralPath $dataDir -Recurse -Force -ErrorAction SilentlyContinue } } catch { }
    try { if (Test-Path -LiteralPath $installDir) { Remove-Item -LiteralPath $installDir -Recurse -Force -ErrorAction SilentlyContinue } } catch { }
    try { if ($account) { Remove-LocalUser -Name $userName -ErrorAction SilentlyContinue } } catch { }
    try { if (Test-Path -LiteralPath $workDir) { Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue } } catch { }
}
