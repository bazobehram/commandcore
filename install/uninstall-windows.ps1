# CommandCore Windows uninstaller.
# Default (no flags): removes managed Agent files/task while preserving State
# for explicit panel revocation.
# -Complete: stops managed processes/task, removes Agent binaries, removes
# local State/identity, and elevates once via UAC to remove the privileged
# helper service and ProgramData policy/key when present.
[CmdletBinding()]
param(
    [switch]$Complete,
    [switch]$RemoveIdentity,
    [switch]$RemovePrivilegedHelper
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Stop-AndDeleteHelperService {
    $svcName = 'CommandCorePrivilegedHelper'
    $sc = Join-Path $env:SystemRoot 'System32\sc.exe'
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
            $deadline = (Get-Date).AddSeconds(20)
            while ((Get-Date) -lt $deadline) {
                $cur = Get-Service -Name $svcName -ErrorAction SilentlyContinue
                if (-not $cur -or $cur.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped) { break }
                Start-Sleep -Milliseconds 250
            }
        }
        & $sc delete $svcName | Out-Null
        $delDeadline = (Get-Date).AddSeconds(15)
        while ((Get-Date) -lt $delDeadline) {
            if (-not (Get-Service -Name $svcName -ErrorAction SilentlyContinue)) { break }
            Start-Sleep -Milliseconds 250
        }
    }
    $dataDir = Join-Path $env:ProgramData 'CommandCore'
    foreach ($name in @('helper.key', 'agent-policy.json')) {
        $p = Join-Path $dataDir $name
        if (Test-Path -LiteralPath $p -PathType Leaf) { Remove-Item -LiteralPath $p -Force }
    }
    if ((Test-Path -LiteralPath $dataDir -PathType Container) -and (@(Get-ChildItem -LiteralPath $dataDir -Force).Count -eq 0)) {
        Remove-Item -LiteralPath $dataDir -Force -ErrorAction SilentlyContinue
    }
    $installDir = Join-Path $env:ProgramFiles 'CommandCore'
    foreach ($exeName in @('commandcore-windows-helper-service.exe', 'commandcore-agent.exe')) {
        $helperExe = Join-Path $installDir $exeName
        if (Test-Path -LiteralPath $helperExe -PathType Leaf) { Remove-Item -LiteralPath $helperExe -Force }
    }
    if ((Test-Path -LiteralPath $installDir -PathType Container) -and (@(Get-ChildItem -LiteralPath $installDir -Force).Count -eq 0)) {
        Remove-Item -LiteralPath $installDir -Force -ErrorAction SilentlyContinue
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

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)

if ($RemovePrivilegedHelper -and -not $Complete) {
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Removing the privileged helper service requires an elevated Administrator session.'
    }
    Stop-AndDeleteHelperService
    Write-Output 'Removed CommandCorePrivilegedHelper service and local FULL_CONTROL policy/key.'
    return
}

if ($Complete) {
    $RemoveIdentity = $true
}

$baseDir = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'CommandCore'))
$expected = $baseDir.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
$root = [IO.Path]::GetFullPath((Join-Path $baseDir 'Agent'))
$stateRoot = [IO.Path]::GetFullPath((Join-Path $baseDir 'State'))
if (!$root.StartsWith($expected, [StringComparison]::OrdinalIgnoreCase) -or (Split-Path $root -Leaf) -ne 'Agent') { throw 'Unsafe uninstall path.' }
if (!$stateRoot.StartsWith($expected, [StringComparison]::OrdinalIgnoreCase) -or (Split-Path $stateRoot -Leaf) -ne 'State') { throw 'Unsafe state path.' }

$hasAgentRoot = Test-Path -LiteralPath $root
if ($hasAgentRoot) {
    $item = Get-Item -LiteralPath $root -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Refusing a redirected installation directory.' }
    $marker = Join-Path $root '.commandcore-install'
    if (!(Test-Path -LiteralPath $marker) -or (Get-Content -LiteralPath $marker -Raw).Trim() -ne 'commandcore-agent') { throw 'No managed installation.' }
} elseif (-not $Complete) {
    throw 'No managed installation.'
}

$taskName = 'CommandCore Agent'
$task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($task) {
    # Never stop/remove another program's task simply because its name and
    # description match. The existing task must be the current user's exact
    # limited, interactive CommandCore at-logon launcher.
    $actualUser = $identity.Name.Substring($identity.Name.LastIndexOf('\') + 1)
    $allowedUsers = @($identity.Name, $identity.User.Value, $actualUser,
        ($env:COMPUTERNAME + '\' + $actualUser), ('.\' + $actualUser))
    $launcher = Join-Path $root 'run-agent.ps1'
    $actions = @($task.Actions)
    $triggers = @($task.Triggers)
    if ($task.Description -ne 'Managed by CommandCore user installer' -or
        [string]$task.Principal.UserId -notin $allowedUsers -or
        [string]$task.Principal.LogonType -ne 'Interactive' -or
        [string]$task.Principal.RunLevel -ne 'Limited' -or
        $triggers.Count -ne 1 -or
        $triggers[0].CimClass.CimClassName -ne 'MSFT_TaskLogonTrigger' -or
        [string]$triggers[0].UserId -notin $allowedUsers -or
        $actions.Count -ne 1 -or
        [string]$actions[0].Execute -notmatch '(?i)(^|\\)powershell\.exe$' -or
        !([string]$actions[0].Arguments).Contains('"' + $launcher + '"')) {
        throw 'Refusing an unowned or unexpected scheduled task.'
    }
    if ([string]$task.State -eq 'Running') {
        Stop-ScheduledTask -TaskName $taskName -ErrorAction Stop
    }
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction Stop
}

Stop-ManagedAgentProcesses -AgentRoot $root
if ($hasAgentRoot) {
    Remove-Item -LiteralPath $root -Recurse -Force
}

if ($RemoveIdentity -and (Test-Path -LiteralPath $stateRoot)) {
    $stateItem = Get-Item -LiteralPath $stateRoot -Force
    if ($stateItem.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Refusing a redirected State directory.' }
    Remove-Item -LiteralPath $stateRoot -Recurse -Force
}
if ($Complete -and (Test-Path -LiteralPath $baseDir -PathType Container)) {
    if (@(Get-ChildItem -LiteralPath $baseDir -Force).Count -eq 0) {
        Remove-Item -LiteralPath $baseDir -Force -ErrorAction SilentlyContinue
    }
}

$helperRemoved = $false
$helperRemaining = $false
if ($Complete -or $RemovePrivilegedHelper) {
    $hasHelperArtifacts = (
        [bool](Get-Service -Name 'CommandCorePrivilegedHelper' -ErrorAction SilentlyContinue) -or
        (Test-Path -LiteralPath (Join-Path $env:ProgramData 'CommandCore\agent-policy.json')) -or
        (Test-Path -LiteralPath (Join-Path $env:ProgramData 'CommandCore\helper.key')) -or
        (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'CommandCore\commandcore-agent.exe')) -or
        (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'CommandCore\commandcore-windows-helper-service.exe'))
    )
    if ($hasHelperArtifacts) {
        if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            Stop-AndDeleteHelperService
            $helperRemoved = $true
        } elseif ([Environment]::UserInteractive -and $PSCommandPath) {
            $handoff = Join-Path ([IO.Path]::GetTempPath()) ('commandcore-uninstall-' + [Guid]::NewGuid().ToString('N'))
            try {
                New-Item -ItemType Directory -Path $handoff -Force | Out-Null
                try {
                    $hAcl = Get-Acl -LiteralPath $handoff -ErrorAction Stop
                    $hAcl.SetAccessRuleProtection($true, $false)
                    foreach ($sid in @($identity.User.Value, 'S-1-5-18', 'S-1-5-32-544')) {
                        $hRule = [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),
                            'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
                        $hAcl.AddAccessRule($hRule)
                    }
                    Set-Acl -LiteralPath $handoff -AclObject $hAcl
                } catch { }
                $handoffScript = Join-Path $handoff 'uninstall-windows.ps1'
                Copy-Item -LiteralPath $PSCommandPath -Destination $handoffScript -Force
                Write-Output 'Requesting Administrator approval (UAC) to remove CommandCorePrivilegedHelper and local FULL_CONTROL policy...'
                $proc = Start-Process -FilePath 'powershell.exe' -ArgumentList @(
                    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $handoffScript + '"'),
                    '-RemovePrivilegedHelper'
                ) -Verb RunAs -Wait -PassThru
                if ($proc.ExitCode -eq 0) {
                    $helperRemoved = $true
                } else {
                    $helperRemaining = $true
                    Write-Warning ('Administrator helper removal exited with code ' + $proc.ExitCode + '.')
                }
            } catch {
                $helperRemaining = $true
                Write-Warning ('Administrator approval was declined or unavailable (' + $_.Exception.Message + '). Privileged helper artifacts remain installed.')
            } finally {
                if (Test-Path -LiteralPath $handoff) {
                    Remove-Item -LiteralPath $handoff -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        } else {
            $helperRemaining = $true
            Write-Warning 'Privileged helper artifacts remain; re-run with -RemovePrivilegedHelper in an elevated Administrator session.'
        }
    }
}

if ($Complete) {
    $helperMsg = if ($helperRemoved) { ' Privileged helper service and ProgramData policy removed.' }
        elseif ($helperRemaining) { ' Privileged helper still requires Administrator removal.' }
        else { ' No privileged helper artifacts were present.' }
    Write-Output ('Complete CommandCore Windows uninstall finished (Agent, scheduled task, and local identity removed).' + $helperMsg)
} elseif ($RemoveIdentity) {
    Write-Output 'Removed managed Agent files, scheduled task, and local device identity.'
} else {
    Write-Output 'Removed managed Agent files/task. Device identity is retained under State; revoke it in the panel before discarding it.'
}
