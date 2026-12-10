# Candidate uninstall: preserve identity for explicit panel revocation.
[CmdletBinding()]
param(
    [switch]$RemovePrivilegedHelper
)
$ErrorActionPreference = 'Stop'
if ($RemovePrivilegedHelper) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Removing the privileged helper service requires an elevated Administrator session.'
    }
    $svcName = 'CommandCorePrivilegedHelper'
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -ne 'Stopped') { Stop-Service -Name $svcName -Force -ErrorAction Stop }
        & (Join-Path $env:SystemRoot 'System32\sc.exe') delete $svcName | Out-Null
    }
    $dataDir = Join-Path $env:ProgramData 'CommandCore'
    foreach ($name in @('helper.key', 'agent-policy.json')) {
        $p = Join-Path $dataDir $name
        if (Test-Path -LiteralPath $p -PathType Leaf) { Remove-Item -LiteralPath $p -Force }
    }
    foreach ($exeName in @('commandcore-windows-helper-service.exe', 'commandcore-agent.exe')) {
        $helperExe = Join-Path $env:ProgramFiles ('CommandCore\' + $exeName)
        if (Test-Path -LiteralPath $helperExe -PathType Leaf) { Remove-Item -LiteralPath $helperExe -Force }
    }
    Write-Output 'Removed CommandCorePrivilegedHelper service and local FULL_CONTROL policy/key.'
    return
}
$root = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'CommandCore\Agent'))
$expected = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'CommandCore')) + [IO.Path]::DirectorySeparatorChar
if (!$root.StartsWith($expected, [StringComparison]::OrdinalIgnoreCase) -or (Split-Path $root -Leaf) -ne 'Agent') { throw 'Unsafe uninstall path.' }
$item = Get-Item -LiteralPath $root
if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Refusing a redirected installation directory.' }
$marker = Join-Path $root '.commandcore-install'
if (!(Test-Path -LiteralPath $marker) -or (Get-Content -LiteralPath $marker -Raw).Trim() -ne 'commandcore-agent') { throw 'No managed installation.' }
$taskName = 'CommandCore Agent'
$task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($task) {
    # Never stop/remove another program's task simply because its name and
    # description match. The existing task must be the current user's exact
    # limited, interactive CommandCore at-logon launcher.
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    # Start-Process -Credential can inherit USERNAME from the caller, so
    # derive all task ownership aliases from the authenticated Windows token.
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
    # An at-logon task registered during a credential-launched CI process
    # is Ready, not Running. Stopping a Ready task is unnecessary and some
    # Windows versions reject it; owned tasks must still be unregistered.
    if ([string]$task.State -eq 'Running') {
        Stop-ScheduledTask -TaskName $taskName -ErrorAction Stop
    }
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction Stop
}
Remove-Item -LiteralPath $root -Recurse -Force
Write-Output 'Removed managed Agent files/task. Device identity is retained under State; revoke it in the panel before discarding it.'
