"""Regression checks for Windows onboarding, FULL_CONTROL helper, rollback, and repair."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_windows_release_build_enables_privileged_helper_and_acl_trust() -> None:
    wf = (ROOT / ".github/workflows/unsigned-windows-native-candidate.yml").read_text(
        encoding="utf-8"
    )
    assert "--no-default-features" not in wf
    assert "cargo build --release --locked --bin commandcore-agent-rust" in wf
    assert "windows_full_control_lifecycle_smoke.ps1" in wf

    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "windows_full_control_lifecycle_smoke.ps1" in ci


def test_rust_windows_scm_entrypoint_and_policy_acl_protections() -> None:
    svc = (ROOT / "agent/rust/src/windows_helper_service.rs").read_text(
        encoding="utf-8"
    )
    assert "pub fn run_privileged_helper()" in svc
    assert "args.len() != 2" in svc
    assert 'args[1] != "windows-privileged-helper"' in svc

    main_rs = (ROOT / "agent/rust/src/main.rs").read_text(encoding="utf-8")
    assert "windows_helper_service::run_privileged_helper()" in main_rs

    helper_rs = (ROOT / "agent/rust/src/windows_privileged_helper.rs").read_text(
        encoding="utf-8"
    )
    assert "check_acl(&dir, true, Readers::NonPrivilegedReadExecute)" in helper_rs
    assert "check_acl(&file, true, readers)" in helper_rs
    assert "create_privileged_pipe(path, &config.owner, true)" in helper_rs

    policy_rs = (ROOT / "agent/rust/src/policy.rs").read_text(encoding="utf-8")
    assert "&parent_dir" in policy_rs
    assert "Readers::NonPrivilegedReadExecute" in policy_rs
    assert (
        'out.policy_error = Some("invalid_or_unreadable_or_untrusted".into());'
        in policy_rs
    )
    assert "out.remote_jobs_enabled = false;" in policy_rs


def test_windows_installer_update_trust_ordering_rollback_and_repair() -> None:
    ps1 = (ROOT / "install/windows.ps1").read_text(encoding="utf-8")
    assert len(ps1.encode("utf-8")) < 65536

    # Update trust MUST be written BEFORE Start-ScheduledTask
    trust_idx = ps1.index("update-trust.json")
    start_idx = ps1.index("Start-ScheduledTask -TaskName $taskName")
    assert trust_idx < start_idx

    # Existing service MUST be stopped BEFORE copying the helper binary
    stop_idx = ps1.index(
        "Stop-AndDeleteService -ServiceName $svcName",
        ps1.index("if ($PrepareFullControl)"),
    )
    copy_idx = ps1.index(
        "Copy-Item -LiteralPath $resolvedHelper -Destination $helperExe"
    )
    assert stop_idx < copy_idx

    for required in (
        "[switch]$Repair",
        "[switch]$EnableFullControl",
        "[switch]$ResetLocalPolicyToStandard",
        "[string]$DiagnosticPath = ''",
        "Write-PrepDiagnostic",
        "Protect-DiagnosticText",
        "Invoke-IcaclsChecked",
        "Read-AgentHealthSnapshot",
        "uac-handoff",
        "full-control-prep.json",
    ):
        assert required in ps1, f"Missing {required} in install/windows.ps1"

    for pin in (
        "[string]$Server = 'https://commandcore.example.com',",
        "[string]$ManifestUrl = '',",
        "[string]$ReleasePublicKey = '__COMMANDCORE_RELEASE_PUBLIC_KEY__',",
        "[string]$VerifierUrl = '__COMMANDCORE_VERIFIER_URL__',",
        "[string]$VerifierSha256 = '__COMMANDCORE_VERIFIER_SHA256__',",
    ):
        assert ps1.count(pin) == 1, f"Expected exact pin once: {pin}"

    uninst = (ROOT / "install/uninstall-windows.ps1").read_text(encoding="utf-8")
    assert "commandcore-agent.exe" in uninst
    assert "commandcore-windows-helper-service.exe" in uninst


def test_workspace_contains_integrated_windows_repair_flow() -> None:
    html = (ROOT / "apps/workspace-angular/src/app/app.html").read_text(
        encoding="utf-8"
    )
    ts = (ROOT / "apps/workspace-angular/src/app/app.ts").read_text(encoding="utf-8")
    assert 'data-testid="local-repair-flow"' in html
    assert "windowsRepairCmd()" in html
    assert "-EnableFullControl" in ts
    assert "-ResetLocalPolicyToStandard" in ts
    assert "policyErrorLabel(" in ts
