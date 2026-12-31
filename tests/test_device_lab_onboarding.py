import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/device_lab_onboarding.py"
spec = importlib.util.spec_from_file_location("device_lab_onboarding", SCRIPT)
assert spec and spec.loader
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
REQUIRED = lab.REQUIRED
architecture = lab.architecture
validate = lab.validate


def test_arm_and_x64_evidence():
    for raw, arch in (("aarch64", "arm64"), ("x86_64", "x86_64")):
        report = {k: True for k in REQUIRED}
        report.update(
            status="PASS", platform="linux", architecture=raw, agent_version="0.9.6"
        )
        assert all(validate(report, "0.9.6", arch).values())


def test_missing_check_and_wrong_version_fail_closed():
    report = {k: True for k in REQUIRED}
    report.update(
        status="PASS", platform="linux", architecture="aarch64", agent_version="0.9.5"
    )
    del report["scoped_uninstall_and_reenroll"]
    checks = validate(report, "0.9.6", "x86_64")
    assert not checks["scoped_uninstall_and_reenroll"]
    assert not checks["linux_version_and_arch_match"]
    assert architecture("riscv64") == "riscv64"


def test_nonboolean_and_failed_run_not_passed():
    report = {k: True for k in REQUIRED}
    report.update(
        status="FAIL", platform="linux", architecture="x86_64", agent_version="0.9.6"
    )
    report["wrong_code_denied"] = "true"
    checks = validate(report, "0.9.6", "x86_64")
    assert not checks["wrong_code_denied"]
    assert not checks["linux_version_and_arch_match"]
