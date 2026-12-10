"""Phase 9 release-readiness regression checks for 0.9.1 SemVer ordering."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from commandcore_agent.update_lifecycle import is_newer_version
from commandcore_server.update_policy import release_key

ROOT = Path(__file__).resolve().parents[1]


def test_release_version_ordering_handles_rc9_rc10_and_091_consistently() -> None:
    # Server update_policy.py
    assert release_key("0.9.0-rc8") < release_key("0.9.0-rc9")
    assert release_key("0.9.0-rc9") < release_key("0.9.0-rc10")
    assert release_key("0.9.0-rc10") < release_key("0.9.1")
    assert release_key("0.9.1") < release_key("1.0.0")

    # Python Agent update_lifecycle.py
    assert is_newer_version("0.9.0-rc10", "0.9.0-rc9") is True
    assert is_newer_version("0.9.0-rc9", "0.9.0-rc10") is False
    assert is_newer_version("0.9.1", "0.9.0-rc10") is True
    assert is_newer_version("0.9.1", "0.9.0-rc9") is True
    assert is_newer_version("0.9.1-rc10", "0.9.1-rc9") is True
    assert is_newer_version("0.9.1", "0.9.1") is False


def test_linux_installer_version_block_accepts_rc9_to_rc10_and_091() -> None:
    script = (ROOT / "install/linux.sh").read_text(encoding="utf-8")
    start = script.index("import re,sys\ndef version(value):")
    end = script.index("\nPY\n", start)
    snippet = script[start:end]
    for old, new in (
        ("releases/0.9.0-rc8", "0.9.0-rc9"),
        ("releases/0.9.0-rc9", "0.9.0-rc10"),
        ("releases/0.9.0-rc10", "0.9.1"),
        ("releases/0.9.0-rc9", "0.9.1"),
        ("releases/0.9.1-rc9", "0.9.1-rc10"),
    ):
        res = subprocess.run(
            [sys.executable, "-c", snippet, old, new],
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, f"Failed {old} -> {new}: {res.stderr}"
    # Downgrade MUST fail closed
    downgrade = subprocess.run(
        [sys.executable, "-c", snippet, "releases/0.9.0-rc10", "0.9.0-rc9"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert downgrade.returncode != 0
