"""Phase 8 repository hygiene and canonical documentation completeness checks."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_required_open_source_and_governance_documents_exist() -> None:
    required = [
        "README.md",
        "ROADMAP.md",
        "AGENTS.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "LICENSE",
        "CHANGELOG.md",
        "CODE_OF_CONDUCT.md",
        "docs/README.md",
        "docs/ARCHITECTURE.md",
        "docs/AGENT_ARCHITECTURE.md",
        "docs/SELF_HOSTING.md",
        "docs/CI_DEVICE_MATRIX.md",
        "docs/SECURITY_AUDIT.md",
        "docs/PERMISSIONS.md",
        "docs/MCP_CONTRACT.md",
        "docs/DEVELOPMENT.md",
        "docs/RELEASE.md",
    ]
    missing = [rel for rel in required if not (ROOT / rel).is_file()]
    assert not missing, f"Missing required repository documents: {missing}"


def test_readme_links_canonical_roadmap_self_hosting_ci_matrix_and_security_audit() -> (
    None
):
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for link in (
        "ROADMAP.md",
        "docs/SELF_HOSTING.md",
        "docs/CI_DEVICE_MATRIX.md",
        "docs/SECURITY_AUDIT.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "LICENSE",
    ):
        assert link in readme, f"README.md missing reference to {link}"


def test_agent_architecture_documents_rust_canonical_and_python_legacy_scope() -> None:
    arch = (ROOT / "docs/AGENT_ARCHITECTURE.md").read_text(encoding="utf-8")
    assert "agent/rust/" in arch
    assert "agent/commandcore_agent/" in arch
    assert "Canonical Production Implementation" in arch
