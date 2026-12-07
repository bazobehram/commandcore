"""Windows Add Device publication is opt-in and bound to accepted signed bytes."""

import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest
from commandcore_server.distribution import install_distribution_routes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from package_installers import package

ORIGIN = "https://public.example"
VERSION = "0.9.0-rc8"
SOURCE = "a" * 40
NAME = "commandcore-agent-windows-x86_64.exe"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, obj):
    path.write_text(json.dumps(obj, sort_keys=True, separators=(",", ":")))


def publish(root, mutation=None):
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes_raw()
    public = base64.b64encode(raw).decode()
    release = root / VERSION
    release.mkdir()
    artifact = release / NAME
    artifact.write_bytes(b"disposable fixture only")
    manifest = {
        "schema_version": 1,
        "product": "commandcore-agent",
        "version": VERSION,
        "source_commit_sha": SOURCE,
        "signing_key_id": hashlib.sha256(raw).hexdigest()[:16],
        "artifacts": [
            {
                "platform": "windows",
                "architecture": "x86_64",
                "kind": "executable",
                "filename": NAME,
                "url": f"{ORIGIN}/releases/agent/{VERSION}/{NAME}",
                "size": artifact.stat().st_size,
                "sha256": digest(artifact),
            },
        ],
    }
    if mutation:
        mutation(manifest)
    manifest["signature"] = base64.b64encode(
        key.sign(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode())
    ).decode()
    write(release / "manifest.json", manifest)
    output = root / "packaged"
    package(
        release / "manifest.json",
        public,
        output,
        f"{ORIGIN}/releases/agent/{VERSION}/manifest.json",
    )
    (root / "windows.ps1").write_bytes((output / "windows.ps1").read_bytes())
    config = {
        "schema_version": 1,
        "server_url": ORIGIN,
        "version": VERSION,
        "source_commit_sha": SOURCE,
        "agent_public_key_b64": public,
        "installer_sha256": digest(root / "windows.ps1"),
        "manifest_sha256": digest(release / "manifest.json"),
    }
    evidence = {
        "schema_version": 1,
        "status": "accepted",
        "platform": "windows",
        "architecture": "x86_64",
        "permission_ceiling": "STANDARD",
        "version": VERSION,
        "source_commit_sha": SOURCE,
        "manifest_sha256": config["manifest_sha256"],
        "installer_sha256": config["installer_sha256"],
        "checks": [
            "interactive_install",
            "enrollment",
            "logon_startup",
            "reconnect",
            "signed_update",
            "rollback",
            "uninstall",
        ],
    }
    write(root / "windows-standard-acceptance.json", evidence)
    config["acceptance_evidence_sha256"] = digest(
        root / "windows-standard-acceptance.json"
    )
    write(root / "windows-standard-onboarding.json", config)


def client(root, origin=ORIGIN):
    app = FastAPI()
    install_distribution_routes(app, str(root), public_base_url=origin)
    return TestClient(app)


def test_packaged_download_requires_accepted_pins(tmp_path):
    publish(tmp_path)
    with client(tmp_path) as c:
        response = c.get("/install/windows-standard-ready")
        assert response.status_code == 200
        assert response.content == (tmp_path / "windows.ps1").read_bytes()
        assert (
            response.headers["content-disposition"]
            == 'attachment; filename="commandcore-install.ps1"'
        )
        assert response.headers["cache-control"] == "no-store"
        assert c.head("/install/windows-standard-ready").status_code == 200
        assert c.head("/install/linux-standard-ready").status_code == 503
        assert "https://commandcore.example.com" not in response.text
        assert f"[string]$Server = '{ORIGIN}'" in response.text


@pytest.mark.parametrize(
    "name",
    [
        "windows.ps1",
        "windows-standard-acceptance.json",
        "windows-standard-onboarding.json",
        f"{VERSION}/manifest.json",
        f"{VERSION}/{NAME}",
    ],
)
def test_missing_reviewed_file_denies_download(tmp_path, name):
    publish(tmp_path)
    (tmp_path / name).unlink()
    with client(tmp_path) as c:
        assert c.get("/install/windows-standard-ready").status_code == 503
        assert c.head("/install/windows-standard-ready").status_code == 503


@pytest.mark.parametrize(
    "name",
    [
        "windows.ps1",
        "windows-standard-acceptance.json",
        f"{VERSION}/manifest.json",
        f"{VERSION}/{NAME}",
    ],
)
def test_tampered_reviewed_file_denies_download(tmp_path, name):
    publish(tmp_path)
    path = tmp_path / name
    content = path.read_bytes()
    path.write_bytes(bytes([content[0] ^ 1]) + content[1:])
    with client(tmp_path) as c:
        assert c.head("/install/windows-standard-ready").status_code == 503


def test_wrong_origin_denied(tmp_path):
    publish(tmp_path)
    with client(tmp_path, "https://other.example") as c:
        assert c.head("/install/windows-standard-ready").status_code == 503


def test_acceptance_must_include_all_lifecycle_checks(tmp_path):
    publish(tmp_path)
    path = tmp_path / "windows-standard-acceptance.json"
    record = json.loads(path.read_bytes())
    record["checks"].remove("rollback")
    write(path, record)
    config_path = tmp_path / "windows-standard-onboarding.json"
    config = json.loads(config_path.read_bytes())
    config["acceptance_evidence_sha256"] = digest(path)
    write(config_path, config)
    with client(tmp_path) as c:
        assert c.head("/install/windows-standard-ready").status_code == 503


def test_wrong_source_even_with_valid_manifest_signature(tmp_path):
    publish(tmp_path, lambda manifest: manifest.update(source_commit_sha="b" * 40))
    with client(tmp_path) as c:
        assert c.head("/install/windows-standard-ready").status_code == 503


def test_unreviewed_raw_windows_script_never_ready(tmp_path):
    (tmp_path / "windows.ps1").write_text("Write-Output unreviewed")
    with client(tmp_path) as c:
        assert c.head("/install/windows-standard-ready").status_code == 503
