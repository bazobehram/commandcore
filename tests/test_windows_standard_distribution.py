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
    release = root / "windows" / VERSION
    release.mkdir(parents=True)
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
                "url": f"{ORIGIN}/releases/windows-agent/{VERSION}/{NAME}",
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
        f"{ORIGIN}/releases/windows-agent/{VERSION}/manifest.json",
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
        legacy = c.get("/install/windows")
        assert legacy.status_code == 200
        assert legacy.content == response.content
        assert (
            legacy.headers["content-disposition"]
            == response.headers["content-disposition"]
        )
        assert legacy.headers["cache-control"] == "no-store"
        assert c.head("/install/windows").status_code == 200
        assert c.head("/install/linux-standard-ready").status_code == 503
        assert "https://commandcore.example.com" not in response.text
        assert f"[string]$Server = '{ORIGIN}'" in response.text


@pytest.mark.parametrize(
    "name",
    [
        "windows.ps1",
        "windows-standard-acceptance.json",
        "windows-standard-onboarding.json",
        f"windows/{VERSION}/manifest.json",
        f"windows/{VERSION}/{NAME}",
    ],
)
def test_missing_reviewed_file_denies_download(tmp_path, name):
    publish(tmp_path)
    (tmp_path / name).unlink()
    with client(tmp_path) as c:
        for path in ("/install/windows-standard-ready", "/install/windows"):
            assert c.get(path).status_code == 503
            assert c.head(path).status_code == 503


@pytest.mark.parametrize(
    "name",
    [
        "windows.ps1",
        "windows-standard-acceptance.json",
        f"windows/{VERSION}/manifest.json",
        f"windows/{VERSION}/{NAME}",
    ],
)
def test_tampered_reviewed_file_denies_download(tmp_path, name):
    publish(tmp_path)
    path = tmp_path / name
    content = path.read_bytes()
    path.write_bytes(bytes([content[0] ^ 1]) + content[1:])
    with client(tmp_path) as c:
        assert c.head("/install/windows-standard-ready").status_code == 503
        assert c.head("/install/windows").status_code == 503


def test_wrong_origin_denied(tmp_path):
    publish(tmp_path)
    with client(tmp_path, "https://other.example") as c:
        assert c.head("/install/windows-standard-ready").status_code == 503
        assert c.head("/install/windows").status_code == 503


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
        assert c.head("/install/windows").status_code == 503


def test_wrong_source_even_with_valid_manifest_signature(tmp_path):
    publish(tmp_path, lambda manifest: manifest.update(source_commit_sha="b" * 40))
    with client(tmp_path) as c:
        assert c.head("/install/windows-standard-ready").status_code == 503
        assert c.head("/install/windows").status_code == 503


def test_unreviewed_raw_windows_script_never_ready(tmp_path):
    (tmp_path / "windows.ps1").write_text("Write-Output unreviewed")
    with client(tmp_path) as c:
        assert c.head("/install/windows-standard-ready").status_code == 503
        assert c.head("/install/windows").status_code == 503


def test_same_version_linux_and_windows_manifests_do_not_collide(tmp_path):
    # Real signed Linux fixture remains available after publishing Windows.
    from test_standard_install_distribution import publish as publish_linux

    publish_linux(tmp_path)
    original = (
        (tmp_path / VERSION / "manifest.json")
        if (tmp_path / VERSION / "manifest.json").exists()
        else tmp_path / "manifest.json"
    )
    linux_manifest = original.read_bytes()
    (tmp_path / VERSION / "manifest.json").write_bytes(linux_manifest)
    publish(tmp_path)
    with client(tmp_path) as c:
        assert c.head("/install/linux-standard-ready").status_code == 200
        assert c.head("/install/windows-standard-ready").status_code == 200
        linux = c.get(f"/releases/agent/{VERSION}/manifest.json")
        windows = c.get(f"/releases/windows-agent/{VERSION}/manifest.json")
        assert linux.content == linux_manifest
        assert (
            windows.content
            == (tmp_path / "windows" / VERSION / "manifest.json").read_bytes()
        )
        assert linux.content != windows.content
        assert (
            c.get(f"/releases/windows-agent/{VERSION}/{NAME}").content
            == (tmp_path / "windows" / VERSION / NAME).read_bytes()
        )
        assert (
            c.get(
                f"/releases/windows-agent/{VERSION}/commandcore-agent-linux-x86_64"
            ).status_code
            == 404
        )
        assert (
            c.get(
                f"/releases/windows-agent/{VERSION}/windows-standard-acceptance.json"
            ).status_code
            == 404
        )
        assert c.get(f"/releases/agent/{VERSION}/{NAME}").status_code == 404


def test_resolve_published_update_feed_returns_verified_windows_and_fails_closed(
    tmp_path,
):
    from commandcore_server.distribution import resolve_published_update_feed

    assert resolve_published_update_feed("", ORIGIN, platform="windows") is None
    assert (
        resolve_published_update_feed(str(tmp_path), ORIGIN, platform="windows") is None
    )
    publish(tmp_path)
    feed = resolve_published_update_feed(str(tmp_path), ORIGIN, platform="windows")
    assert feed is not None
    version, manifest_url = feed
    assert manifest_url == f"{ORIGIN}/releases/windows-agent/{version}/manifest.json"
    # Tampered script must fail closed
    (tmp_path / "windows.ps1").write_text("Write-Output tampered")
    assert (
        resolve_published_update_feed(str(tmp_path), ORIGIN, platform="windows") is None
    )
