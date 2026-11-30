"""Signed Standard install is independent of privileged helper publication."""

import base64
import hashlib
import json
import subprocess

import pytest
from commandcore_server.distribution import install_distribution_routes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

ORIGIN = "https://public.example"
VERSION = "0.9.0-rc8"


def publish(root, mutation=None):
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw()
    script = b'#!/bin/sh\n# --no-full-control-preparation\nprintf "%s\\n" "$@"\n'
    (root / "linux.sh").write_bytes(script)
    config = {
        "schema_version": 1,
        "server_url": ORIGIN,
        "agent_public_key_b64": base64.b64encode(public).decode(),
        "installer_sha256": hashlib.sha256(script).hexdigest(),
    }
    (root / "linux-standard-onboarding.json").write_text(json.dumps(config))
    (root / VERSION).mkdir()
    manifest = {
        "schema_version": 1,
        "product": "commandcore-agent",
        "version": VERSION,
        "signing_key_id": hashlib.sha256(public).hexdigest()[:16],
        "artifacts": [],
    }
    for arch in ("x86_64", "arm64"):
        filename = "commandcore-agent-linux-" + arch
        data = arch.encode()
        (root / VERSION / filename).write_bytes(data)
        manifest["artifacts"].append(
            {
                "platform": "linux",
                "architecture": arch,
                "kind": "executable",
                "filename": filename,
                "url": f"{ORIGIN}/releases/agent/{VERSION}/{filename}",
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    if mutation:
        mutation(manifest)
    signed = json.dumps(
        manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()
    manifest["signature"] = base64.b64encode(key.sign(signed)).decode()
    (root / "manifest.json").write_text(json.dumps(manifest))


def client(root, origin=ORIGIN):
    app = FastAPI()
    install_distribution_routes(app, str(root), public_base_url=origin)
    return TestClient(app)


def test_standard_wrapper_without_helper(tmp_path):
    publish(tmp_path)
    with client(tmp_path) as c:
        r = c.get("/install/linux-standard-ready")
        assert r.status_code == 200
        assert r.headers["cache-control"] == "no-store"
        assert c.head("/install/linux-standard-ready").status_code == 200
        assert c.get("/install/linux-ready").status_code == 503
        assert "COMMANDCORE_RELEASE_PUBLIC_KEY_B64" in r.text
        assert "COMMANDCORE_HELPER" not in r.text
        out = subprocess.run(
            ["sh"], input=r.text, text=True, capture_output=True, check=True, timeout=3
        )
        assert out.stdout.splitlines() == [
            "--server",
            ORIGIN,
            "--no-full-control-preparation",
        ]


@pytest.mark.parametrize(
    "mutation",
    [
        lambda m: m["artifacts"][0].update(url="https://private.example/agent"),
        lambda m: m["artifacts"].pop(),
        lambda m: m["artifacts"][1].update(architecture="x86_64"),
        lambda m: m["artifacts"].__setitem__(0, "invalid"),
        lambda m: m.update(signing_key_id="wrong"),
        lambda m: m.update(product="other"),
    ],
)
def test_signed_invalid_manifest_fails_closed(tmp_path, mutation):
    publish(tmp_path, mutation)
    with client(tmp_path) as c:
        assert c.get("/install/linux-standard-ready").status_code == 503


@pytest.mark.parametrize(
    "target",
    [
        "linux.sh",
        "manifest.json",
        "linux-standard-onboarding.json",
        VERSION + "/commandcore-agent-linux-arm64",
    ],
)
def test_missing_release_file_fails_closed(tmp_path, target):
    publish(tmp_path)
    (tmp_path / target).unlink()
    with client(tmp_path) as c:
        assert c.head("/install/linux-standard-ready").status_code == 503


def test_tamper_origin_script_signature(tmp_path):
    publish(tmp_path)
    with client(tmp_path, "https://private.example") as c:
        assert c.get("/install/linux-standard-ready").status_code == 503
    m = tmp_path / "manifest.json"
    manifest = json.loads(m.read_text())
    manifest["signature"] = base64.b64encode(b"x" * 64).decode()
    m.write_text(json.dumps(manifest))
    with client(tmp_path) as c:
        assert c.get("/install/linux-standard-ready").status_code == 503


def test_modified_installer_fails_closed(tmp_path):
    publish(tmp_path)
    (tmp_path / "linux.sh").write_text(
        "#!/bin/sh\n# --no-full-control-preparation\nexit 0\n"
    )
    with client(tmp_path) as c:
        assert c.get("/install/linux-standard-ready").status_code == 503


def publish_helpers(root):
    publish(root)
    script = (
        (root / "linux.sh")
        .read_text()
        .replace(
            "# --no-full-control-preparation",
            "# --no-full-control-preparation --prepare-full-control",
        )
        .replace(
            'printf "%s\\n" "$@"',
            'printf "%s\\n" "$COMMANDCORE_HELPER_RELEASE_URL" "$@"',
        )
    )
    (root / "linux.sh").write_text(script)
    standard_path = root / "linux-standard-onboarding.json"
    standard = json.loads(standard_path.read_text())
    standard["installer_sha256"] = hashlib.sha256(script.encode()).hexdigest()
    standard_path.write_text(json.dumps(standard))
    key = Ed25519PrivateKey.generate()
    config = {
        "schema_version": 2,
        "server_url": ORIGIN,
        "agent_public_key_b64": standard["agent_public_key_b64"],
        "helper_public_key_b64": base64.b64encode(
            key.public_key().public_bytes_raw()
        ).decode(),
        "helper_release_version": VERSION,
        "helper_bootstrap_url": ORIGIN + "/bootstrap.py",
        "helper_bootstrap_sha256": "a" * 64,
        "helper_release_targets": ["arm64:3.12", "x86_64:3.12"],
    }
    (root / "linux-onboarding.json").write_text(json.dumps(config))
    for arch in ("arm64", "x86_64"):
        directory = root / "helpers" / f"v{VERSION}-linux-{arch}-py312"
        directory.mkdir(parents=True)
        bundle = f"commandcore-helper-linux-{arch}.tar.gz"
        wheel = "pip-25.3-py3-none-any.whl"
        for name in (bundle, wheel):
            (directory / name).write_bytes(b"fixture")
        info = {"size": 7, "sha256": hashlib.sha256(b"fixture").hexdigest()}
        manifest = {
            "schema_version": 1,
            "product": "commandcore-agent",
            "version": VERSION,
            "python_minor": "3.12",
            "source_commit_sha": "a" * 40,
            "artifacts": [
                {
                    "filename": bundle,
                    "architecture": arch,
                    "platform": "linux",
                    "kind": "privileged-helper",
                    **info,
                }
            ],
            "offline_wheelhouse": {
                "schema_version": 1,
                "product": "commandcore-helper-wheelhouse",
                "wheels": [{"name": wheel, **info}],
            },
        }
        canonical = json.dumps(
            manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
        manifest["signature"] = base64.b64encode(key.sign(canonical)).decode()
        (directory / "manifest.signed.json").write_text(json.dumps(manifest))


@pytest.mark.parametrize("machine,arch", [("aarch64", "arm64"), ("x86_64", "x86_64")])
def test_multiarch_full_control_uses_correct_signed_target(tmp_path, machine, arch):
    publish_helpers(tmp_path)
    with client(tmp_path) as c:
        response = c.get("/install/linux-ready")
        assert response.status_code == 200
        assert c.head("/install/linux-ready").status_code == 200
    fake = tmp_path / "bin"
    fake.mkdir()
    for name, result in (("uname", machine), ("python3", "3.12")):
        executable = fake / name
        executable.write_text("#!/bin/sh\n echo " + result + "\n")
        executable.chmod(0o700)
    result = subprocess.run(
        ["/bin/sh"],
        input=response.text,
        text=True,
        capture_output=True,
        check=True,
        timeout=3,
        env={"PATH": str(fake)},
    )
    assert result.stdout.splitlines() == [
        f"{ORIGIN}/releases/helper/v{VERSION}-linux-{arch}-py312",
        "--server",
        ORIGIN,
        "--prepare-full-control",
    ]


@pytest.mark.parametrize(
    "damage",
    [
        "missing-arm64",
        "invalid-signature",
        "wrong-origin",
        "incomplete-targets",
        "wrong-runtime",
    ],
)
def test_multiarch_full_control_fails_closed(tmp_path, damage):
    publish_helpers(tmp_path)
    path = tmp_path / "linux-onboarding.json"
    cfg = json.loads(path.read_text())
    arm = tmp_path / "helpers" / f"v{VERSION}-linux-arm64-py312"
    if damage == "missing-arm64":
        (arm / "commandcore-helper-linux-arm64.tar.gz").unlink()
    elif damage == "invalid-signature":
        manifest_path = arm / "manifest.signed.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["signature"] = base64.b64encode(b"x" * 64).decode()
        manifest_path.write_text(json.dumps(manifest))
    elif damage == "wrong-origin":
        cfg["server_url"] = "https://private.example"
    elif damage == "incomplete-targets":
        cfg["helper_release_targets"] = ["x86_64:3.12"]
    else:
        cfg["helper_release_targets"] += ["arm64:3.13"]
    path.write_text(json.dumps(cfg))
    with client(tmp_path) as c:
        assert c.get("/install/linux-ready").status_code == 503
        assert c.get("/install/linux-standard-ready").status_code == 200


def publish_windows(root):
    name = "commandcore-agent-windows-x86_64.exe"
    binary = b"disposable Windows artifact"
    digest = hashlib.sha256(binary).hexdigest()
    url = f"{ORIGIN}/releases/agent/{VERSION}/{name}"

    def add_windows(manifest):
        (root / VERSION / name).write_bytes(binary)
        manifest["artifacts"].append(
            {
                "platform": "windows",
                "architecture": "x86_64",
                "kind": "executable",
                "filename": name,
                "url": url,
                "sha256": digest,
                "size": len(binary),
            }
        )

    publish(root, add_windows)
    config = json.loads((root / "linux-standard-onboarding.json").read_text())
    script = "\n".join(
        [
            "[string]$ManifestUrl = '" + ORIGIN + "/releases/agent/manifest.json'",
            "[string]$ReleasePublicKey = '" + config["agent_public_key_b64"] + "'",
            "[string]$VerifierUrl = '" + url + "'",
            "[string]$VerifierSha256 = '" + digest + "'",
        ]
    ).encode()
    (root / "windows.ps1").write_bytes(script)
    (root / "uninstall-windows.ps1").write_text("# disposable fixture")
    config["installer_sha256"] = hashlib.sha256(script).hexdigest()
    return config


def test_windows_requires_explicit_ready_publication(tmp_path):
    config = publish_windows(tmp_path)
    with client(tmp_path) as c:
        assert c.head("/install/linux-standard-ready").status_code == 200
        assert c.head("/install/windows-ready").status_code == 503
        (tmp_path / "windows-onboarding.json").write_text(json.dumps(config))
        assert c.head("/install/windows-ready").status_code == 200
        response = c.get("/install/windows-ready")
        assert response.text == (tmp_path / "windows.ps1").read_text()
        assert response.headers["cache-control"] == "no-store"
        assert c.head("/install/linux-standard-ready").status_code == 200


@pytest.mark.parametrize(
    "mutation", ["key", "origin", "script", "pin", "signature", "binary", "uninstall"]
)
def test_windows_readiness_fails_closed(tmp_path, mutation):
    config = publish_windows(tmp_path)
    script = tmp_path / "windows.ps1"
    if mutation == "key":
        config["agent_public_key_b64"] = base64.b64encode(b"x" * 32).decode()
    elif mutation == "origin":
        config["server_url"] = "https://other.example"
    elif mutation == "script":
        script.write_text("changed")
    elif mutation == "pin":
        script.write_text(
            script.read_text().replace("/releases/agent/manifest.json", "/other")
        )
        config["installer_sha256"] = hashlib.sha256(script.read_bytes()).hexdigest()
    elif mutation == "signature":
        path = tmp_path / "manifest.json"
        manifest = json.loads(path.read_text())
        manifest["signature"] = base64.b64encode(b"x" * 64).decode()
        path.write_text(json.dumps(manifest))
    elif mutation == "binary":
        (tmp_path / VERSION / "commandcore-agent-windows-x86_64.exe").unlink()
    elif mutation == "uninstall":
        (tmp_path / "uninstall-windows.ps1").unlink()
    (tmp_path / "windows-onboarding.json").write_text(json.dumps(config))
    with client(tmp_path) as c:
        assert c.get("/install/windows-ready").status_code == 503
