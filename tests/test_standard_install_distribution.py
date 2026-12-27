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


def publish_helpers(root, minors=("3.12",)):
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
        "helper_release_targets": [
            f"{arch}:{minor}" for minor in minors for arch in ("arm64", "x86_64")
        ],
    }
    (root / "linux-onboarding.json").write_text(json.dumps(config))
    for minor in minors:
        for arch in ("arm64", "x86_64"):
            directory = (
                root / "helpers" / f"v{VERSION}-linux-{arch}-py{minor.replace('.', '')}"
            )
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
                "python_minor": minor,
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


def test_all_advertised_helper_targets_can_download_exact_signed_assets(tmp_path):
    minors = ("3.11", "3.12", "3.13", "3.14")
    publish_helpers(tmp_path, minors)
    with client(tmp_path) as c:
        installer = c.get("/install/linux-ready")
        assert installer.status_code == 200
        for arch in ("arm64", "x86_64"):
            for minor in minors:
                scope = f"v{VERSION}-linux-{arch}-py{minor.replace('.', '')}"
                origin_path = f"/releases/helper/{scope}"
                assert ORIGIN + origin_path in installer.text
                directory = tmp_path / "helpers" / scope
                manifest_path = directory / "manifest.signed.json"
                manifest = c.get(origin_path + "/manifest.signed.json")
                assert manifest.status_code == 200
                assert manifest.content == manifest_path.read_bytes()
                assert c.head(origin_path + "/manifest.signed.json").status_code == 200
                signed = json.loads(manifest.content)
                for asset in [
                    *signed["artifacts"],
                    *signed["offline_wheelhouse"]["wheels"],
                ]:
                    name = asset.get("filename", asset.get("name"))
                    response = c.get(origin_path + "/" + name)
                    assert response.status_code == 200
                    assert len(response.content) == asset["size"]
                    assert (
                        hashlib.sha256(response.content).hexdigest() == asset["sha256"]
                    )
                    assert c.head(origin_path + "/" + name).status_code == 200
        assert (
            c.get(
                f"/releases/helper/v{VERSION}-linux-x86_64-py315/manifest.signed.json"
            ).status_code
            == 404
        )


@pytest.mark.parametrize("machine,arch", [("aarch64", "arm64"), ("x86_64", "x86_64")])
@pytest.mark.parametrize("minor", ["3.12", "3.14"])
def test_multiarch_full_control_uses_correct_signed_target(
    tmp_path, machine, arch, minor
):
    publish_helpers(tmp_path, ("3.12", "3.14"))
    with client(tmp_path) as c:
        response = c.get("/install/linux-ready")
        assert response.status_code == 200
        assert c.head("/install/linux-ready").status_code == 200
    fake = tmp_path / "bin"
    fake.mkdir()
    for name in ("curl", "openssl"):
        executable = fake / name
        executable.write_text("#!/bin/sh\nexit 0\n")
        executable.chmod(0o700)
    for name, result in (("uname", machine), ("python3", minor)):
        executable = fake / name
        executable.write_text("#!/bin/sh\n echo " + result + "\n")
        executable.chmod(0o700)
    # Do not create the real system policy directory in this shell fixture.
    policy = tmp_path / "local-policy"
    policy.mkdir(mode=0o755)
    result = subprocess.run(
        ["/bin/sh"],
        input=response.text.replace("/etc/commandcore", str(policy)),
        text=True,
        capture_output=True,
        check=True,
        timeout=3,
        env={"PATH": str(fake)},
    )
    assert result.stdout.splitlines() == [
        f"{ORIGIN}/releases/helper/v{VERSION}-linux-{arch}-py{minor.replace('.', '')}",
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


def test_unpublished_python_runtime_explains_signed_standard_fallback(tmp_path):
    publish_helpers(tmp_path)
    with client(tmp_path) as c:
        response = c.get("/install/linux-ready")
        assert response.status_code == 200
        assert c.get("/install/linux-standard-ready").status_code == 200
    fake = tmp_path / "bin"
    fake.mkdir()
    for name in ("curl", "openssl"):
        executable = fake / name
        executable.write_text("#!/bin/sh\nexit 0\n")
        executable.chmod(0o700)
    for name, result in (("uname", "x86_64"), ("python3", "3.14")):
        executable = fake / name
        executable.write_text("#!/bin/sh\n echo " + result + "\n")
        executable.chmod(0o700)
    result = subprocess.run(
        ["/bin/sh"],
        input=response.text,
        text=True,
        capture_output=True,
        timeout=3,
        env={"PATH": str(fake)},
        check=False,
    )
    assert result.returncode == 1
    assert not result.stdout
    assert "Python 3.14" in result.stderr
    assert "/install/linux-standard-ready" in result.stderr
    assert "Full Control was not installed" in result.stderr
