"""Stage a new Public feed from approved signed assets; never activate or sign."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import shutil
import tempfile
from pathlib import Path

from verify_helper_publication import verify as verify_helper
from verify_public_feed_staging import verify as verify_agent

ARCHES = ("arm64", "x86_64")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def regular(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected regular file")
    return path.read_bytes()


def stage(
    *,
    current,
    signed_root,
    output,
    public_key_file,
    fingerprint,
    origin,
    version,
    source,
    bootstrap,
    bootstrap_sha256,
    python_minor="3.12",
):
    if not re.fullmatch(r"[0-9a-f]{40}", source):
        raise ValueError("approved source commit required")
    if not re.fullmatch(r"[0-9a-f]{64}", bootstrap_sha256):
        raise ValueError("approved bootstrap digest required")
    if digest(regular(bootstrap)) != bootstrap_sha256:
        raise ValueError("bootstrap digest mismatch")
    minors = (python_minor,) if isinstance(python_minor, str) else tuple(python_minor)
    if (
        not minors
        or len(set(minors)) != len(minors)
        or any(minor not in ("3.11", "3.12", "3.13", "3.14") for minor in minors)
    ):
        raise ValueError("unsupported or duplicate Python runtime")
    if "3.12" not in minors:
        raise ValueError("existing Python 3.12 support must be retained")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc[0-9]+)?", version):
        raise ValueError("invalid version")
    for path in (current, signed_root, output.parent):
        if path.is_symlink() or not path.is_dir():
            raise ValueError("invalid input directory")
    if output.exists() or output.is_symlink():
        raise FileExistsError("refusing to replace existing feed")
    if any(
        output.resolve().is_relative_to(p.resolve()) for p in (current, signed_root)
    ):
        raise ValueError("output must be separate from source")
    if public_key_file.resolve().is_relative_to(
        current.resolve()
    ) or public_key_file.resolve().is_relative_to(signed_root.resolve()):
        raise ValueError("independent verification key required")
    key = regular(public_key_file).decode("ascii").strip()
    raw_key = base64.b64decode(key, validate=True)
    if len(raw_key) != 32 or digest(raw_key) != fingerprint:
        raise ValueError("public release fingerprint mismatch")
    expected = {
        "manifest.json",
        "linux.sh",
        "linux-standard-onboarding.json",
        "uninstall-linux.sh",
        version,
    }
    if {p.name for p in current.iterdir()} != expected:
        raise ValueError("unexpected Standard feed layout")
    release = current / version
    if (
        release.is_symlink()
        or not release.is_dir()
        or {p.name for p in release.iterdir()}
        != {"commandcore-agent-linux-" + arch for arch in ARCHES}
    ):
        raise ValueError("invalid native release layout")
    cfg = json.loads(regular(current / "linux-standard-onboarding.json"))
    installer = regular(current / "linux.sh")
    if (
        cfg
        != {
            "schema_version": 1,
            "server_url": origin,
            "agent_public_key_b64": key,
            "installer_sha256": digest(installer),
        }
        or b"--prepare-full-control" not in installer
    ):
        raise ValueError("Standard installer trust pin mismatch")
    before = {}
    for path in current.rglob("*"):
        if path.is_symlink():
            raise ValueError("symlink in Standard feed")
        if not path.is_dir():
            before[path.relative_to(current)] = digest(regular(path))
    with tempfile.TemporaryDirectory(prefix=".cc-feed-", dir=output.parent) as temp:
        staged = Path(temp) / "feed"
        staged.mkdir()
        for rel, value in before.items():
            target = staged / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(regular(current / rel))
            if digest(target.read_bytes()) != value:
                raise ValueError("Standard feed changed during staging")
        # Reuse the existing strict minimal Agent verifier, excluding only the
        # two Standard extras in a private verification copy.
        minimal = Path(temp) / "agent-check"
        minimal.mkdir()
        for name in ("linux.sh", "manifest.json"):
            shutil.copyfile(staged / name, minimal / name)
        shutil.copytree(staged / version, minimal / version)
        report = verify_agent(minimal, public_key_file, fingerprint, origin, version)
        if report["architecture_count"] != 2:
            raise ValueError("both Agent architectures required")
        for minor in sorted(minors):
            for arch in ARCHES:
                src = signed_root / f"signed-{arch}-py{minor.replace('.', '')}"
                verified = verify_helper(src, key, version, arch, minor)
                manifest = json.loads(regular(src / "manifest.signed.json"))
                if manifest.get("source_commit_sha") != source:
                    raise ValueError("helper source commit mismatch")
                dest = (
                    staged
                    / "helpers"
                    / f"v{version}-linux-{arch}-py{minor.replace('.', '')}"
                )
                dest.mkdir(parents=True)
                for name in verified["assets"]:
                    asset = Path(name)
                    (dest / asset.name).write_bytes(regular(asset))
                # Verify the actual staged copies as well, not only the input.
                check = Path(temp) / f"check-{arch}-py{minor}"
                check.mkdir()
                (check / "wheels").mkdir()
                for asset in dest.iterdir():
                    target = (
                        check / "wheels" / asset.name
                        if asset.suffix == ".whl"
                        else check / asset.name
                    )
                    shutil.copyfile(asset, target)
                verify_helper(check, key, version, arch, minor)
                if (
                    json.loads((check / "manifest.signed.json").read_text()).get(
                        "source_commit_sha"
                    )
                    != source
                ):
                    raise ValueError("staged source mismatch")
        config = {
            "schema_version": 2,
            "server_url": origin,
            "agent_public_key_b64": key,
            "helper_public_key_b64": key,
            "helper_release_version": version,
            "helper_release_targets": [
                f"{arch}:{minor}" for minor in sorted(minors) for arch in ARCHES
            ],
            "helper_bootstrap_url": f"https://raw.githubusercontent.com/bazobehram/commandcore/{source}/scripts/prepare_full_control_first_install.py",
            "helper_bootstrap_sha256": bootstrap_sha256,
        }
        (staged / "linux-onboarding.json").write_text(
            json.dumps(config, sort_keys=True) + "\n"
        )
        for rel, value in before.items():
            if (
                digest(regular(current / rel)) != value
                or digest(regular(staged / rel)) != value
            ):
                raise ValueError("Standard feed changed")
        for path in [staged, *staged.rglob("*")]:
            path.chmod(0o755 if path.is_dir() else 0o644)
        staged.rename(output)
    return {
        "status": "verified_staging_only",
        "output": str(output),
        "targets": config["helper_release_targets"],
        "published": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("current", "signed-root", "output", "public-key-file", "bootstrap"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("fingerprint", "origin", "version", "source", "bootstrap-sha256"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument(
        "--python-minor",
        action="append",
        help="Repeat for each complete signed runtime pair; defaults to 3.12",
    )
    args = parser.parse_args()
    args.python_minor = args.python_minor or "3.12"
    print(json.dumps(stage(**vars(args)), sort_keys=True))


if __name__ == "__main__":
    main()
