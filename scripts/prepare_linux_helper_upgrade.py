"""Locally approved signed Linux helper replacement, independent of Agent identity.

Run a reviewed root-owned copy with local sudo, during a maintenance window.
No network download, remote activation, policy changes or reenrollment.
"""

from __future__ import annotations

import argparse
import fcntl
import importlib.util
import json
import os
import platform
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path("/opt/commandcore-agent/helper")
UNIT = "commandcore-helper.service"
UNIT_FILE = Path("/etc/systemd/system") / UNIT
DROP_IN = UNIT_FILE.with_name(UNIT + ".d") / "90-signed-helper-release.conf"
SECRET = Path("/etc/commandcore/helper.key")
POLICY = Path("/etc/commandcore/agent-policy.json")
VERSION = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-rc(0|[1-9]\d*))?\Z")
CLEAN_ENV = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/root",
    "PYTHONNOUSERSITE": "1",
    "LANG": "C.UTF-8",
    "PIP_CONFIG_FILE": os.devnull,
    "PIP_NO_INDEX": "1",
    "PIP_DISABLE_PIP_VERSION_CHECK": "1",
}


def version_key(value: str) -> tuple:
    match = VERSION.fullmatch(value)
    if match is None:
        raise ValueError("invalid helper version")
    return (*map(int, match.groups()[:3]), match[4] is None, int(match[4] or 0))


def trusted(path: Path, *, directory: bool = False) -> None:
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise PermissionError("untrusted helper path ancestor")
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise PermissionError("untrusted helper path")


def installer():
    path = Path(__file__).absolute().with_name("install_signed_linux_helper.py")
    trusted(path)
    # All imported verification modules must be in the same reviewed root tree.
    for name in (
        "verify_signed_helper_wheelhouse",
        "verify_signed_helper",
        "validate_helper_wheelhouse_manifest",
        "inspect_helper_bundle",
        "check_helper_offline_dependencies",
        "helper_identity_guard",
    ):
        trusted(path.with_name(name + ".py"))
    spec = importlib.util.spec_from_file_location("cc_signed_install", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def command(*args: str) -> str:
    return subprocess.check_output(args, env=CLEAN_ENV, text=True, timeout=45).strip()


def control(*args: str) -> str:
    return command("/usr/bin/systemctl", *args)


def override_for(runtime: Path) -> bytes:
    return (
        "[Service]\nExecStart=\nExecStart="
        + str(runtime / "bin/commandcore-helper")
        + " serve\n"
    ).encode()


def current_runtime() -> tuple[Path, bytes | None]:
    trusted(ROOT, directory=True)
    trusted(UNIT_FILE)
    if control("show", UNIT, "-p", "FragmentPath", "--value") != str(UNIT_FILE):
        raise ValueError("unexpected helper unit")
    if control("show", UNIT, "-p", "User", "--value") != "root":
        raise ValueError("unexpected helper service account")
    drops = control("show", UNIT, "-p", "DropInPaths", "--value").split()
    previous = None
    runtime = ROOT / "venv"
    if drops:
        if drops != [str(DROP_IN)]:
            raise ValueError("unreviewed helper service overrides")
        trusted(DROP_IN)
        previous = DROP_IN.read_bytes()
        match = re.fullmatch(
            rb"\[Service\]\nExecStart=\nExecStart=(.+)/bin/commandcore-helper serve\n",
            previous,
        )
        if not match:
            raise ValueError("unexpected managed helper override")
        runtime = Path(os.fsdecode(match[1]))
        if runtime.parent.parent != ROOT / "releases" or runtime.name != "venv":
            raise ValueError("invalid active helper runtime")
        version_key(runtime.parent.name)
        if override_for(runtime) != previous:
            raise ValueError("noncanonical helper override")
    elif DROP_IN.exists() or DROP_IN.is_symlink():
        raise ValueError("unloaded helper override")
    trusted(runtime, directory=True)
    trusted(runtime / "bin/commandcore-helper")
    actual = control("show", UNIT, "-p", "ExecStart", "--value")
    if (
        f"path={runtime}/bin/commandcore-helper ; argv[]={runtime}/bin/commandcore-helper serve ;"
        not in actual
    ):
        raise ValueError("unexpected helper entrypoint")
    return runtime, previous


PROBE = """import asyncio,json
from commandcore_agent.helper_client import HelperClient
print(json.dumps(asyncio.run(HelperClient('/run/commandcore/helper.sock','/etc/commandcore/helper.key',timeout=2).probe())))
"""


def probe(runtime: Path, expected: str | None = None) -> str:
    # Existing local authenticated IPC; no secret material printed.
    for _ in range(20):
        try:
            result = json.loads(command(str(runtime / "bin/python"), "-I", "-c", PROBE))
            version = result.get("helper_version")
            if (
                result.get("available") is True
                and result.get("max_permission_profile") == "FULL_CONTROL"
                and isinstance(version, str)
                and (expected is None or version == expected)
            ):
                version_key(version)
                return version
        except (ValueError, OSError, subprocess.SubprocessError):
            pass
        time.sleep(0.25)
    raise RuntimeError("authenticated helper readiness/version check failed")


def sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_override(payload: bytes | None) -> None:
    DROP_IN.parent.mkdir(mode=0o755, exist_ok=True)
    trusted(DROP_IN.parent, directory=True)
    if DROP_IN.exists() or DROP_IN.is_symlink():
        trusted(DROP_IN)
    if payload is None:
        DROP_IN.unlink(missing_ok=True)
        sync_dir(DROP_IN.parent)
        return
    fd, temporary = tempfile.mkstemp(prefix=".helper-", dir=DROP_IN.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, DROP_IN)
        sync_dir(DROP_IN.parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


def activate(
    runtime: Path, version: str, old: Path, old_version: str, previous: bytes | None
) -> None:
    # Keep both runtimes at their original absolute paths (venv shebangs).
    try:
        atomic_override(override_for(runtime))
        control("daemon-reload")
        control("restart", UNIT)
        probe(runtime, version)
    except BaseException:
        try:
            atomic_override(previous)
            control("daemon-reload")
            control("restart", UNIT)
            probe(old, old_version)
        except BaseException as rollback:
            raise RuntimeError(
                "helper upgrade failed; automatic rollback not verified; local recovery required"
            ) from rollback
        raise


def build_runtime(module, runtime: Path, wheels: Path, version: str) -> None:
    subprocess.run(
        [sys.executable, "-I", "-m", "venv", "--without-pip", str(runtime)],
        env=CLEAN_ENV,
        check=True,
        timeout=120,
    )
    subprocess.run(
        [
            str(runtime / "bin/python"),
            "-m",
            "pip",
            "install",
            "--no-index",
            "--only-binary=:all:",
            "--find-links",
            str(wheels),
            f"commandcore-agent=={version}",
        ],
        env={**CLEAN_ENV, "PYTHONPATH": str(module._signed_pip_wheel(wheels))},
        check=True,
        timeout=300,
    )
    trusted(runtime / "bin/commandcore-helper")
    actual = command(
        str(runtime / "bin/python"),
        "-I",
        "-c",
        "from commandcore_agent import __version__; print(__version__)",
    )
    if actual != version:
        raise ValueError("installed helper version mismatch")


def upgrade(
    manifest: Path,
    bundle: Path,
    wheelhouse: Path,
    key: str,
    version: str,
    arch: str,
    username: str,
) -> dict:
    if os.geteuid() != 0 or sys.platform != "linux":
        raise PermissionError("local Linux administrator required")
    version_key(version)
    if {"x86_64": "x86_64", "aarch64": "arm64"}.get(platform.machine()) != arch:
        raise ValueError("helper architecture mismatch")
    trusted(Path(__file__).absolute())
    trusted(ROOT, directory=True)
    trusted(POLICY)
    trusted(SECRET)
    account = pwd.getpwnam(username)
    original_policy = POLICY.read_bytes()
    policy = json.loads(original_policy)
    if (
        account.pw_uid == 0
        or account.pw_uid not in policy.get("allowed_helper_uids", [])
        or policy.get("configured_max_permission_profile") != "FULL_CONTROL"
    ):
        raise PermissionError("existing locally authorized FULL_CONTROL user required")
    # The caller must use an independently pinned release key and locally
    # reviewed installer, not one obtained from the candidate manifest.
    module = installer()
    module._load("helper_identity_guard").inspect_agent(Path(account.pw_dir), username)
    lock = os.open(
        ROOT / ".upgrade.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
    )
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        old, previous = current_runtime()
        old_version = probe(old)
        if version_key(version) <= version_key(old_version):
            raise ValueError("helper upgrade must be strictly newer")
        # Maintenance is explicitly local. Existing helpers lack an authoritative
        # active-job drain API; the operator must quiesce work before restart.
        with open("/dev/tty", "w") as tty:
            tty.write(
                f"Helper {old_version} -> {version}. Stop new work and finish existing jobs first.\nType UPGRADE HELPER to authorize: "
            )
            tty.flush()
        with open("/dev/tty", "r") as tty:
            if tty.readline().strip() != "UPGRADE HELPER":
                raise PermissionError("local helper upgrade not approved")
        releases = ROOT / "releases"
        releases.mkdir(mode=0o700, exist_ok=True)
        trusted(releases, directory=True)
        target = releases / version
        target.mkdir(mode=0o700)  # no immutable-version overwrite
        runtime = target / "venv"
        try:
            if wheelhouse.is_symlink() or not wheelhouse.is_dir():
                raise ValueError("invalid wheelhouse")
            entries = list(wheelhouse.iterdir())
            if not 1 <= len(entries) <= 128:
                raise ValueError("invalid wheelhouse entry count")
            with tempfile.TemporaryDirectory(
                prefix=".upgrade-stage-", dir=ROOT
            ) as path:
                stage = Path(path)
                wheels = stage / "wheels"
                wheels.mkdir(mode=0o700)
                module._copy_verified(manifest, stage / "manifest.json", 1_048_576)
                module._copy_verified(bundle, stage / "helper.tar.gz", 134_217_728)
                for entry in entries:
                    if not re.fullmatch(r"[A-Za-z0-9_.+-]+\.whl", entry.name):
                        raise ValueError("unexpected offline wheel")
                    module._copy_verified(entry, wheels / entry.name)
                verified = module.validate_assets(
                    stage / "manifest.json",
                    stage / "helper.tar.gz",
                    wheels,
                    key,
                    version,
                    arch,
                )
                build_runtime(module, runtime, wheels, version)
        except BaseException:
            shutil.rmtree(target)
            raise
        # Keep the verified candidate and previous runtime even on rollback,
        # so recovery evidence is preserved and no root runtime is overwritten.
        if current_runtime() != (old, previous) or probe(old) != old_version:
            raise RuntimeError("active helper changed during staging")
        if POLICY.read_bytes() != original_policy:
            raise RuntimeError("local helper policy changed during staging")
        # Persist the exact previous service selection before replacing it.
        # A host crash or SIGKILL requires local recovery from this record.
        with (target / "rollback.json").open("x", encoding="utf-8") as record:
            os.fchmod(record.fileno(), 0o600)
            json.dump(
                {
                    "previous_version": old_version,
                    "previous_runtime": str(old),
                    "previous_override": previous.decode() if previous else None,
                    "candidate_version": version,
                },
                record,
            )
            record.flush()
            os.fsync(record.fileno())
        sync_dir(target)
        sync_dir(releases)
        activate(runtime, version, old, old_version, previous)
        return {
            **verified,
            "previous_version": old_version,
            "status": "UPGRADED",
            "previous_runtime": str(old),
            "agent_reenrolled": False,
            "local_policy_unchanged": True,
            "server_permission_unchanged": True,
        }
    finally:
        os.close(lock)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("manifest", "bundle", "wheelhouse"):
        p.add_argument("--" + name, required=True, type=Path)
    for name in ("trusted-public-key-b64", "version", "agent-user"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--architecture", required=True, choices=("x86_64", "arm64"))
    a = p.parse_args()
    # The new privileged runtime must not inherit a permissive caller umask.
    os.umask(0o077)

    def interrupted(signum, frame):
        raise InterruptedError("helper upgrade interrupted")

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    print(
        json.dumps(
            upgrade(
                a.manifest,
                a.bundle,
                a.wheelhouse,
                a.trusted_public_key_b64,
                a.version,
                a.architecture,
                a.agent_user,
            ),
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
