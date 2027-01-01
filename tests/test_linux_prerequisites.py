"""Exercise the downloaded wrapper without installing real OS packages."""

import os
import shlex
import shutil
import subprocess

import pytest
from commandcore_server.distribution import (
    _LINUX_FULL_CONTROL_POLICY_DIRECTORY,
    _LINUX_FULL_CONTROL_PREREQUISITES,
    _LINUX_PREREQUISITES,
)


def fake_tool(root, name, body="exit 0\n"):
    path = root / name
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o700)


def test_installer_with_all_tools_never_calls_package_manager(tmp_path):
    for name in ("curl", "python3", "openssl"):
        fake_tool(tmp_path, name)
    fake_tool(tmp_path, "sudo", "exit 87\n")
    fake_tool(tmp_path, "apt-get", "exit 88\n")
    result = subprocess.run(
        ["/bin/sh"],
        input=_LINUX_PREREQUISITES + '\nprintf "%s\\n" OK\n',
        env={"PATH": str(tmp_path)},
        text=True,
        capture_output=True,
        check=True,
    )
    assert result.stdout == "OK\n"


def test_missing_package_manager_fails_before_install(tmp_path):
    fake_tool(tmp_path, "python3")
    result = subprocess.run(
        ["/bin/sh"],
        input=_LINUX_PREREQUISITES + '\nprintf "%s\\n" SHOULD_NOT_RUN\n',
        env={"PATH": str(tmp_path)},
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 1
    assert not result.stdout
    assert "distribution package manager" in result.stderr


@pytest.mark.skipif(not shutil.which("script"), reason="PTY available on Linux")
@pytest.mark.parametrize("missing", ["curl", "python3", "openssl"])
def test_missing_tool_with_local_consent_is_installed_before_body(tmp_path, missing):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("curl", "python3", "openssl"):
        if name != missing:
            fake_tool(bin_dir, name)
    # A fake sudo uses a PTY and never executes a real administrator command.
    fake_tool(bin_dir, "apt-get")
    fake_tool(
        bin_dir,
        "sudo",
        r"""
[ -t 0 ] || exit 91
printf '%s\n' "$*" >> "$CC_TEST_LOG"
[ "$1" = apt-get ] || exit 92
if [ "$2" = install ]; then
    shift 2
    for name in "$@"; do
        printf '#!/bin/sh\nexit 0\n' > "$CC_TEST_BIN/$name"
        /bin/chmod 700 "$CC_TEST_BIN/$name"
    done
fi
""",
    )
    shell = tmp_path / "setup.sh"
    shell.write_text(_LINUX_PREREQUISITES + '\nprintf "%s\\n" COMPLETE\n')
    env = os.environ | {
        "PATH": str(bin_dir),
        "CC_TEST_LOG": str(tmp_path / "calls"),
        "CC_TEST_BIN": str(bin_dir),
        "SHELL": "/bin/sh",
    }
    result = subprocess.run(
        [
            shutil.which("script"),
            "--quiet",
            "--return",
            "--command",
            "/bin/sh " + shlex.quote(str(shell)),
            "/dev/null",
        ],
        env=env,
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    assert "COMPLETE" in result.stdout
    assert (tmp_path / "calls").read_text().splitlines() == [
        "apt-get update",
        f"apt-get install {missing}",
    ]


@pytest.mark.parametrize("downloader", ["curl", "wget"])
def test_short_bootstrap_uses_available_downloader(tmp_path, downloader):
    (tmp_path / "bash").symlink_to("/bin/bash")
    fake_tool(
        tmp_path, downloader, 'printf "echo downloaded-with-' + downloader + '\\n"\n'
    )
    command = (
        "u=https://fixture.invalid/install/linux-ready; "
        'if command -v curl >/dev/null; then curl -fsSL "$u"; '
        'else wget -qO- "$u"; fi | bash'
    )
    result = subprocess.run(
        ["/bin/bash", "-o", "pipefail", "-c", command],
        env={"PATH": str(tmp_path)},
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout == f"downloaded-with-{downloader}\n"


def test_short_bootstrap_does_not_switch_after_download_error(tmp_path):
    (tmp_path / "bash").symlink_to("/bin/bash")
    fake_tool(tmp_path, "curl", "exit 17\n")
    fake_tool(tmp_path, "wget", 'printf "echo unexpected-fallback\\n"\n')
    result = subprocess.run(
        [
            "/bin/bash",
            "-o",
            "pipefail",
            "-c",
            'u=https://fixture.invalid/install/linux-ready; if command -v curl >/dev/null; then curl -fsSL "$u"; else wget -qO- "$u"; fi | bash',
        ],
        env={"PATH": str(tmp_path)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 17
    assert not result.stdout


@pytest.mark.parametrize(
    "missing",
    [
        (),
        ("python3-packaging",),
        ("python3-cryptography",),
        ("python3-packaging", "python3-cryptography"),
    ],
)
@pytest.mark.skipif(not shutil.which("script"), reason="PTY available on Linux")
def test_full_control_modules_only_install_missing_with_local_consent(
    tmp_path, missing
):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("python3-packaging", "python3-cryptography"):
        if name not in missing:
            (tmp_path / name).touch()
    fake_tool(
        bin_dir,
        "python3",
        r"""
case "$*" in
    *'from packaging'*)
        [ -e "$CC_TEST_DIR/python3-packaging" ] || exit 1;;
esac
case "$*" in
    *'from cryptography'*)
        [ -e "$CC_TEST_DIR/python3-cryptography" ] || exit 1;;
esac
exit 0
""",
    )
    fake_tool(bin_dir, "apt-get")
    fake_tool(
        bin_dir,
        "sudo",
        r"""
[ -t 0 ] || exit 91
printf '%s\n' "$*" >> "$CC_TEST_LOG"
[ "$1" = apt-get ] || exit 92
if [ "$2" = install ]; then
    shift 2
    for name in "$@"; do
        : > "$CC_TEST_DIR/$name"
    done
fi
""",
    )
    shell = tmp_path / "setup.sh"
    shell.write_text(_LINUX_FULL_CONTROL_PREREQUISITES + '\nprintf "%s\n" COMPLETE\n')
    log = tmp_path / "calls"
    env = os.environ | {
        "PATH": str(bin_dir),
        "CC_TEST_DIR": str(tmp_path),
        "CC_TEST_LOG": str(log),
        "SHELL": "/bin/sh",
    }
    result = subprocess.run(
        [
            shutil.which("script"),
            "--quiet",
            "--return",
            "--command",
            "/bin/sh " + shlex.quote(str(shell)),
            "/dev/null",
        ],
        env=env,
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    assert "COMPLETE" in result.stdout
    if missing:
        assert log.read_text().splitlines() == [
            "apt-get update",
            "apt-get install " + " ".join(missing),
        ]
    else:
        assert not log.exists()


def test_full_control_clean_python_without_distro_packages_fails_before_enrollment(
    tmp_path,
):
    import sys

    # Actual isolated venv with neither packaging nor cryptography, not just a stub.
    venv = tmp_path / "venv"
    subprocess.run(
        [sys.executable, "-m", "venv", "--without-pip", str(venv)],
        check=True,
        timeout=20,
    )
    result = subprocess.run(
        ["/bin/sh"],
        input=_LINUX_FULL_CONTROL_PREREQUISITES + "\necho SHOULD_NOT_ENROLL\n",
        env={"PATH": str(venv / "bin")},
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 1
    assert "SHOULD_NOT_ENROLL" not in result.stdout
    assert "packaging and cryptography modules" in result.stderr


def test_full_control_existing_policy_dir_is_not_modified(tmp_path):
    policy = tmp_path / "policy"
    policy.mkdir(mode=0o700)
    fake_tool(tmp_path, "sudo", "exit 87\n")
    script = _LINUX_FULL_CONTROL_POLICY_DIRECTORY.replace(
        "/etc/commandcore", str(policy)
    )
    result = subprocess.run(
        ["/bin/sh"],
        input=script + "\necho COMPLETE\n",
        env={"PATH": str(tmp_path)},
        text=True,
        capture_output=True,
        check=True,
    )
    assert result.stdout == "COMPLETE\n"
    assert policy.stat().st_mode & 0o777 == 0o700


def test_full_control_does_not_follow_policy_dir_symlink(tmp_path):
    target = tmp_path / "real"
    target.mkdir()
    policy = tmp_path / "policy"
    policy.symlink_to(target)
    script = _LINUX_FULL_CONTROL_POLICY_DIRECTORY.replace(
        "/etc/commandcore", str(policy)
    )
    result = subprocess.run(
        ["/bin/sh"],
        input=script + "\necho SHOULD_NOT_ENROLL\n",
        env={"PATH": str(tmp_path)},
        text=True,
        capture_output=True,
    )
    assert result.returncode == 1
    assert "Unsafe existing" in result.stderr


@pytest.mark.skipif(not shutil.which("script"), reason="PTY available on Linux")
def test_new_full_control_policy_dir_has_explicit_traversal_despite_umask(tmp_path):
    policy = tmp_path / "policy"
    log = tmp_path / "calls"
    fake_tool(
        tmp_path,
        "sudo",
        r"""
[ -t 0 ] || exit 1
printf '%s\n' "$*" > "$CC_TEST_LOG"
[ "$1" = -- ] && shift
[ "$1" = /usr/bin/mkdir ] && exec "$@"
exit 1
""",
    )
    shell = tmp_path / "setup.sh"
    script = _LINUX_FULL_CONTROL_POLICY_DIRECTORY.replace(
        "/etc/commandcore", str(policy)
    )
    shell.write_text("umask 077\n" + script + "\necho COMPLETE\n")
    result = subprocess.run(
        [
            shutil.which("script"),
            "--quiet",
            "--return",
            "--command",
            "/bin/sh " + shlex.quote(str(shell)),
            "/dev/null",
        ],
        env=os.environ
        | {"PATH": str(tmp_path), "CC_TEST_LOG": str(log), "SHELL": "/bin/sh"},
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    assert "COMPLETE" in result.stdout
    assert policy.stat().st_mode & 0o777 == 0o755
    assert log.read_text().strip() == f"-- /usr/bin/mkdir -m 0755 -- {policy}"
