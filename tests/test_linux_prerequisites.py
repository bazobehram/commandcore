"""Exercise the downloaded wrapper without installing real OS packages."""

import os
import shlex
import shutil
import subprocess

import pytest
from commandcore_server.distribution import _LINUX_PREREQUISITES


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
