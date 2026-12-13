"""Temporary OS idle-sleep requests scoped to authorized work."""

from __future__ import annotations

import asyncio
import logging
import sys
import threading
from collections.abc import Callable
from contextlib import asynccontextmanager

_LOG = logging.getLogger(__name__)
_WARNED = False

_PROTECTED_TOOLS = frozenset(
    {
        "shell.exec",
        "process.start",
        "fs.read",
        "fs.write",
        "fs.patch",
        "fs.search",
        "fs.copy",
        "fs.move",
        "fs.delete",
        "transfer.upload",
        "transfer.download",
        "git.run",
        "docker.exec",
        "docker.run",
        "services.manage",
        "package.install",
        "agent.update.stage",
        "agent.update.activate",
        "agent.update.rollback",
    }
)


def protects(tool: str) -> bool:
    return tool in _PROTECTED_TOOLS


class SleepGuard:
    def __init__(self, release: Callable[[], None]):
        self._release: Callable[[], None] | None = release

    def close(self) -> None:
        release, self._release = self._release, None
        if release is not None:
            release()


async def _linux_guard() -> SleepGuard | None:
    proc = await asyncio.create_subprocess_exec(
        "/usr/bin/systemd-inhibit",
        "--what=sleep",
        "--mode=block",
        "--who=CommandCore",
        "--why=Active authorized task",
        "--",
        "/bin/sh",
        "-c",
        "printf R; exec /bin/cat >/dev/null",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )

    def release() -> None:
        if proc.stdin is not None:
            proc.stdin.close()
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass

    guard = SleepGuard(release)
    acquired = False
    try:
        assert proc.stdout is not None
        acquired = await asyncio.wait_for(proc.stdout.readexactly(1), 0.5) == b"R"
        return guard if acquired else None
    finally:
        if not acquired:
            guard.close()


async def _windows_guard() -> SleepGuard | None:
    import ctypes

    # SetThreadExecutionState applies to the calling native thread. Keep the
    # request and its cleanup on the same dedicated thread.
    continuous, system_required = 0x80000000, 1
    ready, stop = threading.Event(), threading.Event()
    active = False

    def worker() -> None:
        nonlocal active
        try:
            function = ctypes.WinDLL(
                "kernel32", use_last_error=True
            ).SetThreadExecutionState
            function.argtypes = [ctypes.c_uint32]
            function.restype = ctypes.c_uint32
            active = bool(function(continuous | system_required))
            ready.set()
            if active:
                try:
                    stop.wait()
                finally:
                    function(continuous)
        except (OSError, AttributeError):
            ready.set()

    threading.Thread(target=worker, daemon=True, name="cc-sleep-guard").start()
    acquired = False
    try:
        acquired = await asyncio.to_thread(ready.wait, 0.5) and active
        return SleepGuard(stop.set) if acquired else None
    finally:
        if not acquired:
            stop.set()


async def acquire_sleep_guard() -> SleepGuard | None:
    global _WARNED
    try:
        if sys.platform.startswith("linux"):
            guard = await _linux_guard()
        elif sys.platform == "win32":
            guard = await _windows_guard()
        else:
            guard = None
    except (OSError, RuntimeError, TimeoutError, asyncio.IncompleteReadError):
        guard = None
    if guard is None and not _WARNED:
        _WARNED = True
        _LOG.warning(
            "Native sleep protection unavailable; OS power policy remains in control"
        )
    return guard


@asynccontextmanager
async def protect_sleep(tool: str):
    guard = await acquire_sleep_guard() if protects(tool) else None
    try:
        yield guard
    finally:
        if guard is not None:
            guard.close()
