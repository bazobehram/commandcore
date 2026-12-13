from __future__ import annotations

import asyncio

import pytest

from commandcore_agent import executor, power_guard


@pytest.mark.asyncio
async def test_foreground_guard_released_on_success_failure_and_cancel(monkeypatch):
    events = []

    async def acquire():
        events.append("acquire")
        return power_guard.SleepGuard(lambda: events.append("release"))

    monkeypatch.setattr(power_guard, "acquire_sleep_guard", acquire)
    async with power_guard.protect_sleep("system.metrics"):
        pass
    assert events == []
    async with power_guard.protect_sleep("shell.exec"):
        assert events == ["acquire"]
    assert events == ["acquire", "release"]
    with pytest.raises(RuntimeError):
        async with power_guard.protect_sleep("fs.copy"):
            raise RuntimeError("fixture")
    assert events[-2:] == ["acquire", "release"]
    started = asyncio.Event()

    async def task():
        async with power_guard.protect_sleep("shell.exec"):
            started.set()
            await asyncio.Event().wait()

    running = asyncio.create_task(task())
    await started.wait()
    running.cancel()
    with pytest.raises(asyncio.CancelledError):
        await running
    assert events == ["acquire", "release"] * 3


@pytest.mark.asyncio
async def test_managed_process_retains_guard_until_exit(monkeypatch):
    released = asyncio.Event()

    async def acquire():
        return power_guard.SleepGuard(released.set)

    monkeypatch.setattr(executor, "acquire_sleep_guard", acquire)
    # The managed process owns a guard beyond the initial start request.
    ex = executor.Executor(enforce_local_ceiling=False)

    async def output(stream, data):
        pass

    result = await ex._process_start("fixture", {"command": "sleep 0.2"}, output)
    assert not released.is_set()
    await asyncio.wait_for(released.wait(), 3)
    assert ex.managed[result["process_id"]].process.returncode == 0


@pytest.mark.asyncio
async def test_native_guard_failure_leaves_work_available(monkeypatch):
    async def unavailable():
        raise OSError("logind unavailable")

    monkeypatch.setattr(power_guard.sys, "platform", "linux")
    monkeypatch.setattr(power_guard, "_linux_guard", unavailable)
    async with power_guard.protect_sleep("shell.exec") as guard:
        assert guard is None
