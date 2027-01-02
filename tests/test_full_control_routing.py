"""Regression for ordinary FULL_CONTROL routing, not a local OS sandbox."""

import pytest
from commandcore_agent.executor import Executor


class Helper:
    def __init__(self, available=True):
        self.available = available
        self.calls = []

    async def probe(self):
        self.calls.append("probe")
        return {
            "available": self.available,
            "max_permission_profile": "FULL_CONTROL" if self.available else "STANDARD",
        }

    async def execute(self, execution_id, tool, args, output, **kwargs):
        self.calls.append((execution_id, tool, args, kwargs))
        return {"status": "ok", "result": {"exit_code": 0}}


@pytest.mark.asyncio
async def test_full_control_uses_existing_helper_without_owner_job(monkeypatch):
    monkeypatch.setattr(
        "commandcore_agent.executor.load_local_policy",
        lambda: {"configured_max_permission_profile": "FULL_CONTROL"},
    )
    helper = Helper()
    executor = Executor(helper_client=helper)

    async def output(*args):
        pass

    args = {"command": "id -u", "timeout_ms": 1000}
    result = await executor.execute("full", "FULL_CONTROL", "shell.exec", args, output)
    assert result["status"] == "ok"
    assert helper.calls == ["probe", ("full", "shell.exec", args, {})]


@pytest.mark.asyncio
async def test_standard_and_read_only_do_not_use_privileged_helper(monkeypatch):
    monkeypatch.setattr(
        "commandcore_agent.executor.load_local_policy",
        lambda: {"configured_max_permission_profile": "FULL_CONTROL"},
    )
    helper = Helper()
    executor = Executor(helper_client=helper)
    local = []

    async def shell(execution_id, args, output):
        local.append((execution_id, args))
        return {"exit_code": 0}

    async def output(*args):
        pass

    monkeypatch.setattr(executor, "_shell_exec", shell)
    args = {"command": "id -u", "timeout_ms": 1000}
    assert (await executor.execute("std", "STANDARD", "shell.exec", args, output))[
        "status"
    ] == "ok"
    assert (await executor.execute("read", "READ_ONLY", "shell.exec", args, output))[
        "status"
    ] == "error"
    assert (
        await executor.execute(
            "missing-signed",
            "FULL_CONTROL",
            "shell.exec",
            args,
            output,
            temporary_owner_job=True,
        )
    )["error"] == "temporary_owner_job_requires_signed_shell"
    assert local == [("std", args)]
    assert helper.calls == []


@pytest.mark.asyncio
async def test_full_control_fails_closed_on_missing_helper_or_local_downgrade(
    monkeypatch,
):
    policy = {"configured_max_permission_profile": "FULL_CONTROL"}
    monkeypatch.setattr("commandcore_agent.executor.load_local_policy", lambda: policy)
    helper = Helper(available=False)
    executor = Executor(helper_client=helper)

    async def output(*args):
        raise AssertionError("unexpected local shell execution")

    args = {"command": "id -u", "timeout_ms": 1000}
    assert (await executor.execute("full", "FULL_CONTROL", "shell.exec", args, output))[
        "error"
    ] == "privileged_helper_unavailable_or_not_authorized"
    policy["configured_max_permission_profile"] = "STANDARD"
    assert (
        await executor.execute("downgraded", "FULL_CONTROL", "shell.exec", args, output)
    )["error"] == "local_permission_ceiling:STANDARD"
    assert helper.calls == ["probe"]
