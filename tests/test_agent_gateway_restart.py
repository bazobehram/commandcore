from __future__ import annotations

import asyncio
import importlib
import sys
from pathlib import Path
from unittest import mock

from commandcore_server import config as server_config
from commandcore_server.agent_gateway import AgentConnection, AgentManager, PendingJob
from commandcore_server.config import Settings
from commandcore_server.metrics import Metrics


class _FakeWebSocket:
    def __init__(self) -> None:
        self.closed: list[tuple[int, str | None]] = []

    async def close(self, code: int = 1000, reason: str | None = None) -> None:
        self.closed.append((code, reason))


class _FakeDB:
    def __init__(self) -> None:
        self.offline: list[str] = []

    def mark_offline(self, device_id: str) -> None:
        self.offline.append(device_id)


def test_close_all_for_restart_sends_1012_and_drains_pending_jobs() -> None:
    async def scenario() -> None:
        db = _FakeDB()
        mgr = AgentManager(db=db, metrics=Metrics(), max_output_bytes=1024)  # type: ignore[arg-type]
        ws1 = _FakeWebSocket()
        ws2 = _FakeWebSocket()
        conn1 = AgentConnection(device_id="dev-1", websocket=ws1)  # type: ignore[arg-type]
        conn2 = AgentConnection(device_id="dev-2", websocket=ws2)  # type: ignore[arg-type]
        mgr.connections["dev-1"] = conn1
        mgr.connections["dev-2"] = conn2

        loop = asyncio.get_running_loop()
        fut = loop.create_future()
        mgr.jobs["exec-1"] = PendingJob(
            execution_id="exec-1",
            device_id="dev-1",
            future=fut,
            connection=conn1,
        )

        closed = await mgr.close_all_for_restart()
        assert closed == 2
        assert mgr.connections == {}
        assert ws1.closed == [(1012, "server_restarting")]
        assert ws2.closed == [(1012, "server_restarting")]
        assert sorted(db.offline) == ["dev-1", "dev-2"]
        assert fut.done()
        res = fut.result()
        assert res.status == "agent_disconnected"
        assert "server restarting" in (res.error or "")

    asyncio.run(scenario())


def test_graceful_shutdown_timeout_setting_and_uvicorn_run(
    monkeypatch, tmp_path: Path
) -> None:
    s = Settings()
    assert s.graceful_shutdown_timeout_seconds >= 1

    monkeypatch.setenv("COMMANDCORE_API_TOKEN", "x" * 40)
    monkeypatch.setenv("COMMANDCORE_PANEL_SESSION_SECRET", "y" * 40)
    monkeypatch.setenv("COMMANDCORE_DB_PATH", str(tmp_path / "restart.sqlite3"))
    monkeypatch.setenv("COMMANDCORE_GRACEFUL_SHUTDOWN_SECONDS", "6")
    importlib.reload(server_config)
    sys.modules.pop("commandcore_server.main", None)
    server_main = importlib.import_module("commandcore_server.main")
    try:
        with mock.patch.object(server_main.uvicorn, "run") as run_mock:
            server_main.run()
            run_mock.assert_called_once()
            kwargs = run_mock.call_args.kwargs
            assert kwargs["timeout_graceful_shutdown"] == 6
    finally:
        sys.modules.pop("commandcore_server.main", None)
        monkeypatch.undo()
        importlib.reload(server_config)
