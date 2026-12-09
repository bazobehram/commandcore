"""Targeted tests for owner-scoped active job cancellation."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "apps" / "server"))

import pytest

from commandcore_server.agent_gateway import AgentConnection, AgentManager, PendingJob
from commandcore_server.metrics import Metrics


@pytest.mark.asyncio
async def test_cancel_job_enforces_owner_isolation_and_sends_job_cancel_frame():
    db = MagicMock()
    manager = AgentManager(db=db, metrics=Metrics(), max_output_bytes=65536)
    ws = MagicMock()
    ws.send_json = AsyncMock()
    conn = AgentConnection(device_id="dev-1", websocket=ws)
    loop = asyncio.get_running_loop()
    fut = loop.create_future()
    manager.jobs["exec-1"] = PendingJob(
        execution_id="exec-1",
        device_id="dev-1",
        future=fut,
        owner_id="owner-a",
        connection=conn,
    )

    assert await manager.cancel_job("owner-b", "exec-1") is False
    assert not fut.done()
    ws.send_json.assert_not_awaited()

    assert await manager.cancel_job("owner-a", "exec-1") is True
    ws.send_json.assert_awaited_once_with(
        {"type": "job.cancel", "execution_id": "exec-1"}
    )
    result = await fut
    assert result.status == "cancelled"
    assert result.error == "cancelled_by_user"
    assert await manager.cancel_job("owner-a", "exec-1") is False
