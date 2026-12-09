"""Tests for reusable UriBusBridge and DynamicUriBusAsgiMiddleware."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from urtlog import DynamicUriBusAsgiMiddleware, UriBusBridge


async def _call_asgi(
    asgi_app: Any,
    method: str,
    path: str,
    *,
    query_string: bytes = b"",
    headers: list[tuple[bytes, bytes]] | None = None,
) -> int:
    statuses: list[int] = []

    async def _receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(message: dict[str, Any]) -> None:
        if message.get("type") == "http.response.start":
            statuses.append(int(message["status"]))

    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "query_string": query_string,
        "headers": headers or [],
    }
    await asgi_app(scope, _receive, _send)
    return statuses[0]


async def _simple_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"ok"})


def test_uribus_bridge_disabled_by_default_and_privacy_safe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DEMO_URIBUS_ENABLED", raising=False)
    monkeypatch.delenv("URIBUS_ENABLED", raising=False)
    monkeypatch.delenv("URIBUS_JSONL_DIR", raising=False)

    bridge = UriBusBridge("maskservice.demo", "maskservice/demo", env_prefix="DEMO_")
    assert bridge.get_client() is None
    summary = bridge.health_summary()
    assert summary["enabled"] is False
    assert summary["sinks"] == []
    assert str(tmp_path) not in repr(summary)
    assert bridge.plan("proc://maskservice-demo/noop") is None


def test_uribus_bridge_explicit_env_mapping_isolation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DEMO_URIBUS_ENABLED", raising=False)
    monkeypatch.delenv("URIBUS_ENABLED", raising=False)

    bridge = UriBusBridge("maskservice.demo", "maskservice/demo", env_prefix="DEMO_")
    env = {"DEMO_URIBUS_ENABLED": "1", "URIBUS_JSONL_DIR": str(tmp_path)}
    try:
        assert bridge.get_client() is None
        rec = bridge.log("proc://maskservice-demo/event/check", env=env, summary="ok")
        assert rec is not None
        summary = bridge.health_summary(env)
        assert summary["enabled"] is True
        assert "jsonl" in summary["sinks"]
        assert summary["emitted_count"] == 1
        assert str(tmp_path) not in repr(summary)
    finally:
        bridge.reset()

    spool = tmp_path / "maskservice.demo-uribus.jsonl"
    rows = [json.loads(line) for line in spool.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(rows) == 1
    assert rows[0]["uri"]["raw"] == "proc://maskservice-demo/event/check"


def test_dynamic_asgi_middleware_resolves_env_per_request(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DEMO_URIBUS_ENABLED", raising=False)
    monkeypatch.delenv("URIBUS_ENABLED", raising=False)
    monkeypatch.delenv("URIBUS_JSONL_DIR", raising=False)

    bridge = UriBusBridge("maskservice.demo", "maskservice/demo", env_prefix="DEMO_")
    wrapped = bridge.install_asgi(_simple_app)
    assert isinstance(wrapped, DynamicUriBusAsgiMiddleware)

    try:
        assert asyncio.run(_call_asgi(wrapped, "POST", "/api/items/42")) == 200
        spool = tmp_path / "maskservice.demo-uribus.jsonl"
        assert not spool.exists()

        monkeypatch.setenv("DEMO_URIBUS_ENABLED", "1")
        monkeypatch.setenv("URIBUS_JSONL_DIR", str(tmp_path))

        assert asyncio.run(_call_asgi(wrapped, "GET", "/health")) == 200
        assert not spool.exists()

        status = asyncio.run(
            _call_asgi(
                wrapped,
                "POST",
                "/api/items/42",
                query_string=b"session_ref=opaque",
                headers=[(b"x-connect-role", b"ops")],
            )
        )
        assert status == 200
    finally:
        bridge.reset()

    raw_text = spool.read_text(encoding="utf-8")
    assert "opaque" not in raw_text
    rows = [json.loads(line) for line in raw_text.splitlines() if line.strip()]
    assert len(rows) == 2
    assert rows[0]["kind"] == "intent"
    assert rows[0]["actor"] == "ops"
    assert rows[0]["uri"]["raw"] == "http://maskservice.demo/api/items/{id}"
    assert rows[1]["kind"] == "log"
    assert rows[1]["status"] == "succeeded"
    assert rows[1]["causation_id"] == rows[0]["event_id"]
    assert rows[1]["uri"]["raw"] == rows[0]["uri"]["raw"]
