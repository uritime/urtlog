"""Tests for reusable UrtRecorderBridge, ASGI HTTP middleware, and ServiceTelemetryBridge."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from urtlog import (
    AccessContext,
    DynamicUrtHttpAsgiMiddleware,
    ServiceTelemetryBridge,
    UrtLogStore,
    UrtRecorderBridge,
    normalize_http_path,
    resolve_asgi_http_uri,
    resolve_http_uri,
)


async def _call_asgi(
    asgi_app: Any,
    method: str,
    path: str,
    *,
    query_string: bytes = b"",
    headers: list[tuple[bytes, bytes]] | None = None,
    route: Any = None,
    root_path: str = "",
) -> int:
    statuses: list[int] = []

    async def _receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(message: dict[str, Any]) -> None:
        if message.get("type") == "http.response.start":
            statuses.append(int(message["status"]))

    scope: dict[str, Any] = {
        "type": "http",
        "scheme": "http",
        "method": method,
        "path": path,
        "root_path": root_path,
        "query_string": query_string,
        "headers": headers or [],
        "server": ("testserver", 80),
    }
    if route is not None:
        scope["route"] = route
    await asgi_app(scope, _receive, _send)
    return statuses[0]


async def _ok_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
    if scope.get("path") == "/boom":
        raise RuntimeError("boom")
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"ok"})


def test_normalize_http_path_and_uri_builders() -> None:
    assert normalize_http_path("/") == "/"
    assert normalize_http_path("/api/v1/items/42") == "/api/v1/items/{id}"
    assert normalize_http_path("/v1/nodes/550e8400-e29b-41d4-a716-446655440000/status") == "/v1/nodes/{id}/status"
    assert normalize_http_path("/v1/leases/abcdef012345") == "/v1/leases/{id}"
    assert normalize_http_path("/v1/blobs/very_long_opaque_identifier_value_here") == "/v1/blobs/{id}"

    req_route = SimpleNamespace(
        scope={"route": SimpleNamespace(path="/items/{item_id}"), "root_path": "/sub"},
        url=SimpleNamespace(scheme="https", netloc="demo.local:8443", hostname="demo.local", port=8443, path="/sub/items/99"),
    )
    assert resolve_http_uri(req_route) == "https://demo.local:8443/sub/items/{item_id}"

    req_raw = SimpleNamespace(
        scope={},
        url=SimpleNamespace(scheme="http", netloc="", hostname=None, port=None, path="/items/12345"),
    )
    assert resolve_http_uri(req_raw, default_host="boardnet") == "http://boardnet/items/{id}"

    scope = {
        "scheme": "http",
        "path": "/items/99",
        "headers": [(b"host", b"api.internal:8080")],
    }
    assert resolve_asgi_http_uri(scope) == "http://api.internal:8080/items/{id}"


def test_urt_recorder_bridge_env_isolation_and_record_event(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DEMO_URTLOG", raising=False)
    monkeypatch.delenv("URTLOG_STATE_DIR", raising=False)

    bridge = UrtRecorderBridge(
        flag_env="DEMO_URTLOG",
        source="maskservice.demo",
        repository="maskservice/demo",
    )
    assert bridge.get_recorder() == (None, None)
    assert bridge.get_recorder({"DEMO_URTLOG": "1"}) == (None, None)

    explicit_env = {"DEMO_URTLOG": "1", "URTLOG_STATE_DIR": str(tmp_path)}
    try:
        assert "URTLOG_STATE_DIR" not in os.environ
        inst1, rec1 = bridge.get_recorder(explicit_env)
        inst2, rec2 = bridge.get_recorder(explicit_env)
        assert inst1 is not None and rec1 is not None
        assert rec1 is rec2
        assert "URTLOG_STATE_DIR" not in os.environ

        rec = bridge.record_event(
            "proc://maskservice-demo/resolve/boardnet",
            layer="discovery",
            status="succeeded",
            summary="resolved boardnet",
            metadata={"demo.ok": True},
            payload={"role": "boardnet"},
            payload_role="resolution",
            run_id="demo-boardnet",
            env=explicit_env,
        )
        assert rec is not None
    finally:
        bridge.reset()

    ctx = AccessContext(principal="tester", roles=frozenset({"admin"}), max_sensitivity="secret")
    with UrtLogStore(tmp_path) as store:
        events = store.query(ctx, limit=10)
    assert len(events) == 1
    assert events[0]["uri"]["raw"] == "proc://maskservice-demo/resolve/boardnet"
    assert events[0]["status"] == "succeeded"
    assert events[0]["metadata"].get("demo.ok") is True

    # Fail-open when recorder raises
    broken_bridge = UrtRecorderBridge(
        flag_env="DEMO_URTLOG",
        source="maskservice.broken",
        repository="maskservice/broken",
        instrument_loader=lambda: SimpleNamespace(
            UrtRecorder=SimpleNamespace(
                for_client=lambda c: SimpleNamespace(
                    enabled=True,
                    payload_ref=lambda *a, **k: None,
                    record_call=lambda **k: (_ for _ in ()).throw(RuntimeError("sink failed")),
                    close=lambda: None,
                )
            ),
            now_us=lambda: 1,
            current_run_id=lambda: None,
        ),
    )
    assert (
        broken_bridge.record_event(
            "proc://broken/op",
            layer="test",
            status="succeeded",
            env=explicit_env,
        )
        is None
    )
    broken_bridge.reset()


def test_dynamic_urt_http_asgi_middleware_records_and_propagates_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("DEMO_URTLOG_HTTP", raising=False)
    monkeypatch.delenv("URTLOG_STATE_DIR", raising=False)

    bridge = UrtRecorderBridge(
        flag_env="DEMO_URTLOG_HTTP",
        source="maskservice.demo.http",
        repository="maskservice/demo",
    )
    wrapped = DynamicUrtHttpAsgiMiddleware(
        _ok_app,
        bridge=bridge,
        default_host="demo-host",
        extra_metadata_fn=lambda scope: {"twin.node_id": "demo-1"},
    )

    try:
        assert asyncio.run(_call_asgi(wrapped, "GET", "/health")) == 200
        monkeypatch.setenv("DEMO_URTLOG_HTTP", "1")
        monkeypatch.setenv("URTLOG_STATE_DIR", str(tmp_path))

        status = asyncio.run(
            _call_asgi(
                wrapped,
                "GET",
                "/items/77",
                query_string=b"trace_param=opaque-value",
                route=SimpleNamespace(path="/items/{item_id}"),
            )
        )
        assert status == 200

        with pytest.raises(RuntimeError, match="boom"):
            asyncio.run(_call_asgi(wrapped, "POST", "/boom"))
    finally:
        bridge.reset()

    ctx = AccessContext(principal="tester", roles=frozenset({"admin"}), max_sensitivity="secret")
    with UrtLogStore(tmp_path) as store:
        events = store.query(ctx, limit=10)

    by_uri = {e["uri"]["raw"]: e for e in events}
    assert "http://testserver/items/{item_id}" in by_uri
    ok_evt = by_uri["http://testserver/items/{item_id}"]
    assert ok_evt["status"] == "succeeded"
    assert ok_evt["metadata"].get("http.status_code") == 200
    assert ok_evt["metadata"].get("twin.node_id") == "demo-1"
    assert isinstance(ok_evt["metadata"].get("duration_ms"), float)
    assert "opaque-value" not in json.dumps(ok_evt)

    assert "http://testserver/boom" in by_uri
    assert by_uri["http://testserver/boom"]["status"] == "failed"


def test_service_telemetry_bridge_install_and_privacy_safe_health(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("DEMO_URTLOG_HTTP", raising=False)
    monkeypatch.delenv("DEMO_URIBUS_ENABLED", raising=False)
    monkeypatch.delenv("URIBUS_ENABLED", raising=False)

    svc = ServiceTelemetryBridge(
        "maskservice.demo",
        "maskservice/demo",
        flag_env="DEMO_URTLOG_HTTP",
        env_prefix="DEMO_",
    )
    summary = svc.uribus_health_summary()
    assert summary["enabled"] is False
    assert str(tmp_path) not in repr(summary)

    # Test mock FastAPI-like add_middleware registration
    added: list[Any] = []

    class _MockApp:
        def add_middleware(self, cls: Any, **kwargs: Any) -> None:
            added.append((cls, kwargs))

    mock_app = _MockApp()
    assert svc.install_asgi(mock_app) is mock_app
    assert len(added) == 2

    # Test raw ASGI callable wrapping with both sinks active
    wrapped = svc.install_asgi(_ok_app)
    monkeypatch.setenv("DEMO_URTLOG_HTTP", "1")
    monkeypatch.setenv("URTLOG_STATE_DIR", str(tmp_path / "store"))
    monkeypatch.setenv("DEMO_URIBUS_ENABLED", "1")
    monkeypatch.setenv("URIBUS_JSONL_DIR", str(tmp_path / "jsonl"))
    try:
        assert asyncio.run(_call_asgi(wrapped, "POST", "/v1/items/42")) == 200
        bus_summary = svc.uribus_health_summary()
        assert bus_summary["enabled"] is True
        assert bus_summary["emitted_count"] == 2
        assert str(tmp_path) not in repr(bus_summary)
    finally:
        svc.reset()
