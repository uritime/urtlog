"""Tests for standardized UriBus framework attach (`uritime.uribus.attach/v1`) and TellMesh events sync."""
from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

from urtlog.registry import UnifiedRegistry
from urtlog.store import UrtLogStore
from urtlog.tellmesh_events import (
    TELLMESH_EVENTS_SYNC_SCHEMA,
    fetch_tellmesh_urtlog,
    ingest_tellmesh_events,
    register_tellmesh_event_handlers,
)
from urtlog.uribus import UriBus
from urtlog.uribus_attach import (
    URIBUS_ATTACH_SCHEMA,
    URIRUN_DISCOVERY_SCHEMA,
    attach_urirun_framework,
    discover_urirun_manifests,
    register_urirun_framework_discovery_handler,
)


def test_attach_urirun_frameworks_dockuri_taskand_paxlet(tmp_path: Path) -> None:
    store = UrtLogStore(tmp_path / "urilog.sqlite3")
    registry = UnifiedRegistry(tmp_path / "registry.sqlite3")
    bus = UriBus(store, node_id="test-attach")

    dockuri_contracts = {
        "fs/read_text/v1": {"version": "v1", "effect": "query", "reversible": True},
    }
    taskand_contracts = {
        "capsule/run/v1": {"version": "v1", "effect": "command", "reversible": False},
    }
    paxlet_contracts = {
        "pack/inspect/v1": {"version": "v1", "effect": "query", "reversible": True},
    }

    r_dock = attach_urirun_framework(
        bus,
        registry,
        framework="dockuri",
        app="connector-fs",
        source=dockuri_contracts,
        handlers={"fs/read_text/v1": lambda args: {"ok": True, "path": args.get("path")}},
    )
    r_task = attach_urirun_framework(
        bus,
        registry,
        framework="taskand",
        app="runner",
        source=taskand_contracts,
        handlers={"capsule/run/v1": lambda args: {"ran": args.get("id")}},
    )
    r_pax = attach_urirun_framework(
        bus,
        registry,
        framework="paxlet",
        app="registry",
        source=paxlet_contracts,
        handlers={"pack/inspect/v1": lambda args: {"pkg": args.get("name")}},
    )

    assert r_dock.schema == URIBUS_ATTACH_SCHEMA
    assert r_dock.registered_uris == ("proc://dockuri/connector-fs/fs/read_text/v1",)
    assert r_dock.registry_count == 1
    assert r_dock.event_id is not None

    assert r_task.registered_uris == ("proc://taskand/runner/capsule/run/v1",)
    assert r_pax.registered_uris == ("proc://paxlet/registry/pack/inspect/v1",)

    res = bus.call(
        "proc://dockuri/connector-fs/fs/read_text/v1",
        {"path": "/etc/hostname"},
        actor="assistant",
        roles=("assistant",),
    )
    assert res["result"] == {"ok": True, "path": "/etc/hostname"}

    register_urirun_framework_discovery_handler(bus, registry)
    listed = bus.call("proc://urirun/frameworks/list", {}, actor="assistant", roles=("assistant",))
    payload = listed["result"]
    assert payload["schema"] == URIRUN_DISCOVERY_SCHEMA
    assert payload["attached_count"] == 3
    frameworks = {item["framework"] for item in payload["attached"]}
    assert frameworks == {"dockuri", "taskand", "paxlet"}


def test_discover_urirun_manifests(tmp_path: Path) -> None:
    (tmp_path / "app-a").mkdir()
    (tmp_path / "app-a" / "dockuri.json").write_text(
        json.dumps({"framework": "dockuri", "app": "fs-worker", "contracts": {"read/v1": {"effect": "query"}}}),
        encoding="utf-8",
    )
    (tmp_path / "app-b").mkdir()
    (tmp_path / "app-b" / "taskand.json").write_text(
        json.dumps({"app": "cap-runner", "contracts": {"exec/v1": {"effect": "command"}}}),
        encoding="utf-8",
    )
    (tmp_path / "app-c").mkdir()
    (tmp_path / "app-c" / "paxlet.json").write_text(
        json.dumps({"name": "pkg-hub", "contracts": {"info/v1": {"effect": "query"}}}),
        encoding="utf-8",
    )

    found = discover_urirun_manifests([tmp_path])
    by_fw = {item["framework"]: item for item in found}
    assert set(by_fw.keys()) == {"dockuri", "taskand", "paxlet"}
    assert by_fw["dockuri"]["app"] == "fs-worker"
    assert by_fw["taskand"]["routes"] == ["exec/v1"]
    assert by_fw["paxlet"]["app"] == "pkg-hub"


def test_tellmesh_events_sync_fetch_ingest_and_cursor(tmp_path: Path) -> None:
    store = UrtLogStore(tmp_path / "urilog.sqlite3")
    bus = UriBus(store, node_id="test-tm-events")

    ndjson_lines = [
        json.dumps(
            {
                "schema": "uritime.urtlog/event/v2",
                "event_id": "evt_1001",
                "uritime": "2026-12-01T18:00:00.000Z",
                "level": "error",
                "status": "failed",
                "uri": "proc://heyasa/app/plan/failed",
                "device_id": "lenovo-01",
                "source": "app-heyasa",
                "event": "app.plan.failed",
                "detail": {"error": "oqllm timeout"},
            }
        ),
        json.dumps(
            {
                "schema": "uritime.urtlog/event/v2",
                "event_id": "evt_1002",
                "uritime": "2026-12-01T18:00:05.000Z",
                "level": "info",
                "status": "succeeded",
                "uri": "proc://heyasa/gateway/device/command_ack",
                "device_id": "lenovo-01",
                "source": "tellmesh",
                "event": "device.command_ack",
                "detail": {"ok": True},
            }
        ),
    ]
    seen_urls: list[str] = []

    class _FakeResp(io.BytesIO):
        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

    def _fake_opener(req: Any, timeout: float = 8.0) -> _FakeResp:
        seen_urls.append(req.full_url)
        return _FakeResp(("\n".join(ndjson_lines) + "\n").encode("utf-8"))

    fetched = fetch_tellmesh_urtlog(
        "https://tellmesh.com", "tok_test", since_id="evt_1000", limit=50, opener=_fake_opener
    )
    assert len(fetched) == 2
    assert "since_id=evt_1000" in seen_urls[0]

    ing1 = ingest_tellmesh_events(store, fetched)
    assert ing1["schema"] == TELLMESH_EVENTS_SYNC_SCHEMA
    assert ing1["ingested"] == 2
    assert ing1["duplicates"] == 0
    assert ing1["p1_errors"] == 1
    assert ing1["last_remote_id"] == "evt_1002"

    # Second ingest of the exact same batch is 100% idempotent
    ing2 = ingest_tellmesh_events(store, fetched)
    assert ing2["ingested"] == 0
    assert ing2["duplicates"] == 2

    # Handler registration & cursor tracking
    class _FakeClient:
        origin = "https://tellmesh.com"
        token = "tok_test"

    calls: list[str | None] = []

    def _fetcher(origin: str, token: str, *, since_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        calls.append(since_id)
        if since_id is None:
            return [
                {
                    "event_id": "evt_2001",
                    "level": "warn",
                    "event": "pair.claim_invalid_format",
                    "device_id": "-",
                }
            ]
        return []

    uri = register_tellmesh_event_handlers(bus, _FakeClient(), fetcher=_fetcher)
    assert uri == "proc://tellmesh/events/sync"

    r1 = bus.call(uri, {}, actor="ops", roles=("ops",))["result"]
    assert r1["ingested"] == 1
    assert r1["cursor_since_id"] == "evt_2001"

    r2 = bus.call(uri, {}, actor="ops", roles=("ops",))["result"]
    assert r2["ingested"] == 0
    assert calls == [None, "evt_2001"]


def test_fetch_tellmesh_urtlog_default_opener_hardening(monkeypatch) -> None:
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.error import HTTPError
    import pytest

    leaked: list[dict[str, str]] = []

    class _Sink(BaseHTTPRequestHandler):
        def log_message(self, *_a: Any) -> None:
            pass

        def do_GET(self) -> None:  # noqa: N802
            leaked.append(dict(self.headers))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"")

    class _Main(BaseHTTPRequestHandler):
        def log_message(self, *_a: Any) -> None:
            pass

        def do_GET(self) -> None:  # noqa: N802
            if self.path.startswith("/redir/"):
                self.send_response(302)
                self.send_header("Location", f"{sink_url}/steal")
                self.end_headers()
                return
            row = json.dumps({"event_id": "evt_live_1", "level": "info", "event": "ok"}).encode() + b"\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(row)))
            self.end_headers()
            self.wfile.write(row)

    sink_srv = ThreadingHTTPServer(("127.0.0.1", 0), _Sink)
    main_srv = ThreadingHTTPServer(("127.0.0.1", 0), _Main)
    threading.Thread(target=sink_srv.serve_forever, daemon=True).start()
    threading.Thread(target=main_srv.serve_forever, daemon=True).start()
    sink_url = f"http://127.0.0.1:{sink_srv.server_port}"
    main_url = f"http://127.0.0.1:{main_srv.server_port}"
    try:
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
        monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
        rows = fetch_tellmesh_urtlog(main_url, "tok_secret")
        assert len(rows) == 1 and rows[0]["event_id"] == "evt_live_1"

        with pytest.raises(HTTPError) as exc_info:
            fetch_tellmesh_urtlog(f"{main_url}/redir", "tok_secret")
        assert exc_info.value.code == 302
        assert leaked == []
    finally:
        main_srv.shutdown()
        main_srv.server_close()
        sink_srv.shutdown()
        sink_srv.server_close()

    for bad_origin in ("file:///tmp/events", "http://u:p@127.0.0.1:8080", "http://127.0.0.1:8080?q=1", "http://127.0.0.1:8080#f"):
        with pytest.raises(ValueError):
            fetch_tellmesh_urtlog(bad_origin, "tok_secret")
