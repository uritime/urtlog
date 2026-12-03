"""Tests for Phase 1 read-only UriBus autonomy component status handlers."""
from __future__ import annotations

import json
import socket
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from typing import Any

import pytest

from urtlog import (
    AccessContext,
    CapabilityGrant,
    ServicePermissionEngine,
    UnifiedRegistry,
    UrtLogStore,
    UrtServiceFacade,
    UrnVault,
)
from urtlog.resource_access import export_resource_access_catalog
from urtlog.uribus_autonomy_status import AUTONOMY_STATUS_HANDLERS, _CACHE


def _ctx() -> AccessContext:
    return AccessContext(
        principal="heyasa-orchestrator",
        roles=frozenset({"ops"}),
        groups=frozenset({"ops"}),
        max_sensitivity="internal",
    )


def _facade(tmp_path: Path, store: UrtLogStore, reg: UnifiedRegistry) -> UrtServiceFacade:
    grants = (
        CapabilityGrant(
            grant_id="grant-autonomy-status",
            subject_kind="service",
            uri_pattern="proc://**",
            allowed_effects=frozenset({"read", "write", "exec"}),
            allowed_roles=frozenset({"ops", "admin", "system", "assistant", "node"}),
        ),
    )
    engine = ServicePermissionEngine(grants, store=store)
    return UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, permission_engine=engine)


def _serve_health(handler_fn: Any) -> tuple[ThreadingHTTPServer, str]:
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            status, body = handler_fn(self.path)
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args: Any) -> None:
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_autonomy_status_handlers_registered_concurrent_and_exported(tmp_path: Path) -> None:
    _CACHE.clear()
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = _ctx()
        handlers = set(facade.uribus_status(ctx)["handlers"])
        assert set(AUTONOMY_STATUS_HANDLERS) <= handlers
        concurrent_patterns = {h["pattern"] for h in facade.uribus._handlers if h.get("concurrent_io")}
        assert set(AUTONOMY_STATUS_HANDLERS) <= concurrent_patterns

        doc = export_resource_access_catalog(reg, ctx, uribus=facade.uribus)
        by_addr = {item["address"]: item for item in doc["resources"]}
        for uri in AUTONOMY_STATUS_HANDLERS:
            assert uri in by_addr
            assert by_addr[uri]["effects"] == ["observe"]
            assert by_addr[uri]["invocable"] is True


def test_component_status_cache_degraded_and_loopback_validation(tmp_path: Path) -> None:
    _CACHE.clear()
    hits = 0
    state = {"status": "ok", "ready": True, "version": "0.3.8", "fenced": False, "pid": 1234, "code": 200}

    def _handle(_path: str) -> tuple[int, dict[str, Any]]:
        nonlocal hits
        hits += 1
        return state["code"], {k: v for k, v in state.items() if k != "code"}

    srv, base_url = _serve_health(_handle)
    try:
        with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
            facade = _facade(tmp_path, store, reg)
            ctx = _ctx()
            first = facade.uribus_call(ctx, {"uri": "proc://willman/status", "arguments": {"url": base_url}})["result"]
            assert first["schema"] == "uritime.uribus.component-status/v1"
            assert first["component"] == "willman"
            assert first["reachable"] is True
            assert first["healthy"] is True
            assert first["summary"]["version"] == "0.3.8"
            assert hits == 1

            # Cached second read does not hit HTTP server
            cached = facade.uribus_call(ctx, {"uri": "proc://willman/status", "arguments": {"url": base_url}})["result"]
            assert cached["healthy"] is True
            assert hits == 1

            # Degraded ready=False with bypass_cache reports unhealthy
            state["ready"] = False
            degraded = facade.uribus_call(
                ctx, {"uri": "proc://willman/status", "arguments": {"url": base_url, "bypass_cache": True}}
            )["result"]
            assert degraded["reachable"] is True
            assert degraded["healthy"] is False
            assert hits == 2

            # HTTP 503 reports reachable=True, healthy=False
            state["code"] = 503
            err_res = facade.uribus_call(
                ctx, {"uri": "proc://planfile/status", "arguments": {"url": base_url, "bypass_cache": True}}
            )["result"]
            assert err_res["reachable"] is True
            assert err_res["healthy"] is False
            assert err_res["http_status"] == 503

            # Non-loopback or embedded credentials fail closed
            for bad_url in ("https://example.com", "http://user:pass@127.0.0.1:8780"):
                bad = facade.uribus_call(ctx, {"uri": "proc://heyasa/status", "arguments": {"url": bad_url}})
                assert bad["ok"] is False
    finally:
        srv.shutdown()
        srv.server_close()


def test_taskand_status_probes_healthz_and_checks_ok_flag(tmp_path: Path) -> None:
    _CACHE.clear()
    seen_paths: list[str] = []
    ok_flag = True

    def _handle(path: str) -> tuple[int, dict[str, Any]]:
        seen_paths.append(path)
        return 200, {"ok": ok_flag, "node": "nvidia", "version": "3.0.0"}

    srv, base_url = _serve_health(_handle)
    try:
        with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
            facade = _facade(tmp_path, store, reg)
            ctx = _ctx()
            up = facade.uribus_call(ctx, {"uri": "proc://taskand/status", "arguments": {"url": base_url}})["result"]
            assert seen_paths == ["/healthz"]
            assert up["healthy"] is True and up["summary"]["ok"] is True

            ok_flag = False
            down = facade.uribus_call(
                ctx, {"uri": "proc://taskand/status", "arguments": {"url": base_url, "bypass_cache": True}}
            )["result"]
            assert down["reachable"] is True and down["healthy"] is False
    finally:
        srv.shutdown()
        srv.server_close()


def test_aggregate_autonomy_status_parallel_probes_and_mixed_health(tmp_path: Path) -> None:
    _CACHE.clear()
    srv, ok_url = _serve_health(lambda _p: (200, {"status": "ok", "version": "0.1.127"}))
    dead_url = f"http://127.0.0.1:{_unused_port()}"
    try:
        with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
            facade = _facade(tmp_path, store, reg)
            ctx = _ctx()
            agg = facade.uribus_call(
                ctx,
                {
                    "uri": "proc://autonomy/status",
                    "arguments": {
                        "components": ["heyasa", "willman"],
                        "urls": {"heyasa": ok_url, "willman": dead_url},
                        "timeout_seconds": 0.5,
                        "bypass_cache": True,
                    },
                },
            )["result"]
            assert agg["schema"] == "uritime.uribus.autonomy-status/v1"
            assert agg["total_count"] == 2
            assert agg["reachable_count"] == 1
            assert agg["healthy_count"] == 1
            assert agg["all_healthy"] is False
            assert agg["components"]["heyasa"]["healthy"] is True
            assert agg["components"]["willman"]["reachable"] is False

            bad = facade.uribus_call(ctx, {"uri": "proc://autonomy/status", "arguments": {"components": ["unknown"]}})
            assert bad["ok"] is False
    finally:
        srv.shutdown()
        srv.server_close()
