"""Tests for read-only UriBus SQL query and Heyasa observability handlers."""
from __future__ import annotations

import json
import subprocess
from contextlib import closing
from datetime import UTC, datetime, timedelta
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
    UriBusAuthError,
)
from urtlog.uribus_observability import OBSERVABILITY_URIBUS_HANDLERS, _CACHE


def _ctx(roles: tuple[str, ...] = ("ops",)) -> AccessContext:
    return AccessContext(
        principal="heyasa-orchestrator",
        roles=frozenset(roles),
        groups=frozenset({"ops"}),
        max_sensitivity="internal",
    )


def _facade(tmp_path: Path, store: UrtLogStore, reg: UnifiedRegistry) -> UrtServiceFacade:
    grants = (
        CapabilityGrant(
            grant_id="grant-uribus-ops",
            subject_kind="service",
            uri_pattern="proc://uribus/**",
            allowed_effects=frozenset({"read", "write", "exec"}),
            allowed_roles=frozenset({"ops", "admin", "system", "assistant"}),
        ),
    )
    engine = ServicePermissionEngine(grants, store=store)
    return UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, permission_engine=engine)


def test_sql_schema_and_readonly_query_execution(tmp_path: Path) -> None:
    _CACHE.clear()
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = _ctx()
        handlers = set(facade.uribus_status(ctx)["handlers"])
        assert set(OBSERVABILITY_URIBUS_HANDLERS) <= handlers

        schema_res = facade.uribus_call(ctx, {"uri": "proc://uribus/sql/schema", "arguments": {"bypass_cache": True}})
        assert schema_res["ok"] is True
        dbs = schema_res["result"]["databases"]
        assert "urilog" in dbs and dbs["urilog"]["exists"] is True
        table_names = {t["name"] for t in dbs["urilog"]["tables"]}
        assert {"events", "event_urns", "access_audit"} <= table_names

        q_res = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/sql/query",
                "arguments": {
                    "db": "urilog",
                    "sql": "SELECT kind, COUNT(*) AS cnt FROM events GROUP BY kind ORDER BY cnt DESC",
                    "limit": 10,
                    "timeout_seconds": 5.0,
                },
            },
        )
        assert q_res["ok"] is True
        assert q_res["result"]["columns"] == ["kind", "cnt"]
        assert q_res["result"]["row_count"] >= 1


@pytest.mark.parametrize(
    "bad_sql",
    [
        "DELETE FROM events",
        "INSERT INTO events(event_id) VALUES('x')",
        "DROP TABLE events",
        "PRAGMA table_info(events)",
        "ATTACH DATABASE '/tmp/x.db' AS x",
        "SELECT 1; SELECT 2",
    ],
)
def test_sql_query_blocks_mutations_and_multi_statements(tmp_path: Path, bad_sql: str) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = _ctx()
        res = facade.uribus_call(
            ctx,
            {"uri": "proc://uribus/sql/query", "arguments": {"db": "urilog", "sql": bad_sql}},
        )
        assert res["ok"] is False


def test_sql_query_requires_ops_admin_or_system_role(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = _ctx(roles=("assistant",))
        with pytest.raises(UriBusAuthError):
            facade.uribus_call(ctx, {"uri": "proc://uribus/sql/query", "arguments": {"sql": "SELECT 1"}})


def test_heyasa_receipts_stats_schedule_caching_and_filters(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _CACHE.clear()
    now = datetime.now(UTC)
    recent_ok = (now - timedelta(minutes=5)).isoformat()
    recent_fail = (now - timedelta(minutes=15)).isoformat()
    old_ts = (now - timedelta(hours=3)).isoformat()
    hits: dict[str, int] = {"/v1/receipts": 0, "/health": 0, "/v1/tickets/plan": 0}

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return None

        def do_GET(self) -> None:
            if self.path.startswith("/v1/receipts"):
                hits["/v1/receipts"] += 1
                body = {
                    "receipts": [
                        {"status": "succeeded", "engine": "dockuri", "timestamp": recent_ok, "resolved_action_uri": "proc://heyasa/gc", "chat_card": {"summary": "ok"}},
                        {"status": "failed", "engine": "willpad", "timestamp": recent_fail, "resolved_action_uri": "willpad://set", "chat_card": {"summary": "fail"}},
                        {"status": "succeeded", "engine": "dockuri", "timestamp": old_ts, "resolved_action_uri": "proc://old/task"},
                    ]
                }
            elif self.path.startswith("/v1/tickets/plan"):
                hits["/v1/tickets/plan"] += 1
                body = {
                    "summary": "Plan: 1 cykliczne",
                    "scheduled_tasks": [{"ticket_id": "hk-01m-chat-scanner", "cadence_label": "co 1m"}],
                    "sprint_tasks": [{"ticket_id": "ticket-1"}],
                }
            elif self.path.startswith("/health"):
                hits["/health"] += 1
                body = {"status": "ok", "reasons": [], "daemon": {"running": True}}
            else:
                self.send_response(404)
                self.end_headers()
                return
            raw = json.dumps(body).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        def fake_subproc(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            timers = [
                {"unit": "heyasa-fleet-pr-sweep.timer", "activates": "heyasa-fleet-pr-sweep.service"},
                {"unit": "validator-local-reconcile@demo-repo.timer", "activates": "validator-local-reconcile@demo-repo.service"},
            ]
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(timers), stderr="")

        monkeypatch.setattr(subprocess, "run", fake_subproc)
        with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
            facade = _facade(tmp_path, store, reg)
            ctx = _ctx()
            base_url = f"http://127.0.0.1:{port}"

            # Default receipts-stats skips /health and hits cache on second call
            r1 = facade.uribus_call(ctx, {"uri": "proc://uribus/heyasa/receipts-stats", "arguments": {"heyasa_url": base_url}})
            r2 = facade.uribus_call(ctx, {"uri": "proc://uribus/heyasa/receipts-stats", "arguments": {"heyasa_url": base_url}})
            assert r1["result"]["total"] == 2 and r2["result"]["total"] == 2
            assert hits["/v1/receipts"] == 1 and hits["/health"] == 0

            # Explicit include_health=True fetches /health concurrently
            r3 = facade.uribus_call(ctx, {"uri": "proc://uribus/heyasa/receipts-stats", "arguments": {"heyasa_url": base_url, "include_health": True}})
            assert r3["result"]["heyasa_health"]["status"] == "ok"
            assert hits["/health"] == 1 and hits["/v1/receipts"] == 2

            # Schedule hides validator-local-reconcile@* by default and caches /v1/tickets/plan
            s1 = facade.uribus_call(ctx, {"uri": "proc://uribus/heyasa/schedule", "arguments": {"heyasa_url": base_url}})["result"]
            assert s1["reconcile_timer_count"] == 1 and s1["systemd_timer_count"] == 1 and s1["systemd_timer_total"] == 2
            s2 = facade.uribus_call(ctx, {"uri": "proc://uribus/heyasa/schedule", "arguments": {"heyasa_url": base_url, "include_reconcile_timers": True}})["result"]
            assert s2["systemd_timer_count"] == 2 and hits["/v1/tickets/plan"] == 1

            # bypass_cache=True refreshes /v1/tickets/plan
            facade.uribus_call(ctx, {"uri": "proc://uribus/heyasa/schedule", "arguments": {"heyasa_url": base_url, "bypass_cache": True}})
            assert hits["/v1/tickets/plan"] == 2

            bad_url = facade.uribus_call(ctx, {"uri": "proc://uribus/heyasa/receipts-stats", "arguments": {"heyasa_url": "https://example.com:7080"}})
            assert bad_url["ok"] is False

            conf = facade.uribus_call(ctx, {"uri": "proc://uribus/profile/conformance", "arguments": {}})
            assert conf["ok"] is True and conf["result"]["compliant"] is True
    finally:
        server.shutdown()
        server.server_close()
