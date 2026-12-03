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
from urtlog.uribus_observability import OBSERVABILITY_URIBUS_HANDLERS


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
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = _ctx()
        handlers = set(facade.uribus_status(ctx)["handlers"])
        assert set(OBSERVABILITY_URIBUS_HANDLERS) <= handlers

        schema_res = facade.uribus_call(ctx, {"uri": "proc://uribus/sql/schema", "arguments": {}})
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


def test_heyasa_receipts_stats_and_schedule_aggregation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime.now(UTC)
    recent_ok = (now - timedelta(minutes=5)).isoformat()
    recent_fail = (now - timedelta(minutes=15)).isoformat()
    old_ts = (now - timedelta(hours=3)).isoformat()

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return None

        def do_GET(self) -> None:
            if self.path.startswith("/v1/receipts"):
                body = {
                    "receipts": [
                        {
                            "status": "succeeded",
                            "engine": "dockuri",
                            "timestamp": recent_ok,
                            "resolved_action_uri": "proc://heyasa/housekeeping/refusal-gc/v1",
                            "chat_card": {"summary": "gc ok"},
                        },
                        {
                            "status": "failed",
                            "engine": "willpad",
                            "timestamp": recent_fail,
                            "resolved_action_uri": "willpad://layout/set",
                            "chat_card": {"summary": "timeout"},
                        },
                        {
                            "status": "succeeded",
                            "engine": "dockuri",
                            "timestamp": old_ts,
                            "resolved_action_uri": "proc://old/task",
                        },
                    ]
                }
            elif self.path.startswith("/v1/tickets/plan"):
                body = {
                    "summary": "Plan: 1 cykliczne",
                    "scheduled_tasks": [{"ticket_id": "hk-01m-chat-scanner", "cadence_label": "co 1m"}],
                    "sprint_tasks": [{"ticket_id": "ticket-1"}],
                }
            elif self.path.startswith("/health"):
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
            timers = [{"unit": "heyasa-fleet-pr-sweep.timer", "activates": "heyasa-fleet-pr-sweep.service"}]
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(timers), stderr="")

        monkeypatch.setattr(subprocess, "run", fake_subproc)
        with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
            facade = _facade(tmp_path, store, reg)
            ctx = _ctx()
            base_url = f"http://127.0.0.1:{port}"

            stats_res = facade.uribus_call(
                ctx,
                {
                    "uri": "proc://uribus/heyasa/receipts-stats",
                    "arguments": {"heyasa_url": base_url, "window_seconds": 3600},
                },
            )
            assert stats_res["ok"] is True
            st = stats_res["result"]
            assert st["heyasa_reachable"] is True
            assert st["total"] == 2
            assert st["by_status"] == {"failed": 1, "succeeded": 1}
            assert st["by_engine"] == {"dockuri": 1, "willpad": 1}

            sched_res = facade.uribus_call(
                ctx,
                {
                    "uri": "proc://uribus/heyasa/schedule",
                    "arguments": {"heyasa_url": base_url, "horizon_seconds": 3600},
                },
            )
            assert sched_res["ok"] is True
            sc = sched_res["result"]
            assert sc["heyasa_reachable"] is True
            assert sc["scheduled_count"] == 1
            assert sc["sprint_count"] == 1
            assert sc["systemd_timer_count"] == 1

            bad_url = facade.uribus_call(
                ctx,
                {
                    "uri": "proc://uribus/heyasa/receipts-stats",
                    "arguments": {"heyasa_url": "https://example.com:7080"},
                },
            )
            assert bad_url["ok"] is False

            conf = facade.uribus_call(ctx, {"uri": "proc://uribus/profile/conformance", "arguments": {}})
            assert conf["ok"] is True and conf["result"]["compliant"] is True
    finally:
        server.shutdown()
        server.server_close()
