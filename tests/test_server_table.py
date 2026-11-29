from __future__ import annotations

from dataclasses import replace
import json
import threading
import urllib.request

from urtlog.dsl import parse_dsl_line
from urtlog.registry import UnifiedRegistry
from urtlog.security import AccessContext, UrnVault
from urtlog.server import UrtMcpServer, UrtServiceFacade, build_rest_server
from urtlog.store import UrtLogStore


def _make_facade(tmp_path):
    store = UrtLogStore(tmp_path / "srv")
    reg = UnifiedRegistry(tmp_path / "srv", policy=store.policy)
    vault = UrnVault(tmp_path / "srv" / "vault", policy=store.policy)
    store.append(
        replace(
            parse_dsl_line(
                "LOG URT(at=2026-11-29T19:05:00Z) URI(proc://heyasa/api/check) "
                "URN_IN(urn:uritime:in:srv1) URN_OUT(urn:uritime:out:srv1) STATUS(succeeded)",
                source="heyasa",
            ),
            summary="rest and mcp first event",
        )
    )
    facade = UrtServiceFacade(store, vault, reg)
    return store, reg, facade


def test_rest_events_table_json_and_text_incremental(tmp_path):
    store, reg, facade = _make_facade(tmp_path)
    ctx = AccessContext(principal="heyasa", roles=frozenset({"assistant"}), groups=frozenset({"ops"}))
    srv = build_rest_server(facade, host="127.0.0.1", port=0, default_ctx=ctx)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/events/table?width=100&limit=5") as resp:
            assert resp.status == 200
            payload = json.loads(resp.read().decode("utf-8"))
        assert payload["schema"] == "uritime.urtlog.table/v1"
        assert payload["count"] == 1
        assert payload["width"] == 100
        assert payload["rows"][0]["addresses"]["uri"].startswith("proc://heyasa/api/check")
        assert payload["rows"][0]["values"]["value"] == "rest and mcp first event"
        last_seq = payload["last_seq"]

        store.append(
            replace(
                parse_dsl_line(
                    "PLAN URT(at=2026-11-29T19:06:00Z) URI(proc://heyasa/api/next) "
                    "URN_IN(urn:uritime:in:srv2) URN_OUT(urn:uritime:out:srv2) STATUS(planned)",
                    source="heyasa",
                ),
                summary="rest second event",
            )
        )

        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/v1/events/table?format=text&width=100&after_seq={last_seq}"
        ) as resp:
            assert resp.status == 200
            assert "text/plain" in resp.headers.get("Content-Type", "")
            assert int(resp.headers["X-Urtlog-Last-Seq"]) > last_seq
            text = resp.read().decode("utf-8")
        assert "rest second event" in text
        assert "rest and mcp first event" not in text
        for line in text.splitlines():
            assert len(line) == 100
    finally:
        srv.shutdown()
        srv.server_close()
        reg.close()
        store.close()


def test_mcp_exposes_and_runs_urtlog_table_and_query(tmp_path):
    store, reg, facade = _make_facade(tmp_path)
    ctx = AccessContext(principal="heyasa", roles=frozenset({"assistant"}), groups=frozenset({"ops"}))
    mcp = UrtMcpServer(facade, ctx)
    try:
        tools_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        tool_names = {tool["name"] for tool in tools_resp["result"]["tools"]}
        assert "urtlog_table" in tool_names
        assert "urtlog_query" in tool_names

        tbl_resp = mcp.handle_request({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "urtlog_table", "arguments": {"width": 100, "limit": 5}},
        })
        structured = tbl_resp["result"]["structuredContent"]
        assert structured["count"] == 1
        assert "A │ " in structured["table"]
        assert "V │ " in structured["table"]

        q_resp = mcp.handle_request({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "urtlog_query", "arguments": {"status": "succeeded", "limit": 5}},
        })
        q_data = q_resp["result"]["structuredContent"]
        assert q_data["count"] == 1
        assert q_data["events"][0]["summary"] == "rest and mcp first event"
    finally:
        reg.close()
        store.close()
