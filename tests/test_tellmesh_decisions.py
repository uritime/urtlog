"""Tests for TellMesh autonomy decision escalation and CapabilityGrant synchronization."""
from __future__ import annotations

from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from urtlog import AccessContext
from urtlog.service_permissions import CapabilityGrant, PermissionRequest, ServicePermissionEngine
from urtlog.store import UrtLogStore
from urtlog.tellmesh_decisions import (
    TellMeshDecisionClient,
    escalate_permission_denial,
    grants_from_approved_decisions,
    register_tellmesh_decision_handlers,
    validate_tellmesh_origin,
)
from urtlog.uribus import UriBus


class _StubTellMeshHub:
    def __init__(self) -> None:
        self.items: dict[str, dict[str, Any]] = {}
        self.last_auth: str | None = None
        self._seq = 0
        self._lock = threading.Lock()
        hub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                pass

            def _send(self, code: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                parsed = urlsplit(self.path)
                qs = parse_qs(parsed.query)
                hub.last_auth = self.headers.get("Authorization")
                action = (qs.get("action") or ["list"])[0]
                if action == "list":
                    status_f = (qs.get("status") or [None])[0]
                    with hub._lock:
                        items = [
                            dict(it) for it in hub.items.values()
                            if status_f in (None, "", "all") or it["status"] == status_f
                        ]
                    self._send(200, {"ok": True, "items": items})
                    return
                self._send(404, {"ok": False, "error": "not found"})

            def do_POST(self) -> None:
                parsed = urlsplit(self.path)
                qs = parse_qs(parsed.query)
                hub.last_auth = self.headers.get("Authorization")
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                action = (qs.get("action") or [body.get("action") or ""])[0]
                if action == "request":
                    with hub._lock:
                        hub._seq += 1
                        req_id = f"dec_{hub._seq:04d}"
                        item = {
                            "schema": "tellmesh.autonomy-decision/v1",
                            "request_id": req_id,
                            "idempotency_key": body.get("idempotency_key") or req_id,
                            "source": body.get("source") or "urtlog",
                            "uri": body["uri"],
                            "subject_kind": body.get("subject_kind", "service"),
                            "effect": body.get("effect", "write"),
                            "tenant": body.get("tenant", "default"),
                            "summary": body.get("summary", ""),
                            "status": "pending",
                            "grant_expires_at": None,
                            "approval_receipt": None,
                            "route_grant": None,
                        }
                        hub.items[req_id] = item
                    self._send(201, {"ok": True, "deduplicated": False, "item": item})
                    return
                self._send(400, {"ok": False, "error": "unknown action"})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.httpd.server_address
        self.origin = f"http://{host}:{port}"

    def approve(self, request_id: str, *, ttl_s: int = 3600, principal: str = "heyasa") -> None:
        now = int(time.time())
        with self._lock:
            it = self.items[request_id]
            it["status"] = "approved"
            it["approval_receipt"] = f"rcpt_tm_{request_id}_signed"
            it["grant_expires_at"] = now + ttl_s
            it["route_grant"] = {
                "grant_id": f"tellmesh-dec-{request_id}",
                "subject_kind": it["subject_kind"],
                "uri_pattern": it["uri"],
                "allowed_effects": ["read", it["effect"]],
                "allowed_principals": [principal],
                "allowed_roles": ["assistant", "ops", "admin", "node", "system"],
                "require_approval_for_mutating": False,
                "approval": "optional",
                "tenant": it["tenant"],
                "expires_at": "2099-01-01T00:00:00Z",
            }

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


def test_validate_tellmesh_origin_blocks_cleartext_non_loopback() -> None:
    assert validate_tellmesh_origin("https://tellmesh.com/") == "https://tellmesh.com"
    assert validate_tellmesh_origin("http://127.0.0.1:8080/") == "http://127.0.0.1:8080"
    assert validate_tellmesh_origin("http://localhost:8000") == "http://localhost:8000"
    with pytest.raises(ValueError):
        validate_tellmesh_origin("http://tellmesh.com")
    with pytest.raises(ValueError):
        validate_tellmesh_origin("ftp://tellmesh.com")


def test_grants_from_approved_decisions_filters_expired_and_unreceipted() -> None:
    now = 1_800_000_000.0
    valid_grant = {
        "grant_id": "tellmesh-dec-1",
        "subject_kind": "service",
        "uri_pattern": "proc://heyasa/deploy/cutover",
        "allowed_effects": ["read", "deploy"],
        "allowed_principals": ["heyasa"],
        "allowed_roles": ["assistant"],
        "require_approval_for_mutating": False,
        "approval": "optional",
        "tenant": "default",
        "expires_at": "2099-01-01T00:00:00Z",
    }
    items = [
        {"request_id": "d_valid", "status": "approved", "approval_receipt": "rcpt_tm_ok", "grant_expires_at": now + 600, "route_grant": valid_grant},
        {"request_id": "d_expired", "status": "approved", "approval_receipt": "rcpt_tm_old", "grant_expires_at": now - 5, "route_grant": valid_grant},
        {"request_id": "d_no_rcpt", "status": "approved", "approval_receipt": "", "grant_expires_at": now + 600, "route_grant": valid_grant},
        {"request_id": "d_pending", "status": "pending", "approval_receipt": None, "grant_expires_at": now + 600, "route_grant": valid_grant},
    ]
    grants, receipts = grants_from_approved_decisions(items, now_epoch=now)
    assert len(grants) == 1
    assert grants[0].grant_id == "tellmesh-dec-1"
    assert grants[0].effective_require_approval_for_mutating is False
    assert receipts == {"d_valid": "rcpt_tm_ok"}


def test_closed_loop_escalate_approve_and_sync_unblocks_permission_engine(tmp_path: Path) -> None:
    hub = _StubTellMeshHub()
    base_grant = CapabilityGrant(
        grant_id="base-cutover-requires-approval",
        subject_kind="service",
        uri_pattern="proc://heyasa/deploy/cutover",
        allowed_effects=frozenset({"read", "deploy"}),
        allowed_principals=frozenset({"heyasa"}),
        allowed_roles=frozenset({"assistant"}),
        require_approval_for_mutating=True,
        approval="required",
        tenant="default",
    )
    ctx = AccessContext(principal="heyasa", roles=frozenset({"assistant"}), max_sensitivity="internal")
    req = PermissionRequest(uri="proc://heyasa/deploy/cutover", subject_kind="service", effect="deploy", tenant="default")
    tok = "hsc_" + "unit_only"
    client = TellMeshDecisionClient(hub.origin, token=tok)

    try:
        with closing(UrtLogStore(tmp_path / "store")) as store:
            engine = ServicePermissionEngine([base_grant], store=store)
            bus = UriBus(store, node_id="test-bus")
            register_tellmesh_decision_handlers(bus, engine, client)

            # 1. Fail-closed before TellMesh approval
            denied = engine.evaluate(ctx, req)
            assert denied.allowed is False
            assert denied.reason_code == "approval_required"
            assert denied.requires_approval is True

            # 2. Escalate denial to TellMesh portal
            esc = escalate_permission_denial(
                denied, req, client, source="heyasa", repository="heyasa/heyasa", ticket="ticket-100", store=store, actor="heyasa"
            )
            assert esc is not None
            req_id = esc["item"]["request_id"]
            assert hub.last_auth == f"Bearer {tok}"

            # 3. Owner approves in TellMesh portal and UriBus syncs grants
            hub.approve(req_id, ttl_s=3600, principal="heyasa")
            sync_res = bus.call("proc://tellmesh/decisions/sync", {"tenant": "default"}, actor="heyasa", roles=("assistant",))
            assert sync_res["ok"] is True
            assert sync_res["result"]["active_grants"] == 1
            assert req_id in sync_res["result"]["receipts"]

            # 4. Same PermissionRequest is now authorized and audited
            allowed = engine.evaluate(ctx, req)
            assert allowed.allowed is True
            assert allowed.reason_code == "allowed"
            assert allowed.matched_grant == f"tellmesh-dec-{req_id}"
            assert allowed.audit_id
    finally:
        hub.close()
