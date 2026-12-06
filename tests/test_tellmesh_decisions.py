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

from urtlog import AccessContext, ApprovalReceipt, ApprovalReceiptRegistry, sign_approval_receipt
from urtlog.dsl import format_utc_us
from urtlog.service_permissions import CapabilityGrant, PermissionRequest, ServicePermissionEngine
from urtlog.store import UrtLogStore
from urtlog.tellmesh_decisions import (
    _MAX_TELLMESH_RESPONSE_BYTES,
    TellMeshDecisionClient,
    TellMeshDecisionError,
    escalate_permission_denial,
    grants_from_approved_decisions,
    infer_risk_class,
    register_tellmesh_decision_handlers,
    validate_tellmesh_origin,
)
from urtlog.uribus import UriBus


class _StubTellMeshHub:
    def __init__(self, *, redact_list: bool = False) -> None:
        self.items: dict[str, dict[str, Any]] = {}
        self.redact_list = redact_list
        self.claim_errors: set[str] = set()
        self.claimed_ids: list[str] = []
        self.request_bodies: list[dict[str, Any]] = []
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
                        raw_items = [
                            dict(it) for it in hub.items.values()
                            if status_f in (None, "", "all") or it["status"] == status_f
                        ]
                        if hub.redact_list:
                            items = []
                            for it in raw_items:
                                row = {k: v for k, v in it.items() if k not in ("approval_receipt", "route_grant")}
                                row["grant_available"] = (
                                    it.get("status") == "approved" and bool(it.get("approval_receipt"))
                                )
                                items.append(row)
                        else:
                            items = raw_items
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
                if action == "claim":
                    req_id = str(body.get("request_id") or "").strip()
                    with hub._lock:
                        hub.claimed_ids.append(req_id)
                        if req_id in hub.claim_errors:
                            self._send(409, {"ok": False, "code": "grant_unavailable", "error": "claim failed"})
                            return
                        it = hub.items.get(req_id)
                        if it is None:
                            self._send(404, {"ok": False, "error": "not found"})
                            return
                        claimed = dict(it)
                    self._send(200, {"ok": True, "item": claimed})
                    return
                if action == "request":
                    hub.request_bodies.append(dict(body))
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
                            "risk_class": body.get("risk_class"),
                            "command_payload_sha256": body.get("command_payload_sha256"),
                            "payload": body.get("payload"),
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

    def approve(
        self,
        request_id: str,
        *,
        ttl_s: int = 3600,
        principal: str = "heyasa",
        approval_receipt: str | None = None,
        require_approval_for_mutating: bool = False,
        approval_mode: str = "optional",
    ) -> None:
        now = int(time.time())
        with self._lock:
            it = self.items[request_id]
            it["status"] = "approved"
            it["approval_receipt"] = approval_receipt or f"rcpt_tm_{request_id}_signed"
            it["grant_expires_at"] = now + ttl_s
            it["route_grant"] = {
                "grant_id": f"tellmesh-dec-{request_id}",
                "subject_kind": it["subject_kind"],
                "uri_pattern": it["uri"],
                "allowed_effects": ["read", it["effect"]],
                "allowed_principals": [principal],
                "allowed_roles": ["assistant", "ops", "admin", "node", "system"],
                "require_approval_for_mutating": require_approval_for_mutating,
                "approval": approval_mode,
                "tenant": it["tenant"],
                "expires_at": "2099-01-01T00:00:00Z",
            }

    def revoke(self, request_id: str, *, revoked_by: str = "owner:tom", reason: str = "manual_revoke") -> None:
        with self._lock:
            it = self.items[request_id]
            it["status"] = "revoked"
            it["revoked_by"] = revoked_by
            it["revoke_reason"] = reason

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


def _signed_token(
    *,
    receipt_id: str,
    principal: str,
    uri_pattern: str,
    effects: tuple[str, ...],
    secret: str,
    now: float,
    risk_class: str = "boundary",
    plan_hash: str | None = None,
) -> str:
    unsigned = ApprovalReceipt(
        receipt_id=receipt_id,
        issuer="tellmesh.com",
        approved_by="human:tom",
        principal=principal,
        uri_pattern=uri_pattern,
        effects=effects,
        issued_at=format_utc_us(int((now - 10) * 1_000_000)),
        expires_at=format_utc_us(int((now + 1200) * 1_000_000)),
        risk_class=risk_class,
        jti=receipt_id,
        plan_hash=plan_hash,
    )
    return sign_approval_receipt(unsigned, secret).encode_token()


def test_strict_verifier_rejects_unsigned_and_accepts_signed_receipts() -> None:
    now = time.time()
    secret = "placeholder-tellmesh-strict-secret"
    verifier = ApprovalReceiptRegistry({"tellmesh.com": secret})
    signed = _signed_token(
        receipt_id="rcpt-signed-1",
        principal="heyasa",
        uri_pattern="proc://heyasa/deploy/cutover",
        effects=("deploy",),
        secret=secret,
        now=now,
    )
    forged = _signed_token(
        receipt_id="rcpt-forged-1",
        principal="heyasa",
        uri_pattern="proc://heyasa/deploy/cutover",
        effects=("deploy",),
        secret="placeholder-wrong-forged-secret",
        now=now,
    )
    valid_grant = {
        "grant_id": "tellmesh-dec-signed",
        "subject_kind": "service",
        "uri_pattern": "proc://heyasa/deploy/cutover",
        "allowed_effects": ["read", "deploy"],
        "allowed_principals": ["heyasa"],
        "allowed_roles": ["assistant"],
        "require_approval_for_mutating": True,
        "approval": "required",
        "tenant": "default",
        "expires_at": "2099-01-01T00:00:00Z",
    }
    items = [
        {"request_id": "d_legacy", "status": "approved", "effect": "deploy", "approval_receipt": "rcpt_tm_legacy", "grant_expires_at": now + 600, "route_grant": valid_grant},
        {"request_id": "d_forged", "status": "approved", "effect": "deploy", "approval_receipt": forged, "grant_expires_at": now + 600, "route_grant": valid_grant},
        {"request_id": "d_signed", "status": "approved", "effect": "deploy", "approval_receipt": signed, "grant_expires_at": now + 600, "route_grant": valid_grant},
    ]
    grants, receipts = grants_from_approved_decisions(items, now_epoch=now, receipt_verifier=verifier)
    assert len(grants) == 1
    assert receipts == {"d_signed": signed}


@pytest.mark.parametrize("with_verifier", [False, True])
@pytest.mark.parametrize("scope_source", ["decision", "route", "receipt"])
def test_plan_bound_approval_cannot_become_ambient_grant(
    with_verifier: bool, scope_source: str,
) -> None:
    now = time.time()
    issuer_key = "isolated-tellmesh-issuer-fixture"
    verifier = ApprovalReceiptRegistry({"tellmesh.com": issuer_key}) if with_verifier else None
    plan_digest = "a" * 64
    uri = "proc://heyasa/deploy/cutover"
    signed = _signed_token(
        receipt_id="rcpt-plan-scope",
        principal="heyasa",
        uri_pattern=uri,
        effects=("deploy",),
        secret=issuer_key,
        now=now,
        plan_hash=plan_digest if scope_source == "receipt" else None,
    )
    route = {
        "grant_id": "tellmesh-plan-scope",
        "subject_kind": "service",
        "uri_pattern": uri,
        "allowed_effects": ["deploy"],
        "allowed_principals": ["heyasa"],
        "require_approval_for_mutating": False,
        "tenant": "default",
        "expires_at": "2099-01-01T00:00:00Z",
    }
    decision = {
        "request_id": "dec-plan-scope",
        "status": "approved",
        "effect": "deploy",
        "approval_receipt": signed,
        "grant_expires_at": now + 600,
        "route_grant": route,
    }
    if scope_source == "decision":
        decision["plan_hash"] = plan_digest
    elif scope_source == "route":
        route["plan_hash"] = plan_digest

    assert grants_from_approved_decisions(
        [decision], now_epoch=now, receipt_verifier=verifier, register_receipts=True,
    ) == ((), {})


def test_strict_closed_loop_escalation_redaction_and_revocation_sync(tmp_path: Path) -> None:
    hub = _StubTellMeshHub()
    secret = "placeholder-tellmesh-loop-secret"
    verifier = ApprovalReceiptRegistry({"tellmesh.com": secret})
    base_grant = CapabilityGrant(
        grant_id="base-cutover-strict",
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
    req = PermissionRequest(
        uri="proc://heyasa/deploy/cutover",
        subject_kind="service",
        effect="deploy",
        tenant="default",
        payload={"release": "v2", "api_key": "placeholder-secret-value-never-send"},
    )
    revoked_callbacks: list[str] = []
    client = TellMeshDecisionClient(hub.origin, token="placeholder-client-bearer-token")

    try:
        with closing(UrtLogStore(tmp_path / "store")) as store:
            verifier.store = store
            engine = ServicePermissionEngine([base_grant], store=store, receipt_verifier=verifier)
            bus = UriBus(store, node_id="test-bus")
            register_tellmesh_decision_handlers(
                bus,
                engine,
                client,
                receipt_verifier=verifier,
                on_revoke=revoked_callbacks.append,
            )

            assert infer_risk_class("read", "service") == "read_only"
            assert infer_risk_class("write", "service") == "reversible"
            assert infer_risk_class("deploy", "service") == "boundary"

            denied = engine.evaluate(ctx, req)
            assert not denied.allowed and denied.requires_approval

            esc = escalate_permission_denial(
                denied, req, client, source="heyasa", repository="heyasa/heyasa", ticket="ticket-105", store=store, actor="heyasa"
            )
            assert esc is not None
            item = esc["item"]
            assert item["risk_class"] == "boundary"
            assert isinstance(item["command_payload_sha256"], str) and len(item["command_payload_sha256"]) == 64
            assert "api_key" not in item["payload"]
            assert item["payload"]["api_key_redacted"] == "[REDACTED]"

            req_id = item["request_id"]
            token = _signed_token(
                receipt_id="rcpt-sync-1",
                principal="heyasa",
                uri_pattern="proc://heyasa/deploy/cutover",
                effects=("deploy",),
                secret=secret,
                now=time.time(),
            )
            hub.approve(
                req_id,
                ttl_s=3600,
                principal="heyasa",
                approval_receipt=token,
                require_approval_for_mutating=True,
                approval_mode="required",
            )
            sync1 = bus.call("proc://tellmesh/decisions/sync", {"tenant": "default"}, actor="heyasa", roles=("assistant",))
            assert sync1["result"]["strict_receipt_verification"] is True
            assert sync1["result"]["active_grants"] == 1
            assert verifier.get_receipt("rcpt-sync-1") is not None

            # Evaluate with signed receipt -> allowed
            allowed = engine.evaluate(
                ctx,
                PermissionRequest(
                    uri="proc://heyasa/deploy/cutover",
                    subject_kind="service",
                    effect="deploy",
                    tenant="default",
                    approval_receipt=token,
                ),
            )
            assert allowed.allowed is True

            # Owner revokes decision on TellMesh -> sync propagates revocation and blocks subsequent call
            hub.revoke(req_id, revoked_by="owner:tom", reason="abort-deploy")
            sync2 = bus.call("proc://tellmesh/decisions/sync", {"tenant": "default"}, actor="heyasa", roles=("assistant",))
            assert sync2["result"]["revoked_count"] == 1
            assert sync2["result"]["revoked_receipts"] == ["rcpt-sync-1"]
            assert sync2["result"]["active_grants"] == 0
            assert revoked_callbacks == ["rcpt-sync-1"]
            assert verifier.is_revoked("rcpt-sync-1") is True

            blocked = engine.evaluate(
                ctx,
                PermissionRequest(
                    uri="proc://heyasa/deploy/cutover",
                    subject_kind="service",
                    effect="deploy",
                    tenant="default",
                    approval_receipt=token,
                ),
            )
            assert blocked.allowed is False
            assert blocked.reason_code == "approval_receipt_revoked"
    finally:
        hub.close()


def test_tellmesh_decision_client_loopback_proxy_bypass_redirect_block_and_size_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mode = {"kind": "ok"}

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if mode["kind"] == "redirect":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9999/login/permissions-api.php")
                self.end_headers()
                return
            if mode["kind"] == "oversized":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"items":[],"pad":"' + (b"x" * (_MAX_TELLMESH_RESPONSE_BYTES + 32)) + b'"}')
                return
            body = json.dumps({"ok": True, "items": []}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _fmt: str, *args: object) -> None:
            return None

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
        client = TellMeshDecisionClient(f"http://127.0.0.1:{srv.server_port}", token="t", timeout_seconds=3.0)
        assert client.list_decisions() == []

        mode["kind"] = "redirect"
        with pytest.raises(TellMeshDecisionError) as redir_exc:
            client.list_decisions()
        assert redir_exc.value.status_http == 302

        mode["kind"] = "oversized"
        with pytest.raises(TellMeshDecisionError) as size_exc:
            client.list_decisions()
        assert size_exc.value.code == "TELLMESH_RESPONSE_TOO_LARGE"
        assert size_exc.value.status_http == 502
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)


def test_decisions_sync_claims_grant_available_and_normalizes_verified_signed_grant(
    tmp_path: Path,
) -> None:
    hub = _StubTellMeshHub(redact_list=True)
    secret = "placeholder-tellmesh-claim-secret"
    verifier = ApprovalReceiptRegistry({"tellmesh.com": secret})
    client = TellMeshDecisionClient(hub.origin, token="placeholder-client-bearer-token")
    ctx = AccessContext(principal="heyasa", roles=frozenset({"assistant"}), max_sensitivity="internal")
    req = PermissionRequest(
        uri="proc://uribus/plan/uribus-plan-ab26648d",
        subject_kind="service",
        effect="write",
        tenant="default",
    )
    try:
        with closing(UrtLogStore(tmp_path / "store")) as store:
            verifier.store = store
            engine = ServicePermissionEngine([], store=store, receipt_verifier=verifier)
            bus = UriBus(store, node_id="test-bus")
            register_tellmesh_decision_handlers(bus, engine, client, receipt_verifier=verifier)

            created = client.request_decision(
                uri=req.uri,
                summary="Approve plan resume for 7 days",
                subject_kind="service",
                effect="write",
                risk_tier="medium",
                risk_class="reversible",
                source="heyasa",
            )
            req_id = created["item"]["request_id"]
            token = _signed_token(
                receipt_id="rcpt-claim-1",
                principal="heyasa",
                uri_pattern=req.uri,
                effects=("write",),
                secret=secret,
                now=time.time(),
                risk_class="reversible",
            )
            hub.approve(
                req_id,
                ttl_s=604800,
                principal="heyasa",
                approval_receipt=token,
                require_approval_for_mutating=False,
                approval_mode="verified_signed_grant",
            )
            sync = bus.call("proc://tellmesh/decisions/sync", {"tenant": "default"}, actor="heyasa", roles=("assistant",))
            assert sync["result"]["ok"] is True
            assert sync["result"]["strict_receipt_verification"] is True
            assert sync["result"]["active_grants"] == 1
            assert hub.claimed_ids == [req_id]
            assert len(engine.grants) == 1
            assert engine.grants[0].approval == "optional"
            decision = engine.evaluate(ctx, req)
            assert decision.allowed is True
    finally:
        hub.close()


def test_verified_signed_grant_rejected_without_verifier_or_with_forged_receipt() -> None:
    now = time.time()
    secret = "placeholder-tellmesh-strict-secret"
    verifier = ApprovalReceiptRegistry({"tellmesh.com": secret})
    forged = _signed_token(
        receipt_id="rcpt-forged-vsg",
        principal="heyasa",
        uri_pattern="proc://uribus/plan/test-plan",
        effects=("write",),
        secret="placeholder-wrong-forged-secret",
        now=now,
        risk_class="reversible",
    )
    route = {
        "grant_id": "tellmesh-dec-vsg",
        "subject_kind": "service",
        "uri_pattern": "proc://uribus/plan/test-plan",
        "allowed_effects": ["read", "write"],
        "allowed_principals": ["heyasa"],
        "require_approval_for_mutating": False,
        "approval": "verified_signed_grant",
        "tenant": "default",
        "expires_at": "2099-01-01T00:00:00Z",
    }
    valid_token = _signed_token(
        receipt_id="rcpt-valid-vsg",
        principal="heyasa",
        uri_pattern="proc://uribus/plan/test-plan",
        effects=("write",),
        secret=secret,
        now=now,
        risk_class="reversible",
    )
    assert grants_from_approved_decisions(
        [{
            "request_id": "dec_no_verifier",
            "status": "approved",
            "effect": "write",
            "approval_receipt": valid_token,
            "grant_expires_at": now + 600,
            "route_grant": route,
        }],
        now_epoch=now,
        receipt_verifier=None,
    ) == ((), {})
    assert grants_from_approved_decisions(
        [{
            "request_id": "dec_forged",
            "status": "approved",
            "effect": "write",
            "approval_receipt": forged,
            "grant_expires_at": now + 600,
            "route_grant": route,
        }],
        now_epoch=now,
        receipt_verifier=verifier,
    ) == ((), {})


def test_decisions_sync_skips_failed_claim_without_aborting_sibling_grants(tmp_path: Path) -> None:
    hub = _StubTellMeshHub(redact_list=True)
    secret = "placeholder-tellmesh-sibling-secret"
    verifier = ApprovalReceiptRegistry({"tellmesh.com": secret})
    client = TellMeshDecisionClient(hub.origin, token="placeholder-client-bearer-token")
    try:
        with closing(UrtLogStore(tmp_path / "store")) as store:
            verifier.store = store
            engine = ServicePermissionEngine([], store=store, receipt_verifier=verifier)
            bus = UriBus(store, node_id="test-bus")
            register_tellmesh_decision_handlers(bus, engine, client, receipt_verifier=verifier)

            bad = client.request_decision(
                uri="proc://uribus/plan/bad", summary="Bad claim", effect="write", risk_class="reversible"
            )["item"]["request_id"]
            good = client.request_decision(
                uri="proc://uribus/plan/good", summary="Good claim", effect="write", risk_class="reversible"
            )["item"]["request_id"]
            hub.approve(
                bad,
                ttl_s=3600,
                principal="heyasa",
                approval_receipt=_signed_token(
                    receipt_id="rcpt-bad", principal="heyasa", uri_pattern="proc://uribus/plan/bad",
                    effects=("write",), secret=secret, now=time.time(), risk_class="reversible",
                ),
                approval_mode="verified_signed_grant",
            )
            hub.claim_errors.add(bad)
            hub.approve(
                good,
                ttl_s=604800,
                principal="heyasa",
                approval_receipt=_signed_token(
                    receipt_id="rcpt-good", principal="heyasa", uri_pattern="proc://uribus/plan/good",
                    effects=("write",), secret=secret, now=time.time(), risk_class="reversible",
                ),
                approval_mode="verified_signed_grant",
            )
            sync = bus.call("proc://tellmesh/decisions/sync", {"tenant": "default"}, actor="heyasa", roles=("assistant",))
            assert sync["result"]["ok"] is True
            assert sync["result"]["active_grants"] == 1
            assert good in sync["result"]["receipts"]
            assert bad not in sync["result"]["receipts"]
    finally:
        hub.close()


def test_uribus_decision_request_omits_requested_by_unless_given(tmp_path: Path) -> None:
    """TellMesh rejects requested_by unless it equals its token's subject, so the UriBus caller is not sent."""
    hub = _StubTellMeshHub()
    client = TellMeshDecisionClient(hub.origin, token="placeholder-client-bearer-token")
    try:
        with closing(UrtLogStore(tmp_path / "store")) as store:
            engine = ServicePermissionEngine([], store=store)
            bus = UriBus(store, node_id="test-bus")
            register_tellmesh_decision_handlers(bus, engine, client)
            args = {"uri": "proc://willapx/faktury/import/execute", "summary": "Move receipts", "source": "willapx-faktury"}
            first = bus.call("proc://tellmesh/decisions/request", dict(args), actor="willapx:faktury", roles=("assistant",))
            assert first["ok"] is True
            assert "requested_by" not in hub.request_bodies[-1]
            named = bus.call(
                "proc://tellmesh/decisions/request", {**args, "summary": "Named", "requested_by": "svc"},
                actor="willapx:faktury", roles=("assistant",),
            )
            assert named["ok"] is True
            assert hub.request_bodies[-1]["requested_by"] == "svc"
    finally:
        hub.close()
