"""Tests for cryptographic `tellmesh.grant-receipt/v1` verification, revocation, and REST/MCP enforcement."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path
import shutil
import subprocess
import threading
import urllib.error
import urllib.request

import pytest

from urtlog import (
    APPROVAL_RECEIPT_SCHEMA,
    AccessContext,
    AclRule,
    ApprovalReceipt,
    ApprovalReceiptRegistry,
    CapabilityGrant,
    JtiReplayStore,
    PermissionRequest,
    RegistryEntry,
    SecurityPolicy,
    ServicePermissionEngine,
    UnifiedRegistry,
    UrtLogStore,
    UrtMcpServer,
    UrtServiceFacade,
    UrnVault,
    assert_secret_free,
    build_rest_server,
    hash_command_payload,
    is_subactor_apply_grant_token,
    sign_approval_receipt,
    verify_receipt_signature,
    verify_subactor_apply_grant,
)
from urtlog.dsl import format_utc_us, parse_utc_us


def _ts_offset(delta_seconds: int) -> str:
    return format_utc_us(int((datetime.now(timezone.utc) + timedelta(seconds=delta_seconds)).timestamp() * 1_000_000))


def _make_receipt(
    *,
    receipt_id: str = "rcpt-001",
    issuer: str = "tellmesh.com",
    principal: str = "agent:antigravity",
    uri_pattern: str = "stepper://gantry/move*",
    effects: tuple[str, ...] = ("actuate", "write"),
    issued_at: str | None = None,
    expires_at: str | None = None,
    tenant: str = "default",
    subject_kind: str | None = None,
    grant_id: str | None = None,
    secret: str = "placeholder-tellmesh-hmac-secret",
) -> ApprovalReceipt:
    unsigned = ApprovalReceipt(
        receipt_id=receipt_id,
        issuer=issuer,
        principal=principal,
        uri_pattern=uri_pattern,
        effects=effects,
        issued_at=issued_at or _ts_offset(-60),
        expires_at=expires_at or _ts_offset(600),
        tenant=tenant,
        subject_kind=subject_kind,
        grant_id=grant_id,
    )
    return sign_approval_receipt(unsigned, secret)


def _http_post_json(url: str, payload: dict, *, headers: dict[str, str] | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def test_sign_verify_and_tamper_detection() -> None:
    secret = "placeholder-tellmesh-hmac-secret"
    trusted = {"tellmesh.com": secret}
    signed = _make_receipt(secret=secret)

    ok, code, _ = verify_receipt_signature(signed, trusted)
    assert ok and code == "allowed"

    # Round-trip compact token and JSON string forms
    parsed_token = ApprovalReceipt.parse(signed.encode_token())
    assert parsed_token == signed
    parsed_json = ApprovalReceipt.parse(json.dumps(signed.to_dict()))
    assert parsed_json == signed

    # Tampered scope or principal invalidates signature
    tampered = ApprovalReceipt.from_dict({**signed.to_dict(), "uri_pattern": "stepper://gantry/*"})
    ok2, code2, _ = verify_receipt_signature(tampered, trusted)
    assert not ok2
    assert code2 == "approval_receipt_invalid_signature"

    # Unknown issuer rejected
    ok3, code3, _ = verify_receipt_signature(signed, {"other.tellmesh.com": secret})
    assert not ok3
    assert code3 == "approval_receipt_unknown_issuer"


def test_registry_verify_expiry_scope_and_revocation(tmp_path) -> None:
    store = UrtLogStore(tmp_path / "store")
    try:
        now_box = [int(datetime.now(timezone.utc).timestamp() * 1_000_000)]
        verifier = ApprovalReceiptRegistry(
            {"tellmesh.com": "placeholder-tellmesh-hmac-secret"},
            store=store,
            clock=lambda: now_box[0],
        )
        signed = _make_receipt(
            receipt_id="rcpt-scope-1",
            principal="agent:worker",
            uri_pattern="stepper://gantry/*",
            effects=("actuate",),
            issued_at=format_utc_us(now_box[0] - 10_000_000),
            expires_at=format_utc_us(now_box[0] + 60_000_000),
            subject_kind="device",
            grant_id="grant-stepper",
        )
        registered = verifier.register_receipt(signed.encode_token(), actor="owner:tom")
        assert registered.receipt_id == "rcpt-scope-1"

        # Valid via token OR registered receipt_id
        for ref in (signed.encode_token(), "rcpt-scope-1"):
            res = verifier.verify_for_request(
                ref,
                principal="agent:worker",
                uri="stepper://gantry/move_xy",
                effect="actuate",
                subject_kind="device",
                grant_id="grant-stepper",
            )
            assert res.valid and res.reason_code == "allowed"

        # Mismatched principal / uri / effect / grant / subject_kind fail closed
        assert verifier.verify_for_request(
            signed.encode_token(), principal="agent:other", uri="stepper://gantry/move_xy", effect="actuate"
        ).reason_code == "approval_receipt_principal_mismatch"
        assert verifier.verify_for_request(
            signed.encode_token(), principal="agent:worker", uri="gpio://pin/7", effect="actuate"
        ).reason_code == "approval_receipt_scope_mismatch"
        assert verifier.verify_for_request(
            signed.encode_token(), principal="agent:worker", uri="stepper://gantry/move_xy", effect="deploy"
        ).reason_code == "approval_receipt_effect_mismatch"
        assert verifier.verify_for_request(
            signed.encode_token(), principal="agent:worker", uri="stepper://gantry/move_xy", effect="actuate", grant_id="other"
        ).reason_code == "approval_receipt_grant_mismatch"

        # Revocation blocks both receipt_id and raw token
        verifier.revoke("rcpt-scope-1", revoked_by="owner:tom", reason="incident-1")
        assert verifier.is_revoked("rcpt-scope-1")
        assert verifier.verify_for_request(
            signed.encode_token(), principal="agent:worker", uri="stepper://gantry/move_xy", effect="actuate"
        ).reason_code == "approval_receipt_revoked"
        assert verifier.verify_for_request(
            "rcpt-scope-1", principal="agent:worker", uri="stepper://gantry/move_xy", effect="actuate"
        ).reason_code == "approval_receipt_revoked"

        # Expiry blocks even an unrevoked receipt
        exp_receipt = _make_receipt(
            receipt_id="rcpt-exp-1",
            principal="agent:worker",
            uri_pattern="stepper://gantry/*",
            effects=("actuate",),
            issued_at=format_utc_us(now_box[0] - 10_000_000),
            expires_at=format_utc_us(now_box[0] + 5_000_000),
        )
        now_box[0] += 10_000_000
        assert verifier.verify_for_request(
            exp_receipt.encode_token(), principal="agent:worker", uri="stepper://gantry/move_xy", effect="actuate"
        ).reason_code == "approval_receipt_expired"
    finally:
        store.close()


def test_service_permission_engine_strict_mode_rejects_bare_approved() -> None:
    verifier = ApprovalReceiptRegistry({"tellmesh.com": "placeholder-tellmesh-hmac-secret"})
    policy = SecurityPolicy(
        rules=(AclRule(target="uri", pattern="*", allowed_roles=frozenset({"assistant"}), min_sensitivity="public"),)
    )
    grant = CapabilityGrant(
        grant_id="grant-actuator",
        subject_kind="device",
        uri_pattern="stepper://gantry/*",
        allowed_effects=frozenset({"read", "actuate"}),
        allowed_roles=frozenset({"assistant"}),
        approval="required",
    )
    engine = ServicePermissionEngine([grant], security_policy=policy, receipt_verifier=verifier)
    ctx = AccessContext(principal="agent:runner", roles=frozenset({"assistant"}), groups=frozenset(), max_sensitivity="internal")

    # Bare approved=True without signed receipt MUST fail closed
    bare = engine.evaluate(
        ctx,
        PermissionRequest(uri="stepper://gantry/move", subject_kind="device", effect="actuate", approved=True),
    )
    assert not bare.allowed
    assert bare.reason_code == "approval_receipt_required"
    assert bare.requires_approval

    # TellMesh envelope path also rejects bare approved=True
    env_bare = engine.evaluate_tellmesh_envelope(
        ctx,
        uri="stepper://gantry/move",
        side_effects=True,
        approval="required",
        subject_kind="device",
        context={"environment": "local", "approved": True},
    )
    assert not env_bare.allowed
    assert env_bare.reason_code == "approval_receipt_required"

    # Valid signed receipt passes cleanly
    signed = _make_receipt(principal="agent:runner", uri_pattern="stepper://gantry/*", effects=("actuate",))
    ok = engine.evaluate(
        ctx,
        PermissionRequest(
            uri="stepper://gantry/move",
            subject_kind="device",
            effect="actuate",
            approved=True,
            approval_receipt=signed.encode_token(),
        ),
    )
    assert ok.allowed
    assert ok.reason_code == "allowed"

    # Revoking denies subsequent evaluation
    verifier.revoke(signed.receipt_id, revoked_by="owner:tom", reason="paused")
    after_revoke = engine.evaluate(
        ctx,
        PermissionRequest(
            uri="stepper://gantry/move",
            subject_kind="device",
            effect="actuate",
            approval_receipt=signed.encode_token(),
        ),
    )
    assert not after_revoke.allowed
    assert after_revoke.reason_code == "approval_receipt_revoked"


def test_rest_and_mcp_approval_lifecycle_and_revocation_eviction(tmp_path) -> None:
    policy = SecurityPolicy(
        rules=(AclRule(target="uri", pattern="*", allowed_roles=frozenset({"assistant", "admin"}), min_sensitivity="public"),)
    )
    store = UrtLogStore(tmp_path / "store", policy=policy)
    vault = UrnVault(tmp_path / "vault", policy=policy)
    reg = UnifiedRegistry(tmp_path / "reg", policy=policy)
    server = None
    try:
        reg.upsert(
            RegistryEntry(
                entry_id="op-move",
                kind="uri",
                address="stepper://gantry/move",
                owner="tom",
                system="tellmesh",
                effects=("actuate",),
                sensitivity="internal",
            )
        )
        reg.upsert(
            RegistryEntry(
                entry_id="op-read",
                kind="uri",
                address="stepper://gantry/status",
                owner="tom",
                system="tellmesh",
                effects=("read",),
                sensitivity="public",
            )
        )
        grant = CapabilityGrant(
            grant_id="grant-gantry",
            subject_kind="device",
            uri_pattern="stepper://gantry/*",
            allowed_effects=frozenset({"read", "actuate"}),
            allowed_roles=frozenset({"assistant", "admin"}),
            approval="required",
        )
        verifier = ApprovalReceiptRegistry({"tellmesh.com": "placeholder-tellmesh-hmac-secret"}, store=store)
        engine = ServicePermissionEngine([grant], security_policy=policy, store=store, receipt_verifier=verifier)
        facade = UrtServiceFacade(store, vault, reg, permission_engine=engine, receipt_verifier=verifier)

        server = build_rest_server(facade, host="127.0.0.1", port=0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{port}"
        headers = {"X-URTLOG-Principal": "agent:antigravity", "X-URTLOG-Roles": "assistant"}

        # 1) Bare approved=True on compile endpoint returns 403
        st_bare, body_bare = _http_post_json(
            f"{base}/v1/delegation/mcp-registry",
            {"task_id": "task-1", "phase": "execute", "systems": ["tellmesh"], "approved": True},
            headers=headers,
        )
        assert st_bare == 403
        assert body_bare["code"] == "PermissionError"

        # 2) Forged receipt on register endpoint returns 403
        forged = _make_receipt(principal="agent:antigravity", uri_pattern="stepper://gantry/*", effects=("actuate",), secret="placeholder-wrong-secret-key")
        st_forged, _ = _http_post_json(
            f"{base}/v1/delegation/approvals/register",
            {"receipt": forged.to_dict()},
            headers=headers,
        )
        assert st_forged == 403

        # 3) Valid signed receipt registers & enables mutating operation compilation + authorization
        valid = _make_receipt(
            receipt_id="rcpt-rest-1",
            principal="agent:antigravity",
            uri_pattern="stepper://gantry/*",
            effects=("actuate",),
        )
        st_reg, reg_body = _http_post_json(
            f"{base}/v1/delegation/approvals/register",
            {"receipt": valid.to_dict()},
            headers=headers,
        )
        assert st_reg == 200
        assert reg_body["registered"] is True

        st_comp, comp_body = _http_post_json(
            f"{base}/v1/delegation/mcp-registry",
            {
                "task_id": "task-1",
                "phase": "execute",
                "systems": ["tellmesh"],
                "approved": True,
                "approval_receipt": reg_body["token"],
            },
            headers=headers,
        )
        assert st_comp == 200
        uris = {op["uri"] for op in comp_body["mcp_registry"]["operations"]}
        assert "stepper://gantry/move" in uris

        # Cross-principal revocation attempt must be denied (HTTP 403)
        st_cross_rev, _ = _http_post_json(
            f"{base}/v1/delegation/approvals/revoke",
            {"receipt_id": "rcpt-rest-1", "reason": "unauthorized"},
            headers={"X-URTLOG-Principal": "agent:other", "X-URTLOG-Roles": "assistant"},
        )
        assert st_cross_rev == 403

        # Compiling with a 20s receipt caps requested ttl_seconds=300 to <= 20s
        short_rcpt = _make_receipt(
            receipt_id="rcpt-short-ttl",
            principal="agent:antigravity",
            uri_pattern="stepper://gantry/*",
            effects=("actuate",),
            expires_at=_ts_offset(20),
        )
        st_short, short_body = _http_post_json(
            f"{base}/v1/delegation/mcp-registry",
            {
                "task_id": "task-short-ttl",
                "phase": "execute",
                "systems": ["tellmesh"],
                "ttl_seconds": 300,
                "approved": True,
                "approval_receipt": short_rcpt.encode_token(),
            },
            headers=headers,
        )
        assert st_short == 200
        assert parse_utc_us(short_body["mcp_registry"]["expiresAt"]) <= parse_utc_us(short_rcpt.expires_at)

        st_auth, auth_body = _http_post_json(
            f"{base}/v1/delegation/authorize",
            {
                "task_id": "task-1",
                "registry_digest": comp_body["registry_digest"],
                "operation_ref": "stepper://gantry/move",
                "arguments": {},
            },
            headers=headers,
        )
        assert st_auth == 200
        assert auth_body["allowed"] is True

        # 4) Revoke via MCP tool -> evicts cached task enforcer and blocks subsequent auth + recompile of mutating op
        mcp = UrtMcpServer(
            facade,
            AccessContext(principal="agent:antigravity", roles=frozenset({"assistant"}), groups=frozenset(), max_sensitivity="internal"),
        )
        rev_resp = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {"name": "urtlog_revoke_approval_receipt", "arguments": {"receipt_id": "rcpt-rest-1", "reason": "stop"}},
            }
        )
        rev_data = rev_resp["result"]["structuredContent"]
        assert rev_data["revoked"] is True
        assert rev_data["evicted_registries"] >= 1

        st_after, _ = _http_post_json(
            f"{base}/v1/delegation/authorize",
            {
                "task_id": "task-1",
                "registry_digest": comp_body["registry_digest"],
                "operation_ref": "stepper://gantry/move",
                "arguments": {},
            },
            headers=headers,
        )
        assert st_after == 403

        st_recomp, recomp_body = _http_post_json(
            f"{base}/v1/delegation/mcp-registry",
            {
                "task_id": "task-2",
                "phase": "execute",
                "systems": ["tellmesh"],
                "approved": True,
                "approval_receipt": reg_body["token"],
            },
            headers=headers,
        )
        assert st_recomp == 200
        re_ops = {op["uri"]: op for op in recomp_body["mcp_registry"]["operations"]}
        assert re_ops["stepper://gantry/move"]["available"] is False
        assert re_ops["stepper://gantry/move"]["unavailableReason"] == "approval_receipt_revoked"
        assert re_ops["stepper://gantry/status"]["available"] is True
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        reg.close()
        store.close()


def _make_subactor_hs256_token(claims: dict, secret: str) -> str:
    def _b64(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    signing_input = f"{_b64({'alg': 'HS256', 'typ': 'apply-grant'})}.{_b64(claims)}"
    sig = hmac.new(secret.encode("utf-8"), signing_input.encode("utf-8"), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{signing_input}.{sig_b64}"


def test_key_rotation_self_approval_payload_binding_and_file_replay(tmp_path) -> None:
    primary = "placeholder-tellmesh-key-v1"
    rotated = "placeholder-tellmesh-key-v2"
    replay_path = tmp_path / "jti-replay.json"
    replay = JtiReplayStore(replay_path)
    verifier = ApprovalReceiptRegistry({"tellmesh.com": primary}, replay_store=replay)

    # Rotate key: both v1 and v2 receipts must verify during overlap window
    rcpt_v1 = _make_receipt(receipt_id="rcpt-rot-1", principal="agent:runner", secret=primary)
    verifier.rotate_issuer_key("tellmesh.com", rotated)
    rcpt_v2 = _make_receipt(receipt_id="rcpt-rot-2", principal="agent:runner", secret=rotated)
    assert verifier.verify_for_request(
        rcpt_v1.encode_token(), principal="agent:runner", uri="stepper://gantry/move", effect="actuate"
    ).valid
    assert verifier.verify_for_request(
        rcpt_v2.encode_token(), principal="agent:runner", uri="stepper://gantry/move", effect="actuate"
    ).valid

    # SELF_APPROVAL rejected
    self_signed = sign_approval_receipt(
        ApprovalReceipt(
            receipt_id="rcpt-self-1",
            issuer="tellmesh.com",
            approved_by="agent:runner",
            principal="agent:runner",
            uri_pattern="stepper://gantry/*",
            effects=("actuate",),
            issued_at=_ts_offset(-10),
            expires_at=_ts_offset(300),
            risk_class="boundary",
        ),
        rotated,
    )
    res_self = verifier.verify_for_request(
        self_signed.encode_token(), principal="agent:runner", uri="stepper://gantry/move", effect="actuate"
    )
    assert not res_self.valid
    assert res_self.reason_code == "approval_self_approval_denied"

    # assert_secret_free + command_payload_sha256 binding
    with pytest.raises(ValueError, match="approval_secret_exposed"):
        assert_secret_free({"nested": {"api_key": "placeholder-exposed-value"}})
    payload_hash = hash_command_payload({"axis": "x", "steps": 40})
    bound_rcpt = sign_approval_receipt(
        ApprovalReceipt(
            receipt_id="rcpt-payload-1",
            issuer="tellmesh.com",
            approved_by="human:tom",
            principal="agent:runner",
            uri_pattern="stepper://gantry/*",
            effects=("actuate",),
            issued_at=_ts_offset(-10),
            expires_at=_ts_offset(300),
            risk_class="boundary",
            jti="jti-boundary-1",
            command_payload_sha256=payload_hash,
        ),
        rotated,
    )
    assert (
        verifier.verify_for_request(
            bound_rcpt.encode_token(),
            principal="agent:runner",
            uri="stepper://gantry/move",
            effect="actuate",
            payload={"axis": "x", "steps": 999},
        ).reason_code
        == "approval_receipt_payload_mismatch"
    )
    first_consume = verifier.verify_and_consume_for_request(
        bound_rcpt.encode_token(),
        principal="agent:runner",
        uri="stepper://gantry/move",
        effect="actuate",
        payload={"axis": "x", "steps": 40},
    )
    assert first_consume.valid

    # Reload replay store from disk -> replay remains blocked across restarts
    verifier_reloaded = ApprovalReceiptRegistry(
        {"tellmesh.com": (rotated, primary)},
        replay_store=JtiReplayStore(replay_path),
    )
    second_consume = verifier_reloaded.verify_and_consume_for_request(
        bound_rcpt.encode_token(),
        principal="agent:runner",
        uri="stepper://gantry/move",
        effect="actuate",
        payload={"axis": "x", "steps": 40},
    )
    assert not second_consume.valid
    assert second_consume.reason_code == "approval_receipt_replay"


def test_subactor_hs256_token_and_single_use_rest_authorize(tmp_path) -> None:
    subactor_primary = "placeholder-subactor-apply-secret"
    subactor_next = "placeholder-subactor-next-secret"
    claims = {
        "run_id": "run-1",
        "actor": "agent:antigravity",
        "intent_pack": "gantry-move@1",
        "plan_hash": "a" * 64,
        "artifact_sha256": "b" * 64,
        "target": "stepper://gantry/*",
        "expires_at": _ts_offset(300),
        "risk_class": "boundary",
        "jti": "jti-subactor-vec-1",
        "iat": _ts_offset(-5),
    }
    token = _make_subactor_hs256_token(claims, subactor_primary)
    assert is_subactor_apply_grant_token(token)
    ok, code, _, parsed = verify_subactor_apply_grant(token, (subactor_next, subactor_primary))
    assert ok and code == "allowed" and parsed is not None and parsed.effective_single_use

    # Live Node interop when local subactor apply-grant.mjs exists
    apply_grant_mjs = Path("/home/tom/github/subactor/runtime/src/apply-grant.mjs")
    node_bin = shutil.which("node")
    if apply_grant_mjs.exists() and node_bin:
        node_script = (
            f"import {{issueApplyGrant}} from {json.dumps(apply_grant_mjs.as_uri())};"
            "const res = issueApplyGrant({"
            "run_id: 'run-node-1', actor: 'agent:antigravity', intent_pack: 'gantry-move@1',"
            "plan_hash: 'c'.repeat(64), artifact_sha256: 'd'.repeat(64),"
            "target: 'stepper://gantry/*', risk_class: 'boundary', jti: 'jti-node-interop-1', ttl_seconds: 120"
            f"}}, {{env: {{APPLY_GRANT_HMAC_SECRET: {json.dumps(subactor_primary)}}}}});"
            "if (!res.ok) process.exit(2);"
            "console.log(res.grant);"
        )
        proc = subprocess.run([node_bin, "--input-type=module", "-e", node_script], capture_output=True, text=True, check=True)
        token = proc.stdout.strip()
        assert is_subactor_apply_grant_token(token)

    policy = SecurityPolicy(
        rules=(AclRule(target="uri", pattern="*", allowed_roles=frozenset({"assistant"}), min_sensitivity="public"),)
    )
    store = UrtLogStore(tmp_path / "store", policy=policy)
    vault = UrnVault(tmp_path / "vault", policy=policy)
    reg = UnifiedRegistry(tmp_path / "reg", policy=policy)
    server = None
    try:
        reg.upsert(
            RegistryEntry(
                entry_id="op-move",
                kind="uri",
                address="stepper://gantry/move",
                owner="tom",
                system="tellmesh",
                effects=("actuate",),
                sensitivity="internal",
            )
        )
        grant = CapabilityGrant(
            grant_id="grant-gantry",
            subject_kind="device",
            uri_pattern="stepper://gantry/*",
            allowed_effects=frozenset({"read", "actuate"}),
            allowed_roles=frozenset({"assistant"}),
            approval="required",
        )
        verifier = ApprovalReceiptRegistry(
            subactor_secrets=(subactor_next, subactor_primary),
            store=store,
            replay_store=JtiReplayStore(tmp_path / "replay.json"),
        )
        engine = ServicePermissionEngine([grant], security_policy=policy, store=store, receipt_verifier=verifier)
        facade = UrtServiceFacade(store, vault, reg, permission_engine=engine, receipt_verifier=verifier)
        server = build_rest_server(facade, host="127.0.0.1", port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        headers = {"X-URTLOG-Principal": "agent:antigravity", "X-URTLOG-Roles": "assistant"}

        st_comp, comp_body = _http_post_json(
            f"{base}/v1/delegation/mcp-registry",
            {"task_id": "task-sub", "phase": "execute", "systems": ["tellmesh"], "approved": True, "approval_receipt": token},
            headers=headers,
        )
        assert st_comp == 200

        # 1st authorize consumes single-use jti -> 200
        st1, auth1 = _http_post_json(
            f"{base}/v1/delegation/authorize",
            {"task_id": "task-sub", "registry_digest": comp_body["registry_digest"], "operation_ref": "stepper://gantry/move", "arguments": {}},
            headers=headers,
        )
        assert st1 == 200 and auth1["allowed"] is True

        # 2nd authorize replays jti -> fail closed 403 approval_receipt_replay
        st2, auth2 = _http_post_json(
            f"{base}/v1/delegation/authorize",
            {"task_id": "task-sub", "registry_digest": comp_body["registry_digest"], "operation_ref": "stepper://gantry/move", "arguments": {}},
            headers=headers,
        )
        assert st2 == 403
        assert "approval_receipt_replay" in auth2["error"]
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        reg.close()
        store.close()


def test_register_receipt_is_idempotent_for_identical_receipt_and_still_enforces_revocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = UrtLogStore(tmp_path / "store")
    try:
        now_box = [int(datetime.now(timezone.utc).timestamp() * 1_000_000)]
        verifier = ApprovalReceiptRegistry(
            {"tellmesh.com": "placeholder-tellmesh-hmac-secret"},
            store=store,
            clock=lambda: now_box[0],
        )
        signed = _make_receipt(
            receipt_id="rcpt-idemp-1",
            principal="agent:worker",
            uri_pattern="proc://heyasa/*",
            effects=("write",),
            issued_at=format_utc_us(now_box[0] - 10_000_000),
            expires_at=format_utc_us(now_box[0] + 60_000_000),
        )
        token = signed.encode_token()

        first = verifier.register_receipt(token, actor="heyasa-orchestrator")
        assert first.receipt_id == "rcpt-idemp-1"
        count_after_first = store.conn.execute(
            "SELECT COUNT(*) FROM events WHERE uri_raw = 'proc://urtlog/approval/register'"
        ).fetchone()[0]
        assert count_after_first == 1

        # Exact-match re-registration skips _save_state() and duplicate store event
        save_calls = [0]
        orig_save = verifier._save_state
        monkeypatch.setattr(verifier, "_save_state", lambda: (save_calls.__setitem__(0, save_calls[0] + 1), orig_save())[1])

        second = verifier.register_receipt(token, actor="heyasa-orchestrator")
        assert second.receipt_id == "rcpt-idemp-1"
        assert save_calls[0] == 0
        count_after_second = store.conn.execute(
            "SELECT COUNT(*) FROM events WHERE uri_raw = 'proc://urtlog/approval/register'"
        ).fetchone()[0]
        assert count_after_second == 1

        # Security checks still execute fail-closed after revocation or expiry
        verifier.revoke("rcpt-idemp-1", revoked_by="owner:tom", reason="test")
        with pytest.raises(PermissionError):
            verifier.register_receipt(token, actor="heyasa-orchestrator")
    finally:
        store.close()


def test_merge_effect_class_supports_tellmesh_pr_receipts_and_permission_checks(tmp_path: Path) -> None:
    from urtlog.tellmesh_decisions import infer_risk_class

    assert infer_risk_class("merge", "service") == "boundary"
    assert infer_risk_class("merge", "code_service") == "boundary"

    secret = "placeholder-tellmesh-hmac-secret"
    store = UrtLogStore(tmp_path / "store")
    try:
        verifier = ApprovalReceiptRegistry({"tellmesh-permissions": secret}, store=store)
        signed = _make_receipt(
            receipt_id="rcpt-merge-pr2",
            issuer="tellmesh-permissions",
            principal="ifuri-validator-agent[bot]",
            uri_pattern="pr://exef-pl/pay-exef-pl#2",
            effects=("merge",),
            subject_kind="code_service",
            grant_id="tellmesh-pr-req1",
            secret=secret,
        )
        token = signed.encode_token()
        engine = ServicePermissionEngine(
            grants=[
                CapabilityGrant(
                    grant_id="tellmesh-pr-req1",
                    subject_kind="code_service",
                    uri_pattern="pr://exef-pl/pay-exef-pl#2",
                    allowed_effects=frozenset({"merge"}),
                    allowed_principals=frozenset({"ifuri-validator-agent[bot]"}),
                    require_approval_for_mutating=True,
                    approval="required",
                )
            ],
            receipt_verifier=verifier,
        )
        ctx = AccessContext(principal="ifuri-validator-agent[bot]", roles=frozenset({"ops"}))
        # Fail-closed before the TellMesh receipt is registered or supplied.
        denied_no_receipt = engine.evaluate(
            ctx,
            PermissionRequest(
                uri="pr://exef-pl/pay-exef-pl#2",
                subject_kind="code_service",
                effect="merge",
            ),
        )
        assert denied_no_receipt.allowed is False

        registered = verifier.register_receipt(token, actor="ifuri-validator-agent[bot]")
        assert registered.effects == ("merge",)

        verified = verifier.verify_for_request(
            token,
            principal="ifuri-validator-agent[bot]",
            uri="pr://exef-pl/pay-exef-pl#2",
            effect="merge",
            subject_kind="code_service",
        )
        assert verified.valid is True

        # Mutating check also recognizes merge receipts, while wrong effect still fails.
        verified_mut = verifier.verify_for_request(
            token,
            principal="ifuri-validator-agent[bot]",
            uri="pr://exef-pl/pay-exef-pl#2",
            effect="mutating",
            subject_kind="code_service",
        )
        assert verified_mut.valid is True
        wrong_eff = verifier.verify_for_request(
            token,
            principal="ifuri-validator-agent[bot]",
            uri="pr://exef-pl/pay-exef-pl#2",
            effect="deploy",
            subject_kind="code_service",
        )
        assert wrong_eff.valid is False

        allowed_registered = engine.evaluate(
            ctx,
            PermissionRequest(
                uri="pr://exef-pl/pay-exef-pl#2",
                subject_kind="code_service",
                effect="merge",
            ),
        )
        assert allowed_registered.allowed is True
        assert allowed_registered.matched_grant == "receipt:rcpt-merge-pr2"

        allowed_explicit = engine.evaluate(
            ctx,
            PermissionRequest(
                uri="pr://exef-pl/pay-exef-pl#2",
                subject_kind="code_service",
                effect="merge",
                approval_receipt=token,
            ),
        )
        assert allowed_explicit.allowed is True
    finally:
        store.close()
