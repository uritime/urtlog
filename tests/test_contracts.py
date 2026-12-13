"""Tests for UriBus CONTRACT mandate normalization, SQLite projection, retention pinning, receipt binding, and 8-point evaluation."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import pytest

from urtlog import (
    AccessContext,
    ApprovalReceipt,
    ApprovalReceiptRegistry,
    CONTRACT_MANDATE_SCHEMA,
    CONTRACT_URIBUS_HANDLERS,
    DataRef,
    OperationUri,
    RegistryEntry,
    ServicePermissionEngine,
    UnifiedRegistry,
    UrtEventRecord,
    UrtLogStore,
    UrtServiceFacade,
    UrtTime,
    UrnVault,
    compute_mandate_digest,
    evaluate_contract_step,
    normalize_contract_mandate,
    sign_approval_receipt,
    validate_subdelegation_attenuation,
)
from urtlog.contracts import CONTRACT_AUDIT_GRACE_US, backfill_contracts, get_contract_state, pinned_contract_event_ids
from urtlog.dsl import format_utc_us, parse_utc_us


def _hmac_material() -> str:
    return "urtlog-test-hmac-" + "contract-alpha"


def _sample_mandate(
    *,
    contract_id: str = "ctr_20261213_demo",
    effective: str = "2026-12-13T10:00:00Z",
    expires: str = "2026-12-14T10:00:00Z",
    grantees: tuple[str, ...] = ("executor:cotutorial", "agent:heyasa"),
    allowed_uris: tuple[str, ...] = ("proc://heyasa/status", "proc://device/twinerd-vm/docker/*"),
    forbidden_uris: tuple[str, ...] = ("proc://device/twinerd-vm/docker/rm*",),
    allowed_effects: tuple[str, ...] = ("read", "exec"),
    allowed_placements: tuple[str, ...] = ("local", "lan"),
    cred_refs: tuple[str, ...] = ("urn:lockerless:entry:twinerd-demo:api_key",),
    max_risk_class: str = "reversible",
    max_calls: int = 5,
    max_mutations: int = 2,
    rate_limit_per_min: int = 4,
    allow_subdelegation: bool = True,
    max_delegation_depth: int = 2,
    on_out_of_scope: str = "awaiting_human",
) -> dict[str, object]:
    return {
        "schema": CONTRACT_MANDATE_SCHEMA,
        "contract_id": contract_id,
        "scope_uri": "scope://personauth/tom/twinerd",
        "grantor": {
            "principal": "human:pa:" + ("a" * 64),
            "issuer": "https://personauth.com",
            "auth_strength": ["personauth_oidc", "lockerless_hwkey_p256"],
        },
        "grantees": list(grantees),
        "time_window": {"effective": effective, "expires": expires, "max_step_ttl_s": 300},
        "resources": {
            "allowed_uri_patterns": list(allowed_uris),
            "forbidden_uri_patterns": list(forbidden_uris),
            "allowed_effects": list(allowed_effects),
            "allowed_placements": list(allowed_placements),
        },
        "credentials": {
            "allowed_credential_refs": list(cred_refs),
            "require_operation_lease": True,
            "lease_ttl_s": 120,
        },
        "rules": {
            "max_risk_class": max_risk_class,
            "max_calls": max_calls,
            "max_mutations": max_mutations,
            "rate_limit_per_min": rate_limit_per_min,
            "max_delegation_depth": max_delegation_depth,
            "allow_subdelegation": allow_subdelegation,
            "require_plan_log_pair": True,
            "on_out_of_scope": on_out_of_scope,
        },
    }


def _contract_record(
    *,
    event_id: str,
    status: str,
    at_us: int,
    mandate: dict[str, object] | None = None,
    contract_id: str | None = None,
    digest: str | None = None,
    supersedes: str | None = None,
    receipt_id: str | None = None,
    effective: str = "2026-12-13T10:00:00Z",
    expires: str = "2026-12-14T10:00:00Z",
) -> UrtEventRecord:
    cid = contract_id or str((mandate or {})["contract_id"])
    cdig = digest or compute_mandate_digest(mandate or {})
    meta_contract: dict[str, object] = {
        "id": cid,
        "digest": cdig,
        "parties": ["human:pa:" + ("a" * 64), "executor:cotutorial"],
        "terms": [f"urn:uritime:mandate:{cid}", "scope://personauth/tom/twinerd"],
        "effective": effective,
        "expires": expires,
    }
    if supersedes:
        meta_contract["supersedes"] = supersedes
    meta: dict[str, object] = {"contract": meta_contract, "grantor": "human:pa:" + ("a" * 64)}
    if mandate is not None:
        meta["mandate"] = mandate
    if receipt_id:
        meta["receipt_id"] = receipt_id
    return UrtEventRecord(
        event_id=event_id,
        kind="contract",
        source="contracts",
        urt=UrtTime(at_us=at_us, start_us=parse_utc_us(effective), end_us=parse_utc_us(expires)),
        uri=OperationUri.parse(f"proc://uribus/contracts/{'ratify' if status == 'active' else 'propose'}"),
        status=status,
        log_type="contract",
        actor="human:pa:" + ("a" * 64),
        owner_principal="human:pa:" + ("a" * 64),
        summary=f"Contract {cid} ({status})",
        metadata=meta,
    )


def _signed_contract_receipt(
    *,
    contract_id: str,
    contract_digest: str,
    principal: str = "executor:cotutorial",
    uri_pattern: str = "proc://device/twinerd-vm/docker/*",
    effects: tuple[str, ...] = ("read", "exec"),
    scope_uri: str = "scope://personauth/tom/twinerd",
    receipt_id: str = "rcpt_tm_contract_001",
) -> ApprovalReceipt:
    return sign_approval_receipt(
        ApprovalReceipt(
            receipt_id=receipt_id,
            issuer="tellmesh-permissions",
            principal=principal,
            uri_pattern=uri_pattern,
            effects=effects,
            issued_at="2026-12-13T10:00:00Z",
            expires_at="2026-12-14T10:00:00Z",
            tenant="default",
            approved_by="human:pa:" + ("a" * 64),
            contract_id=contract_id,
            contract_digest=contract_digest,
            scope_uri=scope_uri,
            max_calls=5,
        ),
        _hmac_material(),
    )


def test_mandate_normalization_digest_stability_and_fail_closed_validation() -> None:
    m1 = _sample_mandate()
    m2 = dict(reversed(list(m1.items())))
    assert compute_mandate_digest(m1) == compute_mandate_digest(m2)
    assert compute_mandate_digest(m1).startswith("sha256:")

    with pytest.raises(ValueError, match="wildcard"):
        normalize_contract_mandate(_sample_mandate(allowed_uris=("*",)))
    with pytest.raises(ValueError, match="wildcards"):
        normalize_contract_mandate(_sample_mandate(cred_refs=("urn:lockerless:entry:*",)))
    with pytest.raises(ValueError, match="expires must follow effective"):
        normalize_contract_mandate(_sample_mandate(effective="2026-12-14T10:00:00Z", expires="2026-12-13T10:00:00Z"))

    secret_mandate = _sample_mandate()
    secret_field = "api_" + "key"
    secret_mandate["grantor"] = {
        "principal": "human:pa:" + ("a" * 64),
        "issuer": "https://personauth.com",
        secret_field: "dummy-" + "value",
    }
    with pytest.raises(ValueError, match="secret"):
        normalize_contract_mandate(secret_mandate)


def test_approval_receipt_contract_and_scope_binding() -> None:
    mandate = _sample_mandate()
    digest = compute_mandate_digest(mandate)
    reg = ApprovalReceiptRegistry({"tellmesh-permissions": _hmac_material()})
    rcpt = _signed_contract_receipt(contract_id="ctr_20261213_demo", contract_digest=digest)
    now_us = parse_utc_us("2026-12-13T12:00:00Z")

    ok = reg.verify_for_request(
        rcpt.encode_token(),
        principal="executor:cotutorial",
        uri="proc://device/twinerd-vm/docker/ps",
        effect="exec",
        contract_id="ctr_20261213_demo",
        contract_digest=digest,
        scope_uri="scope://personauth/tom/twinerd",
        now_us=now_us,
    )
    assert ok.valid is True

    bad_cid = reg.verify_for_request(
        rcpt.encode_token(),
        principal="executor:cotutorial",
        uri="proc://device/twinerd-vm/docker/ps",
        effect="exec",
        contract_id="ctr_other",
        contract_digest=digest,
        now_us=now_us,
    )
    assert bad_cid.valid is False and bad_cid.reason_code == "approval_receipt_contract_mismatch"

    bad_dig = reg.verify_for_request(
        rcpt.encode_token(),
        principal="executor:cotutorial",
        uri="proc://device/twinerd-vm/docker/ps",
        effect="exec",
        contract_id="ctr_20261213_demo",
        contract_digest="sha256:" + ("b" * 64),
        now_us=now_us,
    )
    assert bad_dig.valid is False and bad_dig.reason_code == "approval_receipt_contract_digest_mismatch"

    bad_scope = reg.verify_for_request(
        rcpt.encode_token(),
        principal="executor:cotutorial",
        uri="proc://device/twinerd-vm/docker/ps",
        effect="exec",
        contract_id="ctr_20261213_demo",
        contract_digest=digest,
        scope_uri="scope://personauth/tom/other",
        now_us=now_us,
    )
    assert bad_scope.valid is False and bad_scope.reason_code == "approval_receipt_scope_uri_mismatch"


def test_projection_supersedes_backfill_and_retention_pinning(tmp_path: Path) -> None:
    m1 = _sample_mandate(contract_id="ctr_v1")
    m2 = _sample_mandate(contract_id="ctr_v2")
    t0 = parse_utc_us("2026-12-13T10:00:00Z")
    with closing(UrtLogStore(tmp_path / "store")) as store:
        store.append(_contract_record(event_id="ev-c1-prop", status="proposed", at_us=t0, mandate=m1))
        store.append(_contract_record(event_id="ev-c1-act", status="active", at_us=t0 + 10, mandate=m1, receipt_id="r1"))
        st1 = get_contract_state(store.conn, "ctr_v1")
        assert st1 is not None and st1["status"] == "active"

        # Supersede ctr_v1 with ctr_v2
        store.append(
            _contract_record(
                event_id="ev-c2-act",
                status="active",
                at_us=t0 + 20,
                mandate=m2,
                supersedes="ctr_v1",
                receipt_id="r2",
            )
        )
        assert get_contract_state(store.conn, "ctr_v1")["status"] == "superseded"
        assert get_contract_state(store.conn, "ctr_v2")["status"] == "active"

        # Append 20 noisy log events and aggressively compact with max_events=2 & even max_events=0
        for i in range(20):
            store.append(
                UrtEventRecord(
                    event_id=f"noise-{i}",
                    kind="log",
                    source="noisy",
                    urt=UrtTime(at_us=t0 + 100 + i),
                    uri=OperationUri.parse("proc://noisy/tick"),
                )
            )
        report = store.compact(keep_days=0.5, max_events=2, now_us=t0 + 1_000_000, vacuum=True)
        assert report["events_after"] >= 3
        ids_left = {r[0] for r in store.conn.execute("SELECT event_id FROM events").fetchall()}
        assert {"ev-c1-act", "ev-c2-act"} <= ids_left
        # Even max_events=0 must keep pinned active / grace contracts
        report_zero = store.compact(max_events=0, now_us=t0 + 1_000_000, vacuum=False)
        assert report_zero["events_after"] >= 2

        # After 3-day audit grace + expiry passes, old contract events are no longer pinned and expire past keep_days
        past_grace = parse_utc_us("2026-12-14T10:00:00Z") + CONTRACT_AUDIT_GRACE_US + 10
        assert not pinned_contract_event_ids(store.conn, now_us=past_grace)
        report_after = store.compact(keep_days=0.5, max_events=1, now_us=past_grace, vacuum=True)
        assert report_after["events_after"] == 0

        # Backfill reconstruction check
        store.conn.execute("DELETE FROM contracts_state")
        store.conn.commit()
        store.append(_contract_record(event_id="ev-c3-act", status="active", at_us=t0 + 50, mandate=_sample_mandate(contract_id="ctr_v3")))
        store.conn.execute("DELETE FROM contracts_state")
        assert backfill_contracts(store.conn) >= 1
        assert get_contract_state(store.conn, "ctr_v3")["status"] == "active"


def test_eight_point_gate_and_subdelegation_attenuation(tmp_path: Path) -> None:
    mandate = _sample_mandate(max_calls=3, max_mutations=1, rate_limit_per_min=3)
    digest = compute_mandate_digest(mandate)
    t_eff = parse_utc_us("2026-12-13T10:00:00Z")
    t_now = parse_utc_us("2026-12-13T12:00:00Z")
    reg = ApprovalReceiptRegistry({"tellmesh-permissions": _hmac_material()})
    rcpt = _signed_contract_receipt(contract_id=mandate["contract_id"], contract_digest=digest)

    with closing(UrtLogStore(tmp_path / "store")) as store:
        store.append(_contract_record(event_id="ev-act", status="active", at_us=t_eff, mandate=mandate, receipt_id="rcpt_tm_contract_001"))

        # 1. Valid mutating step succeeds + increments usage + never grants merge authority
        res = evaluate_contract_step(
            store.conn,
            contract_id="ctr_20261213_demo",
            actor="executor:cotutorial",
            uri="proc://device/twinerd-vm/docker/inspect",
            effect="exec",
            placement="local",
            risk_class="reversible",
            credential_refs=("urn:lockerless:entry:twinerd-demo:api_key",),
            approval_receipt=rcpt,
            receipt_verifier=reg,
            consume=True,
            now_us=t_now,
        )
        assert res.allowed is True
        assert res.grants_merge_authority is False
        assert res.usage["calls_used"] == 1 and res.usage["mutations_used"] == 1
        assert res.custody["commissioned_by"] == "human:pa:" + ("a" * 64)

        # 2. Second mutating call hits max_mutations=1 -> awaiting_human
        res_mut = evaluate_contract_step(
            store.conn,
            contract_id="ctr_20261213_demo",
            actor="executor:cotutorial",
            uri="proc://device/twinerd-vm/docker/inspect",
            effect="exec",
            approval_receipt=rcpt,
            receipt_verifier=reg,
            consume=True,
            now_us=t_now + 1000,
        )
        assert res_mut.allowed is False and res_mut.awaiting_human is True and res_mut.reason_code == "contract_quota_exceeded"

        # 3. Immutable owner-only action ALWAYS fails hard (awaiting_human=False!) even if included in a mandate
        owner_try_mandate = _sample_mandate(
            contract_id="ctr_bad_owner",
            allowed_uris=("proc://github/uritime/urtlog/pr:merge", "proc://governance/owner_handoff"),
        )
        store.append(_contract_record(event_id="ev-own", status="active", at_us=t_eff, mandate=owner_try_mandate))
        for bad_uri in ("proc://github/uritime/urtlog/pr:merge", "proc://governance/owner_handoff"):
            res_own = evaluate_contract_step(
                store.conn,
                contract_id="ctr_bad_owner",
                actor="executor:cotutorial",
                uri=bad_uri,
                effect="read",
                now_us=t_now,
            )
            assert res_own.allowed is False
            assert res_own.awaiting_human is False
            assert res_own.reason_code == "contract_forbidden_owner_only"

        # 4. Out-of-scope URI -> awaiting_human=True; expired -> contract_expired; remote revoked -> contract_revoked
        res_oos = evaluate_contract_step(
            store.conn,
            contract_id="ctr_20261213_demo",
            actor="executor:cotutorial",
            uri="proc://other/unlisted",
            effect="read",
            now_us=t_now,
        )
        assert res_oos.allowed is False and res_oos.awaiting_human is True and res_oos.reason_code == "contract_out_of_scope_awaiting_human"

        res_exp = evaluate_contract_step(
            store.conn,
            contract_id="ctr_20261213_demo",
            actor="executor:cotutorial",
            uri="proc://heyasa/status",
            effect="read",
            now_us=parse_utc_us("2026-12-15T00:00:00Z"),
        )
        assert res_exp.allowed is False and res_exp.reason_code == "contract_expired"

        res_rev = evaluate_contract_step(
            store.conn,
            contract_id="ctr_20261213_demo",
            actor="executor:cotutorial",
            uri="proc://heyasa/status",
            effect="read",
            revocation_checker=lambda cid, _rid: cid == "ctr_20261213_demo",
            now_us=t_now,
        )
        assert res_rev.allowed is False and res_rev.reason_code == "contract_revoked"

        # 5. Tampered mandate_json in DB fails digest check fail-closed
        tampered = _sample_mandate(contract_id="ctr_20261213_demo", max_calls=999)
        store.conn.execute(
            "UPDATE contracts_state SET mandate_json=? WHERE contract_id=?",
            (__import__("json").dumps(tampered), "ctr_20261213_demo"),
        )
        res_tamp = evaluate_contract_step(
            store.conn,
            contract_id="ctr_20261213_demo",
            actor="executor:cotutorial",
            uri="proc://heyasa/status",
            effect="read",
            now_us=t_now,
        )
        assert res_tamp.allowed is False and res_tamp.reason_code == "contract_digest_mismatch"

    # Sub-delegation attenuation: narrowing succeeds, widening rejected
    parent = _sample_mandate()
    narrow = _sample_mandate(
        contract_id="ctr_child",
        effective="2026-12-13T11:00:00Z",
        expires="2026-12-13T18:00:00Z",
        allowed_uris=("proc://device/twinerd-vm/docker/inspect",),
        allowed_effects=("read",),
        max_calls=2,
        max_mutations=0,
    )
    ok_sub, code_sub, _ = validate_subdelegation_attenuation(parent, narrow, current_depth=1, remaining_calls=4, remaining_mutations=1)
    assert ok_sub is True and code_sub == "allowed"

    wide = _sample_mandate(contract_id="ctr_wide", expires="2026-12-15T10:00:00Z")
    ok_w, code_w, _ = validate_subdelegation_attenuation(parent, wide, current_depth=1)
    assert ok_w is False and code_w == "subdelegation_window_widened"


def test_uribus_contract_lifecycle_end_to_end_with_plan_log_pairing(tmp_path: Path) -> None:
    now_str = format_utc_us(int(datetime.now(timezone.utc).timestamp() * 1_000_000))
    now_us_val = parse_utc_us(now_str)
    eff_str = format_utc_us(now_us_val - 600_000_000)
    exp_str = format_utc_us(now_us_val + 3_600_000_000)
    mandate = _sample_mandate(
        contract_id="ctr_bus_e2e",
        effective=eff_str,
        expires=exp_str,
        grantees=("ops:runner",),
        allowed_uris=("proc://device/twinerd-vm/docker/*",),
    )
    digest = compute_mandate_digest(mandate)
    reg = ApprovalReceiptRegistry({"tellmesh-permissions": _hmac_material()})
    rcpt = sign_approval_receipt(
        ApprovalReceipt(
            receipt_id="rcpt_tm_bus_01",
            issuer="tellmesh-permissions",
            principal="ops:runner",
            uri_pattern="proc://device/twinerd-vm/docker/*",
            effects=("read", "exec"),
            issued_at=eff_str,
            expires_at=exp_str,
            tenant="default",
            approved_by="human:pa:" + ("a" * 64),
            contract_id="ctr_bus_e2e",
            contract_digest=digest,
            scope_uri="scope://personauth/tom/twinerd",
        ),
        _hmac_material(),
    )

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as ureg:
        facade = UrtServiceFacade(
            store,
            UrnVault(tmp_path / "vault"),
            ureg,
            permission_engine=ServicePermissionEngine((), store=store, receipt_verifier=reg),
            receipt_verifier=reg,
        )
        ctx = AccessContext(principal="ops:runner", roles=frozenset({"ops"}), groups=frozenset(), max_sensitivity="internal")
        assert set(CONTRACT_URIBUS_HANDLERS) <= set(facade.uribus_status(ctx)["handlers"])

        prop = facade.uribus_call(ctx, {"uri": "proc://uribus/contracts/propose", "arguments": {"mandate": mandate}, "idempotency_key": "k-prop"})
        assert prop["ok"] is True and prop["result"]["status"] == "proposed"

        bad_rat = facade.uribus_call(
            ctx,
            {"uri": "proc://uribus/contracts/ratify", "arguments": {"contract_id": "ctr_bus_e2e", "approval_receipt": "bad"}, "idempotency_key": "k-bad-rat"},
        )
        assert bad_rat["ok"] is False and bad_rat["status"] == "failed"

        rat = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/contracts/ratify",
                "arguments": {"contract_id": "ctr_bus_e2e", "approval_receipt": rcpt.encode_token()},
                "idempotency_key": "k-rat",
            },
        )
        assert rat["ok"] is True and rat["result"]["status"] == "active"

        ver = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/contracts/verify",
                "arguments": {
                    "contract_id": "ctr_bus_e2e",
                    "uri": "proc://device/twinerd-vm/docker/inspect",
                    "effect": "exec",
                    "approval_receipt": rcpt.encode_token(),
                    "credential_refs": ["urn:lockerless:entry:twinerd-demo:api_key"],
                    "consume": True,
                },
                "idempotency_key": "k-ver-1",
            },
        )
        assert ver["result"]["allowed"] is True and ver["result"]["grants_merge_authority"] is False

        usg = facade.uribus_call(ctx, {"uri": "proc://uribus/contracts/usage", "arguments": {"contract_id": "ctr_bus_e2e"}, "idempotency_key": "k-usg"})
        assert usg["result"]["usage"]["calls_used"] == 1 and usg["result"]["remaining_mutations"] == 1

        rev = facade.uribus_call(ctx, {"uri": "proc://uribus/contracts/revoke", "arguments": {"contract_id": "ctr_bus_e2e", "reason": "done"}, "idempotency_key": "k-rev"})
        assert rev["result"]["status"] == "revoked"

        after = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/contracts/verify",
                "arguments": {"contract_id": "ctr_bus_e2e", "uri": "proc://device/twinerd-vm/docker/inspect", "effect": "read"},
                "idempotency_key": "k-ver-2",
            },
        )
        assert after["result"]["allowed"] is False and after["result"]["reason_code"] == "contract_revoked"
        assert reg.is_revoked("rcpt_tm_bus_01") is True

        # Verify 1:1 PLAN -> LOG pairing for UriBus contract calls
        counts = dict(store.conn.execute("SELECT kind, COUNT(*) FROM events WHERE source='uribus' GROUP BY kind").fetchall())
        assert counts.get("intent", 0) == counts.get("log", 0) and counts.get("log", 0) >= 6
