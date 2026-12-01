"""Tests for persistent registered receipts and receipt-backed proc://uribus/permissions/check."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from urtlog import (
    AccessContext,
    PolyglotUriCatalog,
    ServicePermissionEngine,
    UnifiedRegistry,
    UrtLogStore,
    UrtServiceFacade,
    UrnVault,
)
from urtlog.approval_receipts import ApprovalReceipt, ApprovalReceiptRegistry, sign_approval_receipt
from urtlog.dsl import format_utc_us


def _ts_offset(seconds: int) -> str:
    return format_utc_us(int((datetime.now(timezone.utc) + timedelta(seconds=seconds)).timestamp() * 1_000_000))


def _signed_receipt(
    *,
    receipt_id: str,
    principal: str,
    uri_pattern: str,
    effects: tuple[str, ...] = ("write",),
    ttl_seconds: int = 86400,
    plan_hash: str | None = None,
    secret: str = "placeholder-tellmesh-receipt-secret",
) -> ApprovalReceipt:
    unsigned = ApprovalReceipt(
        receipt_id=receipt_id,
        issuer="tellmesh.com",
        principal=principal,
        uri_pattern=uri_pattern,
        effects=effects,
        issued_at=_ts_offset(-30),
        expires_at=_ts_offset(ttl_seconds),
        approved_by="owner@prototypowanie.pl",
        tenant="default",
        plan_hash=plan_hash,
        single_use=False,
        jti=f"jti-{receipt_id}",
    )
    return sign_approval_receipt(unsigned, secret)


def test_registered_24h_receipt_persists_across_restart_and_allows_permission_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "placeholder-tellmesh-receipt-secret"
    monkeypatch.setenv("TELLMESH_GRANT_HMAC_SECRET", secret)
    monkeypatch.delenv("TELLMESH_GRANT_HMAC_SECRET_NEXT", raising=False)
    monkeypatch.delenv("APPLY_GRANT_HMAC_SECRET", raising=False)
    monkeypatch.delenv("APPLY_GRANT_HMAC_SECRET_NEXT", raising=False)

    store_dir = tmp_path / "urtlog-state"
    principal = "urn:uritime:heyasa:service:daemon"
    target_uri = "service://subactor/subllm/provider-resource-sharing"
    receipt = _signed_receipt(
        receipt_id="rcpt_tm_24h_persist_1",
        principal=principal,
        uri_pattern=target_uri,
        effects=("write",),
        ttl_seconds=86400,
        secret=secret,
    )
    token = receipt.encode_token()
    ctx = AccessContext(principal=principal, roles=frozenset({"ops", "assistant"}), groups=frozenset({"ops"}))

    with closing(UrtLogStore(store_dir)) as store, closing(UnifiedRegistry(tmp_path / "reg1")) as reg:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault1"), reg, PolyglotUriCatalog())
        reg_res = facade.uribus_call(
            ctx,
            {"uri": "proc://uribus/delegation/approval/register", "arguments": {"receipt": token}},
        )
        assert reg_res["ok"] is True
        assert reg_res["result"]["registered"] is True
        assert (store_dir / "approval_receipts_state.json").is_file()

    # Re-instantiate fresh registry and facade against the same store_dir (simulating service restart)
    with closing(UrtLogStore(store_dir)) as store2, closing(UnifiedRegistry(tmp_path / "reg2")) as reg2:
        verifier2 = ApprovalReceiptRegistry.from_env(store=store2)
        assert verifier2 is not None
        facade2 = UrtServiceFacade(
            store2,
            UrnVault(tmp_path / "vault2"),
            reg2,
            PolyglotUriCatalog(),
            permission_engine=ServicePermissionEngine(store=store2, receipt_verifier=verifier2),
            receipt_verifier=verifier2,
        )

        allowed = facade2.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/permissions/check",
                "arguments": {"uri": target_uri, "effect": "write", "subject_kind": "service"},
            },
        )["result"]
        assert allowed["allowed"] is True
        assert allowed["reason_code"] == "allowed"
        assert allowed["matched_grant"] == "receipt:rcpt_tm_24h_persist_1"

        wrong_ctx = AccessContext(principal="other-principal", roles=frozenset({"ops", "assistant"}))
        denied_principal = facade2.uribus_call(
            wrong_ctx,
            {
                "uri": "proc://uribus/permissions/check",
                "arguments": {"uri": target_uri, "effect": "write", "subject_kind": "service"},
            },
        )["result"]
        assert denied_principal["allowed"] is False
        assert denied_principal["reason_code"] == "no_matching_grant"

        denied_uri = facade2.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/permissions/check",
                "arguments": {"uri": "service://subactor/other/target", "effect": "write", "subject_kind": "service"},
            },
        )["result"]
        assert denied_uri["allowed"] is False

        denied_effect = facade2.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/permissions/check",
                "arguments": {"uri": target_uri, "effect": "deploy", "subject_kind": "service"},
            },
        )["result"]
        assert denied_effect["allowed"] is False

        rev = facade2.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/delegation/approval/revoke",
                "arguments": {"receipt_id": "rcpt_tm_24h_persist_1", "reason": "owner_revoked"},
            },
        )
        assert rev["ok"] is True

        denied_revoked = facade2.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/permissions/check",
                "arguments": {"uri": target_uri, "effect": "write", "subject_kind": "service"},
            },
        )["result"]
        assert denied_revoked["allowed"] is False
        assert denied_revoked["reason_code"] == "no_matching_grant"


def test_plan_hash_bound_receipt_does_not_bypass_permissions_check_without_explicit_token(tmp_path: Path) -> None:
    secret = "placeholder-tellmesh-receipt-secret"
    principal = "urn:uritime:heyasa:service:daemon"
    target_uri = "service://subactor/subllm/deploy-plan"
    receipt = _signed_receipt(
        receipt_id="rcpt_tm_plan_only_1",
        principal=principal,
        uri_pattern=target_uri,
        effects=("write",),
        plan_hash="b" * 64,
        secret=secret,
    )
    verifier = ApprovalReceiptRegistry({"tellmesh.com": secret}, persistence_path=tmp_path / "state.json")
    verifier.register_receipt(receipt.encode_token(), actor=principal)

    assert (
        verifier.find_matching_registered_token(
            principal=principal,
            uri=target_uri,
            effect="write",
            subject_kind="service",
        )
        is None
    )
