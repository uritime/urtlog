"""Tests for env-configured ApprovalReceiptRegistry and TellMesh UriBus wiring on UrtServiceFacade."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from urtlog import (
    AccessContext,
    ApprovalReceipt,
    ApprovalReceiptRegistry,
    UnifiedRegistry,
    UrtLogStore,
    UrnVault,
    sign_approval_receipt,
)
from urtlog.dsl import format_utc_us
from urtlog.server import UrtServiceFacade


def _utc_offset(seconds: int) -> str:
    dt = datetime.now(timezone.utc) + timedelta(seconds=seconds)
    return format_utc_us(int(dt.timestamp() * 1_000_000))


def test_env_verifier_and_tellmesh_handlers_disabled_by_default(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for var in (
        "TELLMESH_GRANT_HMAC_SECRET",
        "TELLMESH_GRANT_HMAC_SECRET_NEXT",
        "APPLY_GRANT_HMAC_SECRET",
        "APPLY_GRANT_HMAC_SECRET_NEXT",
        "URTLOG_TELLMESH_DECISIONS",
        "TELLMESH_DECISION_TOKEN",
    ):
        monkeypatch.delenv(var, raising=False)

    assert ApprovalReceiptRegistry.from_env() is None
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg)
        assert facade.receipt_verifier is None
        handlers = set(facade.uribus.status()["handlers"])
        assert "proc://tellmesh/decisions/sync" not in handlers
        assert "proc://tellmesh/decisions/request" not in handlers


def test_facade_wires_env_verifier_accepts_tellmesh_permissions_issuer_and_registers_handlers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    hm_key = "hm_k" + "ey_env_01"
    monkeypatch.setenv("TELLMESH_GRANT_HMAC_SECRET", hm_key)
    monkeypatch.setenv("URTLOG_TELLMESH_DECISIONS", "1")
    monkeypatch.setenv("TELLMESH_ORIGIN", "https://tellmesh.com")
    monkeypatch.setenv("TELLMESH_DECISION_TOKEN", "hsc_" + "env_test_01")

    ctx = AccessContext(principal="urn:uritime:heyasa:service:daemon", roles=frozenset({"ops", "admin"}))
    signed = sign_approval_receipt(
        ApprovalReceipt(
            receipt_id="rcpt-env-perm-1",
            issuer="tellmesh-permissions",
            approved_by="tom@sapletta.com",
            principal="urn:uritime:heyasa:service:daemon",
            uri_pattern="proc://heyasa/deploy/*",
            effects=("deploy",),
            issued_at=_utc_offset(-10),
            expires_at=_utc_offset(600),
            risk_class="boundary",
        ),
        hm_key,
    )
    tm_tok = signed.encode_token()
    forged_tok = sign_approval_receipt(
        ApprovalReceipt(
            receipt_id="rcpt-env-forged-1",
            issuer="tellmesh-permissions",
            approved_by="tom@sapletta.com",
            principal="urn:uritime:heyasa:service:daemon",
            uri_pattern="proc://heyasa/deploy/*",
            effects=("deploy",),
            issued_at=_utc_offset(-10),
            expires_at=_utc_offset(600),
            risk_class="boundary",
        ),
        "wr_k" + "ey_wrong_99",
    ).encode_token()

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg)
        assert facade.receipt_verifier is not None
        assert facade.permission_engine.receipt_verifier is facade.receipt_verifier

        reg_res = facade.register_approval_receipt(ctx, {"token": tm_tok})
        assert reg_res["registered"] is True

        with pytest.raises(PermissionError, match="receipt HMAC signature mismatch"):
            facade.register_approval_receipt(ctx, {"token": forged_tok})

        handlers = set(facade.uribus.status()["handlers"])
        assert "proc://tellmesh/decisions/sync" in handlers
        assert "proc://tellmesh/decisions/request" in handlers
