"""Unit tests for decomposed verify_for_request helper functions."""

from __future__ import annotations

import hashlib
import json

import pytest

from urtlog.approval_receipts import (
    MAX_ISSUED_SKEW_US,
    SUBACTOR_CLOCK_SKEW_US,
    ApprovalReceipt,
    _is_missing_raw_receipt,
    _normalize_contract_digest,
    _optional_field_mismatch,
    _verify_receipt_contract_bindings,
    _verify_receipt_core_bindings,
    _verify_receipt_not_self_approved,
    _verify_receipt_payload_hash,
    _verify_receipt_time_window,
    parse_utc_us,
)


def _sample_receipt(**overrides: object) -> ApprovalReceipt:
    base: dict[str, object] = {
        "receipt_id": "rcpt-1",
        "issuer": "issuer-a",
        "principal": "agent-a",
        "uri_pattern": "proc://ops/*",
        "effects": ("write",),
        "issued_at": "2026-12-21T10:00:00Z",
        "expires_at": "2026-12-21T11:00:00Z",
        "tenant": "default",
    }
    base.update(overrides)
    return ApprovalReceipt(**base)  # type: ignore[arg-type]


def test_missing_digest_and_optional_mismatch() -> None:
    assert _is_missing_raw_receipt(None) is True
    assert _is_missing_raw_receipt("   ") is True
    assert _is_missing_raw_receipt("tmrcpt1.x") is False

    assert _normalize_contract_digest(None) is None
    assert _normalize_contract_digest("SHA256:AB" + "0" * 62) == "sha256:ab" + "0" * 62
    assert _normalize_contract_digest("cd" + "1" * 62) == "sha256:cd" + "1" * 62

    assert _optional_field_mismatch(None, "x") is False
    assert _optional_field_mismatch("x", None) is False
    assert _optional_field_mismatch("AbC", "abc", lower=True) is False
    assert _optional_field_mismatch("AbC", "abc", lower=False) is True


def test_time_window_and_self_approval_helpers() -> None:
    receipt = _sample_receipt(approved_by="approver-1", risk_class="boundary")
    exp_us = parse_utc_us(receipt.expires_at)
    iss_us = parse_utc_us(receipt.issued_at)

    assert _verify_receipt_time_window(
        receipt, cur_us=exp_us + SUBACTOR_CLOCK_SKEW_US, exp_us=exp_us, is_subactor=True
    ) is None
    sub_exp = _verify_receipt_time_window(
        receipt, cur_us=exp_us + SUBACTOR_CLOCK_SKEW_US + 1, exp_us=exp_us, is_subactor=True
    )
    assert sub_exp is not None and sub_exp.reason_code == "approval_receipt_expired"

    non_sub_exp = _verify_receipt_time_window(receipt, cur_us=exp_us, exp_us=exp_us, is_subactor=False)
    assert non_sub_exp is not None and non_sub_exp.reason_code == "approval_receipt_expired"

    future_res = _verify_receipt_time_window(
        receipt, cur_us=iss_us - MAX_ISSUED_SKEW_US - 1, exp_us=exp_us, is_subactor=False
    )
    assert future_res is not None and future_res.reason_code == "approval_receipt_not_yet_valid"

    assert _verify_receipt_not_self_approved(receipt, "agent-a") is None
    by_approver = _verify_receipt_not_self_approved(receipt, "approver-1")
    assert by_approver is not None and by_approver.reason_code == "approval_self_approval_denied"
    by_issuer = _verify_receipt_not_self_approved(receipt, "issuer-a")
    assert by_issuer is not None and by_issuer.reason_code == "approval_self_approval_denied"


def test_core_contract_and_payload_bindings(monkeypatch: pytest.MonkeyPatch) -> None:
    hex_digest = "a" * 64
    payload = {"action": "sync", "count": 2}
    payload_sha = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    receipt = _sample_receipt(
        subject_kind="tool",
        grant_id="grant-1",
        plan_hash="deadbeef",
        contract_id="c-1",
        contract_digest=hex_digest,
        scope_uri="proc://ops/scope",
        command_payload_sha256=payload_sha,
    )

    assert _verify_receipt_core_bindings(
        receipt, principal="agent-a", uri="proc://ops/run", effect="mutating", tenant="default", subject_kind="tool"
    ) is None
    bad_p = _verify_receipt_core_bindings(
        receipt, principal="agent-b", uri="proc://ops/run", effect="write", tenant="default", subject_kind="tool"
    )
    assert bad_p is not None and bad_p.reason_code == "approval_receipt_principal_mismatch"
    bad_e = _verify_receipt_core_bindings(
        receipt, principal="agent-a", uri="proc://ops/run", effect="secret", tenant="default", subject_kind="tool"
    )
    assert bad_e is not None and bad_e.reason_code == "approval_receipt_effect_mismatch"

    assert _verify_receipt_contract_bindings(
        receipt, grant_id="grant-1", plan_hash="DEADBEEF", contract_id="c-1", contract_digest="sha256:" + hex_digest.upper(), scope_uri="proc://ops/scope"
    ) is None
    bad_scope_empty = _verify_receipt_contract_bindings(
        receipt, grant_id="grant-1", plan_hash="deadbeef", contract_id="c-1", contract_digest=hex_digest, scope_uri=""
    )
    assert bad_scope_empty is not None and bad_scope_empty.reason_code == "approval_receipt_scope_uri_mismatch"

    assert _verify_receipt_payload_hash(receipt, payload) is None
    bad_payload = _verify_receipt_payload_hash(receipt, {"action": "sync", "count": 99})
    assert bad_payload is not None and bad_payload.reason_code == "approval_receipt_payload_mismatch"

    def _raise_exposed(_payload: object) -> str:
        raise ValueError("sensitive field detected")

    monkeypatch.setattr("urtlog.approval_receipts.hash_command_payload", _raise_exposed)
    exposed = _verify_receipt_payload_hash(receipt, payload)
    assert exposed is not None and exposed.reason_code == "approval_receipt_secret_exposed"
