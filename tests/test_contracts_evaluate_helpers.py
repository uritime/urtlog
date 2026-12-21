"""Unit tests for decomposed evaluate_contract_step helpers."""

from __future__ import annotations

from pathlib import Path

from urtlog.contracts import (
    _build_contract_custody,
    _check_contract_attestation,
    _check_contract_grantee_and_depth,
    _check_contract_placement_risk_creds,
    _check_contract_uri_and_effect_scope,
    _check_contract_window_and_status,
    _nonempty_stripped,
    evaluate_contract_step,
)
from urtlog.dsl import parse_utc_us
from urtlog.store import UrtLogStore


def _sample_mandate() -> dict:
    return {
        "scope_uri": "proc://ops/scope",
        "grantor": {"principal": "owner-a"},
        "grantees": ["agent-a"],
        "time_window": {
            "effective": "2026-12-21T10:00:00Z",
            "expires": "2026-12-21T12:00:00Z",
        },
        "resources": {
            "allowed_uri_patterns": ["proc://ops/*"],
            "forbidden_uri_patterns": ["proc://ops/secret*"],
            "allowed_effects": ["read", "write"],
            "allowed_placements": ["local"],
        },
        "rules": {
            "max_delegation_depth": 1,
            "max_risk_class": "reversible",
            "on_out_of_scope": "awaiting_human",
            "max_calls": 5,
            "max_mutations": 2,
            "rate_limit_per_min": 5,
        },
        "credentials": {"allowed_credential_refs": ["urn:vault:cred:1"]},
    }


def test_nonempty_custody_attestation_and_window_helpers() -> None:
    assert _nonempty_stripped([" a ", "", "b"]) == ["a", "b"]
    assert _build_contract_custody("owner-a", "agent-a", [])["delegation_chain"] == ["owner-a", "agent-a"]

    mandate = _sample_mandate()
    self_denial = _check_contract_attestation(
        mandate,
        cid="c-1",
        digest="d",
        scope_uri="proc://ops/scope",
        grantor="owner-a",
        eff_actor="owner-a",
        uri="proc://ops/run",
        eff_norm="read",
        is_mutating=False,
        tenant="default",
        approval_receipt=None,
        receipt_verifier=None,
        now_us=None,
    )
    assert self_denial is not None and self_denial.reason_code == "contract_self_approval_denied"

    eff_us = parse_utc_us(mandate["time_window"]["effective"])
    exp_us = parse_utc_us(mandate["time_window"]["expires"])
    state = {"status": "active", "receipt_id": "rcpt-1"}

    early = _check_contract_window_and_status(
        state, mandate, cid="c-1", digest="d", scope_uri="s", cur_us=eff_us - 120_000_000, revocation_checker=None
    )
    assert early is not None and early.reason_code == "contract_not_yet_effective"

    expired = _check_contract_window_and_status(
        state, mandate, cid="c-1", digest="d", scope_uri="s", cur_us=exp_us, revocation_checker=None
    )
    assert expired is not None and expired.reason_code == "contract_expired"

    inactive = _check_contract_window_and_status(
        {"status": "revoked", "receipt_id": None},
        mandate,
        cid="c-1",
        digest="d",
        scope_uri="s",
        cur_us=eff_us,
        revocation_checker=None,
    )
    assert inactive is not None and inactive.reason_code == "contract_revoked"

    revoked = _check_contract_window_and_status(
        state, mandate, cid="c-1", digest="d", scope_uri="s", cur_us=eff_us, revocation_checker=lambda _c, _r: True
    )
    assert revoked is not None and revoked.reason_code == "contract_revoked"


def test_grantee_scope_placement_and_missing_contract(tmp_path: Path) -> None:
    mandate = _sample_mandate()
    bad_grantee = _check_contract_grantee_and_depth(
        mandate, cid="c-1", digest="d", scope_uri="s", eff_actor="other", chain_list=[]
    )
    assert bad_grantee is not None and bad_grantee.reason_code == "contract_grantee_denied"

    bad_depth = _check_contract_grantee_and_depth(
        mandate, cid="c-1", digest="d", scope_uri="s", eff_actor="agent-a", chain_list=["a", "b"]
    )
    assert bad_depth is not None and bad_depth.reason_code == "contract_delegation_depth_exceeded"

    owner_only = _check_contract_uri_and_effect_scope(
        mandate, cid="c-1", digest="d", scope_uri="s", uri="proc://gh/pr:merge", eff_norm="write", on_oos_wait=True
    )
    assert owner_only is not None and owner_only.reason_code == "contract_forbidden_owner_only"
    assert owner_only.awaiting_human is False

    forbidden = _check_contract_uri_and_effect_scope(
        mandate, cid="c-1", digest="d", scope_uri="s", uri="proc://ops/secret1", eff_norm="read", on_oos_wait=True
    )
    assert forbidden is not None and forbidden.reason_code == "contract_uri_forbidden"

    oos = _check_contract_uri_and_effect_scope(
        mandate, cid="c-1", digest="d", scope_uri="s", uri="proc://other/op", eff_norm="read", on_oos_wait=True
    )
    assert oos is not None and oos.reason_code == "contract_out_of_scope_awaiting_human"

    bad_eff = _check_contract_uri_and_effect_scope(
        mandate, cid="c-1", digest="d", scope_uri="s", uri="proc://ops/run", eff_norm="delete", on_oos_wait=False
    )
    assert bad_eff is not None and bad_eff.reason_code == "contract_effect_not_allowed"

    bad_place = _check_contract_placement_risk_creds(
        mandate, cid="c-1", digest="d", scope_uri="s", placement="cloud", risk_class="read_only", credential_refs=(), on_oos_wait=False
    )
    assert bad_place is not None and bad_place.reason_code == "contract_placement_not_allowed"

    bad_risk = _check_contract_placement_risk_creds(
        mandate, cid="c-1", digest="d", scope_uri="s", placement="local", risk_class="governance", credential_refs=(), on_oos_wait=False
    )
    assert bad_risk is not None and bad_risk.reason_code == "contract_risk_exceeded"

    bad_cred = _check_contract_placement_risk_creds(
        mandate,
        cid="c-1",
        digest="d",
        scope_uri="s",
        placement="local",
        risk_class="read_only",
        credential_refs=["urn:vault:cred:other"],
        on_oos_wait=False,
    )
    assert bad_cred is not None and bad_cred.reason_code == "contract_credential_forbidden"

    with UrtLogStore(tmp_path) as store:
        res = evaluate_contract_step(store.conn, contract_id="missing-1", actor="agent-a", uri="proc://ops/run")
        assert res.allowed is False and res.reason_code == "contract_not_found"
