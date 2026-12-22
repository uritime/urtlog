"""Unit tests for decomposed propose_scope_standard_adaptation helpers."""
from __future__ import annotations

from contextlib import closing
from pathlib import Path

import pytest

from urtlog import UrtLogStore
from urtlog.uribus_scope_standards import (
    _extract_raw_proposal_patch,
    _maybe_auto_apply_proposal,
    _normalize_proposal_patch,
    _parse_supplied_occurrences,
    _resolve_proposal_counters,
    _resolve_proposal_d1_singleton,
    _validate_proposal_authority_and_floor,
    propose_scope_standard_adaptation,
)


def test_authority_patch_singleton_and_occurrence_helpers() -> None:
    scope_uri = "scope://github/acme/demo/ws-1"
    _validate_proposal_authority_and_floor({"scope_uri": scope_uri}, scope_uri)
    with pytest.raises(ValueError, match="cannot grant"):
        _validate_proposal_authority_and_floor({"grants_merge_authority": True}, scope_uri)

    with pytest.raises(ValueError, match="must be a mapping"):
        _extract_raw_proposal_patch({"patch": "invalid"})
    with pytest.raises(ValueError, match="non-empty standards patch"):
        _extract_raw_proposal_patch({"scope_uri": scope_uri})

    assert _extract_raw_proposal_patch({"field_aliases": {"a": "b"}}) == {"field_aliases": {"a": "b"}}
    normalized = _normalize_proposal_patch({"patch": {"field_aliases": {"a": "b"}}}, scope_uri)
    assert normalized == {"field_aliases": {"a": "b"}}

    assert _resolve_proposal_d1_singleton({"conformal_set": {"set_size": 1, "escalate": False}}) is True
    assert _resolve_proposal_d1_singleton({"conformal_set": {"set_size": 2, "escalate": False}}) is False
    assert _resolve_proposal_d1_singleton({"d1_singleton": True}) is True

    assert _parse_supplied_occurrences({}) is None
    assert _parse_supplied_occurrences({"occurrences": 5}) == 5
    with pytest.raises(ValueError, match="positive integer"):
        _parse_supplied_occurrences({"occurrences": True})
    with pytest.raises(ValueError, match="positive integer"):
        _parse_supplied_occurrences({"occurrences": 0})


def test_counters_auto_apply_and_propose_roundtrip(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store:
        conn = store.conn
        ws_scope = "scope://github/acme/demo/ws-1"
        repo_scope = "scope://github/acme/demo"
        patch = {"field_aliases": {"issue_key": "ticket_id"}}

        occ_1, created_1 = _resolve_proposal_counters(conn, "prop-missing", None, 1000)
        assert (occ_1, created_1) == (1, 1000)

        applied_repo, status_repo, sha_repo = _maybe_auto_apply_proposal(
            conn,
            tier="repo",
            occurrences=10,
            d1_singleton=True,
            scope_uri=repo_scope,
            normalized_patch=patch,
        )
        assert (applied_repo, status_repo, sha_repo) == (False, "pending_ratification", "")

        applied_ws, status_ws, sha_ws = _maybe_auto_apply_proposal(
            conn,
            tier="workspace",
            occurrences=5,
            d1_singleton=True,
            scope_uri=ws_scope,
            normalized_patch=patch,
        )
        assert applied_ws is True
        assert status_ws == "auto_applied"
        assert len(sha_ws) == 64

        res = propose_scope_standard_adaptation(
            conn,
            {
                "scope_uri": ws_scope,
                "patch": {"field_aliases": {"ext_id": "ticket_id"}},
                "occurrences": 5,
                "d1_singleton": True,
                "rationale": "aligned alias",
            },
        )
        assert res["auto_applied"] is True
        assert res["status"] == "auto_applied"
        assert res["occurrences"] == 5
