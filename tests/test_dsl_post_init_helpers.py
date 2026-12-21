"""Unit tests for decomposed UrtEventRecord.__post_init__ helpers."""

from __future__ import annotations

import pytest

from urtlog.dsl import (
    Custody,
    OperationUri,
    UrtEventRecord,
    UrtTime,
    _default_record_custody,
    _derive_record_call_path,
    _infer_record_stage,
    _normalize_record_contract_metadata,
    _resolve_record_stage_and_log_type,
    _validate_record_kind_status,
)


def test_validate_record_kind_status_and_contract_metadata() -> None:
    _validate_record_kind_status("log", "succeeded", "internal")
    _validate_record_kind_status("intent", "planned", "public")
    _validate_record_kind_status("contract", "active", "restricted")

    with pytest.raises(ValueError, match="invalid kind"):
        _validate_record_kind_status("bogus", "succeeded", "internal")
    with pytest.raises(ValueError, match="invalid status"):
        _validate_record_kind_status("log", "bogus", "internal")
    with pytest.raises(ValueError, match="invalid sensitivity"):
        _validate_record_kind_status("log", "succeeded", "top_secret")
    with pytest.raises(ValueError, match="intent records"):
        _validate_record_kind_status("intent", "succeeded", "internal")
    with pytest.raises(ValueError, match="template records"):
        _validate_record_kind_status("template", "succeeded", "internal")
    with pytest.raises(ValueError, match="trigger records"):
        _validate_record_kind_status("trigger", "succeeded", "internal")
    with pytest.raises(ValueError, match="sensor records"):
        _validate_record_kind_status("sensor", "succeeded", "internal")
    with pytest.raises(ValueError, match="contract records require status"):
        _validate_record_kind_status("contract", "succeeded", "internal")

    with pytest.raises(ValueError, match="metadata\\['contract'\\]"):
        _normalize_record_contract_metadata({})
    normalized = _normalize_record_contract_metadata(
        {"contract": {"id": "contract-1", "digest": "sha256:" + "a" * 64, "parties": ["owner:alice", "agent:bob"]}}
    )
    assert normalized["contract"]["id"] == "contract-1"
    assert normalized["contract"]["parties"] == ["owner:alice", "agent:bob"]


def test_infer_stage_resolve_custody_call_path_and_end_to_end() -> None:
    assert _infer_record_stage("intent", "planned") == "commissioned"
    assert _infer_record_stage("template", "defined") == "defined"
    assert _infer_record_stage("trigger", "fired") == "fired"
    assert _infer_record_stage("trigger", "armed") == "armed"
    assert _infer_record_stage("sensor", "ok") == "observed"
    assert _infer_record_stage("contract", "revoked") == "completed"
    assert _infer_record_stage("contract", "active") == "ratified"
    assert _infer_record_stage("contract", "proposed") == "defined"
    assert _infer_record_stage("log", "started") == "started"
    assert _infer_record_stage("log", "awaiting_human") == "awaiting_human"
    assert _infer_record_stage("log", "approved") == "human_decided"
    assert _infer_record_stage("log", "deployed") == "deployed"
    assert _infer_record_stage("log", "succeeded") == "completed"

    with pytest.raises(ValueError, match="invalid stage"):
        _resolve_record_stage_and_log_type("log", "succeeded", "nope", "lifecycle")
    with pytest.raises(ValueError, match="invalid log_type"):
        _resolve_record_stage_and_log_type("log", "succeeded", None, "nope")
    assert _resolve_record_stage_and_log_type("log", "succeeded", None, "lifecycle") == "completed"

    custom = Custody(commissioned_by="owner", executed_by="exec")
    assert _default_record_custody(custom, owner_principal="p", actor="a") is custom
    defaulted = _default_record_custody(None, owner_principal="p", actor="a")
    assert (defaulted.commissioned_by, defaulted.executed_by) == ("p", "a")

    assert _derive_record_call_path("e1", "completed", parent_run_id="p", causation_id="c", run_id="r") == "/p/r/completed"
    assert _derive_record_call_path("e1", "completed", parent_run_id=None, causation_id="c", run_id="r") == "/c/r/completed"
    assert _derive_record_call_path("e1", "completed", parent_run_id=None, causation_id="c", run_id=None) == "/c/e1"
    assert _derive_record_call_path("e1", "completed", parent_run_id=None, causation_id=None, run_id="r") == "/r/completed"
    assert _derive_record_call_path("e1", "completed", parent_run_id=None, causation_id=None, run_id=None) == "/e1"

    rec = UrtEventRecord(
        event_id="evt-1",
        kind="log",
        source="unit",
        urt=UrtTime(at_us=1_700_000_000_000_000),
        uri=OperationUri.parse("proc://ops/test"),
        actor="worker-1",
        run_id="run-1",
    )
    assert rec.stage == "completed"
    assert rec.call_path == "/run-1/completed"
    assert rec.custody is not None and rec.custody.commissioned_by == "worker-1"
