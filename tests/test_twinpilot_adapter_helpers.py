"""Unit tests for decomposed adapt_twinpilot_observations helper functions."""

from __future__ import annotations

import pytest

from urtlog.twinpilot_adapter import (
    _adapt_single_tp_observation,
    _build_tp_output_refs,
    _extract_safe_tp_sensor,
    _validate_tp_core_ids,
    _validate_tp_endpoint_fields,
    _validate_tp_lineage_ids,
    _validate_tp_status_and_metadata,
    adapt_twinpilot_observations,
)


def _valid_item(**overrides: object) -> dict[str, object]:
    item: dict[str, object] = {
        "event_id": "tp-" + "a" * 16,
        "run": "run-123",
        "parent": "shs-tp-" + "0" * 32,
        "cause": "cause-1",
        "at_us": 1_700_000_000_000_000,
        "source": "proc://twinpilot/browser/navigate",
        "target": "https://example.test/page",
        "executor": "worker-1",
        "status": "failed",
        "sensor": {"method": "GET", "http_status": 500, "ignored": {"nested": True}},
        "record_sha256": "b" * 64,
        "inputs": [],
        "outputs": [],
    }
    item.update(overrides)
    return item


def test_validate_tp_field_helpers() -> None:
    item = _valid_item()
    assert _validate_tp_core_ids(item) == ("tp-" + "a" * 16, "run-123", 1_700_000_000_000_000)
    assert _validate_tp_lineage_ids(item) == ("shs-tp-" + "0" * 32, "cause-1")
    assert _validate_tp_endpoint_fields(item)[0] == "proc://twinpilot/browser/navigate"
    assert _validate_tp_status_and_metadata(item)[0] == "failed"

    for key, bad_val in (
        ("event_id", "bad-id"),
        ("run", "bad run!"),
        ("at_us", True),
        ("at_us", 0),
    ):
        with pytest.raises(ValueError):
            _validate_tp_core_ids(_valid_item(**{key: bad_val}))

    for key, bad_val in (("parent", "bad-parent"), ("cause", "bad cause!")):
        with pytest.raises(ValueError):
            _validate_tp_lineage_ids(_valid_item(**{key: bad_val}))

    for key, bad_val in (("source", "http://bad"), ("target", "  "), ("executor", "")):
        with pytest.raises(ValueError):
            _validate_tp_endpoint_fields(_valid_item(**{key: bad_val}))

    for key, bad_val in (("status", "   "), ("sensor", "not-dict"), ("record_sha256", "xyz")):
        with pytest.raises(ValueError):
            _validate_tp_status_and_metadata(_valid_item(**{key: bad_val}))


def test_build_refs_safe_sensor_and_adapt_helpers() -> None:
    eid = "tp-" + "a" * 16
    sha = "b" * 64
    refs = _build_tp_output_refs({"outputs": []}, event_id=eid, record_sha=sha, sensitivity="internal")
    assert len(refs) == 1 and refs[0].role == "receipt"

    existing_receipt = f"urn:uritime:twinpilot:receipt:{eid}"
    dedup = _build_tp_output_refs(
        {"outputs": [{"urn": existing_receipt}]},
        event_id=eid,
        record_sha=sha,
        sensitivity="internal",
    )
    assert len(dedup) == 1

    safe = _extract_safe_tp_sensor({"method": "GET", "status": "err", "duration_ms": 12, "blob": [1, 2]})
    assert safe == {"method": "GET", "status": "err", "duration_ms": 12}

    failed_rec = _adapt_single_tp_observation(_valid_item(), principal="tp-ops", sensitivity="internal")
    assert failed_rec.stage == "completed"
    assert failed_rec.log_type == "error"
    assert failed_rec.custody.commissioned_by == "shs:shs-tp-" + "0" * 32

    started_rec = _adapt_single_tp_observation(
        _valid_item(parent=None, status="started"),
        principal="tp-ops",
        sensitivity="internal",
    )
    assert started_rec.stage == "started"
    assert started_rec.custody.commissioned_by == "twinpilot:control"

    with pytest.raises(ValueError):
        adapt_twinpilot_observations({"schema": "wrong", "events": []})
    with pytest.raises(ValueError):
        adapt_twinpilot_observations({"schema": "twinpilot.observations/v1", "events": "nope"})
    with pytest.raises(ValueError):
        adapt_twinpilot_observations({"schema": "twinpilot.observations/v1", "events": ["bad"]})

    out = adapt_twinpilot_observations({"schema": "twinpilot.observations/v1", "events": [_valid_item()]})
    assert len(out) == 1 and out[0].event_id == eid
