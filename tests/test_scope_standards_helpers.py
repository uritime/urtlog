"""Unit tests for decomposed scope standards validators in urtlog.uribus_scope_standards."""
from __future__ import annotations

import pytest

from urtlog.uribus_scope_standards import (
    SCOPE_STANDARDS_SCHEMA,
    TICKET_ENVELOPE_SCHEMA,
    upcast_ticket_envelope,
    validate_scope_standards_profile,
)


def _valid_profile() -> dict:
    return {
        "schema": SCOPE_STANDARDS_SCHEMA,
        "scope_uri": "scope://org/team/repo",
        "validation_mode": "tolerant_upcast",
        "field_aliases": {"ts": "occurred_at"},
        "state_aliases": {"done": "completed"},
        "preprocessing_steps": ["upcast", "anomaly_classify"],
        "anomaly_thresholds": {"short_window_minutes": 30, "storm_share_alert": 0.4},
        "d1_drift_advisor": {
            "enabled": False,
            "model": "d1:2b",
            "min_confidence": 0.7,
            "timeout_seconds": 4.5,
        },
        "conformal_policy": {
            "default_alpha": 0.15,
            "contract_alpha": 0.05,
            "min_calibration_samples": 12,
            "cold_start_q_hat": 0.25,
            "inherit_org_calibration": False,
        },
        "custom_rules": [{"id": "r1"}, "warn-only"],
    }


def test_validate_scope_standards_profile_full_valid_and_coercion() -> None:
    normalized = validate_scope_standards_profile(_valid_profile())
    assert normalized["schema"] == SCOPE_STANDARDS_SCHEMA
    assert normalized["scope_uri"] == "scope://org/team/repo"
    assert normalized["validation_mode"] == "tolerant_upcast"
    assert normalized["anomaly_thresholds"]["short_window_minutes"] == 30
    assert isinstance(normalized["anomaly_thresholds"]["storm_share_alert"], float)
    assert normalized["d1_drift_advisor"]["enabled"] is False
    assert normalized["conformal_policy"]["min_calibration_samples"] == 12
    assert normalized["custom_rules"] == [{"id": "r1"}, {"rule": "warn-only"}]
    assert normalized["safety_floor"]["grants_merge_authority"] is False


@pytest.mark.parametrize(
    ("mutator", "pattern"),
    [
        (lambda _p: "not-a-mapping", "must be a mapping"),
        (lambda p: {**p, "schema": "bad/v0"}, "schema must be"),
        (lambda p: {**p, "grants_merge_authority": True}, "cannot grant bus, merge, or lease authority"),
        (lambda p: {**p, "safety_floor": "bad"}, "safety_floor must be a mapping"),
        (lambda p: {**p, "safety_floor": {"grants_lease_authority": True}}, "immutable safety_floor"),
        (lambda p: {**p, "safety_floor": {"forbidden_uri_patterns": []}}, "forbidden_uri_patterns"),
        (lambda p: {**p, "validation_mode": "invalid"}, "validation_mode must be"),
        (lambda p: {**p, "preprocessing_steps": []}, "preprocessing_steps must be"),
        (lambda p: {**p, "anomaly_thresholds": "bad"}, "anomaly_thresholds must be"),
        (lambda p: {**p, "anomaly_thresholds": {"unknown_key": 1}}, "unsupported anomaly threshold"),
        (lambda p: {**p, "anomaly_thresholds": {"min_samples": True}}, "must be > 0"),
        (lambda p: {**p, "d1_drift_advisor": "bad"}, "d1_drift_advisor must be"),
        (lambda p: {**p, "d1_drift_advisor": {"enabled": "yes"}}, "enabled must be boolean"),
        (lambda p: {**p, "d1_drift_advisor": {"model": "no-such-model"}}, "model must be one of"),
        (lambda p: {**p, "d1_drift_advisor": {"min_confidence": 1.5}}, "min_confidence must be"),
        (lambda p: {**p, "d1_drift_advisor": {"timeout_seconds": 0.1}}, "timeout_seconds must be"),
        (lambda p: {**p, "conformal_policy": "bad"}, "conformal_policy must be"),
        (lambda p: {**p, "conformal_policy": {"default_alpha": True}}, "default_alpha must be a float"),
        (lambda p: {**p, "conformal_policy": {"contract_alpha": 0.9}}, "contract_alpha must be in"),
        (lambda p: {**p, "conformal_policy": {"min_calibration_samples": 0}}, "min_calibration_samples must be"),
        (lambda p: {**p, "conformal_policy": {"cold_start_q_hat": True}}, "cold_start_q_hat must be a float"),
        (lambda p: {**p, "conformal_policy": {"cold_start_q_hat": 1.2}}, "cold_start_q_hat must be in"),
        (lambda p: {**p, "conformal_policy": {"inherit_org_calibration": "no"}}, "inherit_org_calibration must be"),
        (lambda p: {**p, "conformal_policy": {"extra": 1}}, "unsupported conformal_policy key"),
        (lambda p: {**p, "custom_rules": [{"id": i} for i in range(65)]}, "at most 64 rules"),
    ],
)
def test_validate_scope_standards_profile_rejects_invalid_inputs(mutator, pattern: str) -> None:
    candidate = mutator(_valid_profile())
    with pytest.raises(ValueError, match=pattern):
        validate_scope_standards_profile(candidate)


def test_upcast_ticket_envelope_aliasing_label_repo_and_determinism() -> None:
    profile = validate_scope_standards_profile(_valid_profile())
    raw = {
        "schema_version": "planfile.ticket/v1",
        "api_body": {
            "id": "PLF-900",
            "labels": ["github-repository:uritime/urtlog", "p1"],
            "execution": {"queue": "coding-agent"},
            "status": "done",
            "summary": "Verify upcast parity",
            "outcome": "failed",
            "custom_extra": {"nested": 42},
        },
    }
    env1 = upcast_ticket_envelope(raw, profile)
    env2 = upcast_ticket_envelope(raw, profile)
    assert env1 == env2
    assert env1["schema"] == TICKET_ENVELOPE_SCHEMA
    assert env1["quarantined"] is False
    assert env1["canonical"]["ticket_id"] == "PLF-900"
    assert env1["canonical"]["repository"] == "uritime/urtlog"
    assert env1["canonical"]["state"] == "completed"
    codes = [d["code"] for d in env1["drift_signals"]]
    assert "MISSING_FAILURE_CLASS" in codes
    assert "UNMAPPED_FIELDS" in codes
    assert env1["preserved_extensions"]["custom_extra"] == {"nested": 42}


def test_upcast_ticket_envelope_strict_quarantine_and_ambiguous_executor() -> None:
    profile = validate_scope_standards_profile({**_valid_profile(), "validation_mode": "strict_quarantine"})
    raw = {
        "executor": {"handler": "worker-a"},
        "execution": {"assigned_to": "worker-b", "queue": "default"},
        "state": "totally_unknown_xyz_state",
    }
    env = upcast_ticket_envelope(raw, profile)
    codes = [d["code"] for d in env["drift_signals"]]
    assert env["quarantined"] is True
    assert "MISSING_TICKET_ID" in codes
    assert "MISSING_REPOSITORY" in codes
    assert "AMBIGUOUS_EXECUTOR_QUEUE" in codes
    assert "UNKNOWN_STATE" in codes
