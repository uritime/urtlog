"""Unit tests for decomposed EventOps adapter helpers in urtlog.mesh_comm."""
from __future__ import annotations

import pytest

from urtlog.mesh_comm import _adapt_single_evops_entry, adapt_evops_records


def test_evops_envelope_only_vs_live_record_and_scheduled_kind() -> None:
    scheduled = _adapt_single_evops_entry(
        {
            "envelope": {
                "eventType": "plan.plan.scheduled",
                "processUri": "proc://urtlog/v1/plan/run",
                "occurredAt": "2026-12-20T20:00:00Z",
                "stream": "ops.stream",
            }
        },
        principal="alice",
        default_sensitivity="internal",
    )
    assert scheduled.kind == "intent"
    assert scheduled.status == "planned"
    assert scheduled.sensitivity == "restricted"
    assert scheduled.inputs[0].role == "stream"
    assert scheduled.inputs[0].planned is True
    assert scheduled.event_id.startswith("evops-")

    live_secret = _adapt_single_evops_entry(
        {
            "subjectUri": "urtl.demo.log.app.run",
            "record": {
                "uri": {"raw": "proc://urtlog/v1/app/run"},
                "occurredAt": "2026-12-20T20:01:00Z",
                "sensitivity": "secret",
                "eventUrn": "urn:evops:demo:evt:1",
                "eventHash": "a" * 64,
                "custody": {"commissionedBy": "bob", "executedBy": "worker-1", "delegationChain": ["a", "b"]},
                "data": {"error": {"code": "RATE_LIMIT"}},
            },
        },
        principal="alice",
        default_sensitivity="internal",
    )
    assert live_secret.sensitivity == "secret"
    assert live_secret.outputs[0].role == "event"
    assert live_secret.custody.commissioned_by == "bob"
    assert live_secret.custody.executed_by == "worker-1"
    assert live_secret.custody.delegation_chain == ("a", "b")
    assert live_secret.metadata["reason_code"] == "rate_limit"


def test_evops_local_only_escalation_data_code_and_errors() -> None:
    local_only = adapt_evops_records(
        {
            "envelope": {
                "processUri": "proc://urtlog/v1/task/exec",
                "occurredAt": "2026-12-20T20:02:00Z",
                "meta": {"placement": {"mode": "local-only"}},
                "record": {"status": "failed", "data": {"code": "LOCAL_ONLY"}},
            }
        },
        principal="alice",
        default_sensitivity="public",
    )[0]
    assert local_only.sensitivity == "restricted"
    assert local_only.status == "failed"
    assert local_only.metadata["reason_code"] == "local_only"

    with pytest.raises(ValueError, match="EventOps record requires URI"):
        _adapt_single_evops_entry({"occurredAt": "2026-12-20T20:02:00Z"}, principal="a", default_sensitivity="internal")

    with pytest.raises(ValueError, match="EventOps record requires occurredAt timestamp"):
        _adapt_single_evops_entry(
            {"uri": "proc://urtlog/v1/x/y", "urt": {"at_us": True}},
            principal="a",
            default_sensitivity="internal",
        )
