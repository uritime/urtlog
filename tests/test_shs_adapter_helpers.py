"""Unit tests for decomposed shs_adapter incident and watchdog normalizer helpers."""
from __future__ import annotations

import pytest

from urtlog.shs_adapter import adapt_shs_incidents


def test_shs_incident_time_bounds_and_attempt_refs() -> None:
    hex_digest = "b" * 64
    records = adapt_shs_incidents({
        "incidents": [
            {
                "id": "inc-bounds-1",
                "target": "sandbox-x",
                "opened": "2026-12-22T09:00:10Z",
                "closed": "2026-12-22T09:00:05Z",
                "status": "deferred",
                "signature": "disk:full",
                "attempts": [
                    {
                        "tier": 1,
                        "service": "fixer",
                        "source": "proc://shs/repairs/custom/v2",
                        "outcome": "failed",
                        "release": "urn:uritime:shs:rel:v1",
                        "applied_version": hex_digest,
                    },
                    {
                        "tier": True,
                        "outcome": "succeeded",
                    },
                ],
            }
        ]
    })
    assert len(records) == 3
    parent, a0, a1 = records
    assert parent.urt.start_us is None
    assert parent.status == "failed"
    assert a0.uri.raw == "proc://shs/repairs/custom/v2"
    assert a0.outputs[0].urn == "urn:uritime:shs:rel:v1"
    assert a0.outputs[0].digest == f"ni:///sha-256;{hex_digest}"
    assert a1.uri.raw == "proc://shs/repairs/executor/tier-0"
    assert a1.status == "succeeded"


@pytest.mark.parametrize("bad_inc", [
    {"id": "", "target": "svc", "opened": "2026-12-22T09:00:00Z"},
    {"id": "i1", "target": "  ", "opened": "2026-12-22T09:00:00Z"},
    {"id": "i1", "target": "svc", "opened": "2026-12-22T09:00:00Z", "attempts": "nope"},
    {"id": "i1", "target": "svc", "opened": "2026-12-22T09:00:00Z", "attempts": ["bad"]},
])
def test_shs_incident_rejects_malformed_inputs(bad_inc: dict) -> None:
    with pytest.raises(ValueError):
        adapt_shs_incidents({"incidents": [bad_inc]})


def test_shs_watchdog_blocked_unresolved_and_delivery_stalled() -> None:
    blocked_recs = adapt_shs_incidents({
        "healthy": False,
        "unresolved": ["router down"],
        "checked_at": "2026-12-22T09:05:00Z",
        "blocked": {"zero": 0, "queue-stuck": 3},
        "delivery": {"status": "stalled", "making_progress": False},
    })
    assert [r.call_path.rsplit("/", 2)[-1] for r in blocked_recs] == [
        "cycle", "router-down", "queue-stuck",
    ]
    assert blocked_recs[0].status == "failed"
    assert "blocked=3" in blocked_recs[0].summary
    assert blocked_recs[0].metadata["delivery_status"] == "stalled"

    stalled_recs = adapt_shs_incidents({
        "healthy": True,
        "unresolved": [],
        "checked_at": "2026-12-22T09:06:00Z",
        "run_id": "run-stalled",
        "delivery": {"status": "stalled"},
    })
    assert len(stalled_recs) == 2
    assert stalled_recs[0].event_id == "shs-watch-run-stalled"
    assert "delivery=stalled" in stalled_recs[0].summary
    assert stalled_recs[1].event_id == "shs-watch-run-stalled-d0"


@pytest.mark.parametrize("bad_wd", [
    {"healthy": "yes", "unresolved": [], "checked_at": "2026-12-22T09:00:00Z"},
    {"healthy": True, "unresolved": [""], "checked_at": "2026-12-22T09:00:00Z"},
    {"healthy": True, "unresolved": [], "checked_at": "2026-12-22T09:00:00Z", "process_healthy": "bad"},
    {"healthy": True, "unresolved": [], "checked_at": "2026-12-22T09:00:00Z", "blocked": {"k": -1}},
    {"healthy": True, "unresolved": [], "checked_at": "2026-12-22T09:00:00Z", "delivery": "bad"},
])
def test_shs_watchdog_validation_errors(bad_wd: dict) -> None:
    with pytest.raises(ValueError):
        adapt_shs_incidents(bad_wd)
