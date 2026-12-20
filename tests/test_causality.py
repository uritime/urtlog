"""LOG-007 causality and orphan audit regression tests."""
from __future__ import annotations

import copy

from urtlog.causality import (
    audit_causality,
    record_aggregate_identity,
    record_causation_id,
    record_correlation_id,
)


def _record(event_id: str, **extra):
    record = {
        "event_id": event_id,
        "kind": "log",
        "source": "test",
        "uri": {"raw": f"proc://test/events/{event_id}"},
        "run_id": "run-1",
        "causation_id": None,
        "metadata": {},
        "urt": {"at_us": 1_700_000_000_000_000},
    }
    record.update(extra)
    return record


def test_extracts_correlation_causation_and_aggregate_identity():
    record = _record(
        "e1",
        parent_run_id="root-run",
        correlation_id=None,
        causation_id="e0",
        metadata={"correlation_id": "corr-1", "aggregate_id": "agg-1", "sequence": 7},
    )
    assert record_correlation_id(record) == "corr-1"
    assert record_causation_id(record) == "e0"
    assert record_aggregate_identity(record) == ("agg-1", 7)
    fallback = _record("e2", parent_run_id="root-run", metadata={"aggregate_sequence": 3})
    assert record_correlation_id(fallback) == "root-run"
    assert record_aggregate_identity(fallback) == ("proc://test/events/e2", 3)


def test_orphans_and_aggregate_gaps_are_deterministic_without_mutation():
    records = [
        _record("e1", metadata={"aggregate_id": "agg", "sequence": 1, "correlation_id": "c"}),
        _record(
            "e3",
            causation_id="e1",
            parent_run_id="missing-run",
            metadata={"aggregate_id": "agg", "sequence": 3, "correlation_id": "c"},
        ),
        _record(
            "e4",
            run_id=None,
            causation_id="missing-event",
            metadata={"aggregate_id": "agg", "sequence": 3},
        ),
        _record("e5", metadata={"aggregate_id": "agg", "sequence": 2, "correlation_id": "c"}),
    ]
    snapshot = copy.deepcopy(records)
    report = audit_causality(records)
    assert records == snapshot
    assert report["schema"] == "uritime.urtlog.causality-audit/v1"
    assert report["event_count"] == 4
    assert report["correlations"]["c"] == ["e1", "e3", "e5"]
    assert report["missing_correlation"] == ["e4"]
    assert report["orphans"] == [
        {"event_id": "e3", "field": "parent_run_id", "reference": "missing-run", "reason": "missing_parent_run"},
        {"event_id": "e4", "field": "causation_id", "reference": "missing-event", "reason": "missing_causation_target"},
    ]
    anomaly = report["aggregate_anomalies"]["agg"]
    assert anomaly["sequences"] == [1, 2, 3]
    assert anomaly["duplicates"] == {"3": ["e3", "e4"]}
    assert anomaly["gaps"] == []
    # Reverse delivery order must produce the identical audit.
    assert audit_causality(list(reversed(records))) == report
