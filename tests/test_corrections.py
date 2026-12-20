"""LOG-010 append-only correction and supersession regression tests."""
from __future__ import annotations

import copy

from urtlog.corrections import (
    correction_chain,
    make_correction,
    make_supersession,
    resolve_corrections,
)


def _fact(event_id: str = "fact-1"):
    return {
        "schema": "uritime.urtlog.record/v2",
        "event_id": event_id,
        "kind": "log",
        "source": "test",
        "status": "succeeded",
        "summary": "original",
        "urt": {"at_us": 1_700_000_000_000_000, "at": "2023-11-14T22:13:20Z"},
        "uri": {"raw": "proc://test/fact/run"},
        "metadata": {"original": True},
    }


def test_correction_appends_without_mutating_original_and_resolves():
    original = _fact()
    snapshot = copy.deepcopy(original)
    correction = make_correction(
        original,
        event_id="corr-1",
        corrected={"summary": "corrected", "status": "failed"},
        reason="wrong status",
        actor="auditor",
        at_us=1_700_000_001_000_000,
        metadata={"sequence": 1},
    )
    assert original == snapshot
    assert correction["event_id"] == "corr-1"
    assert correction["kind"] == "log"
    assert correction["causation_id"] == "fact-1"
    assert correction["metadata"]["correction"]["target_event_id"] == "fact-1"
    assert correction["metadata"]["correction"]["corrected"] == {"summary": "corrected", "status": "failed"}

    resolution = resolve_corrections([correction, original])
    assert resolution["schema"] == "uritime.urtlog.corrections/v1"
    effective = resolution["effective"]["fact-1"]
    assert effective["summary"] == "corrected"
    assert effective["status"] == "failed"
    assert effective["corrected"] is True
    assert resolution["orphans"] == []
    assert correction_chain([correction, original], "fact-1")[0]["event_id"] == "corr-1"
    assert original == snapshot


def test_supersession_and_delivery_order_resolution():
    original = _fact()
    replacement = _fact("fact-2")
    first = make_correction(
        original,
        event_id="corr-a",
        corrected={"summary": "first"},
        reason="first",
        metadata={"sequence": 1, "knowledge_time_us": 10},
    )
    second = make_correction(
        original,
        event_id="corr-b",
        corrected={"summary": "second"},
        reason="second",
        metadata={"sequence": 2, "knowledge_time_us": 10},
    )
    supersession = make_supersession(
        original,
        event_id="super-1",
        reason="replaced",
        replacement_event_id="fact-2",
        metadata={"sequence": 3, "knowledge_time_us": 10},
    )
    for order in (
        [original, replacement, first, second, supersession],
        [supersession, second, first, replacement, original],
    ):
        resolution = resolve_corrections(order)
        view = resolution["effective"]["fact-1"]
        assert view["summary"] == "second"
        assert view["superseded"] is True
        assert view["superseded_by"] == "fact-2"
        assert [entry["event_id"] for entry in resolution["history"]["fact-1"]] == [
            "corr-a",
            "corr-b",
            "super-1",
        ]


def test_correction_for_missing_target_is_reported_as_orphan():
    correction = make_correction(
        _fact("missing-target"),
        event_id="corr-orphan",
        corrected={"summary": "x"},
        reason="late delivery",
    )
    resolution = resolve_corrections([correction])
    assert resolution["effective"] == {}
    assert resolution["orphans"] == [
        {"event_id": "corr-orphan", "target_event_id": "missing-target", "kind": "correction"}
    ]
