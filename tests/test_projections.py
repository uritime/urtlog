"""LOG-009 deterministic projection checkpoint/snapshot/rebuild tests."""
from __future__ import annotations

import copy

import pytest

from urtlog.projections import (
    ProjectionCheckpoint,
    ProjectionEngine,
    ProjectionError,
    ProjectionSpec,
    run_projection,
)


def _spec(version: int = 1) -> ProjectionSpec:
    def apply(state, record):
        next_state = copy.deepcopy(state)
        next_state["count"] = next_state.get("count", 0) + 1
        next_state["last"] = record["event_id"]
        next_state.setdefault("seen", []).append(record["event_id"])
        return next_state

    return ProjectionSpec(name="counts", version=version, apply=apply, initial_state={"count": 0, "seen": []})


def _events():
    return [
        {"event_id": "e1", "seq": 1, "kind": "log"},
        {"event_id": "e2", "seq": 2, "kind": "log"},
        {"event_id": "e3", "seq": 3, "kind": "log"},
    ]


def test_incremental_checkpoint_resume_and_snapshot_roundtrip():
    engine = ProjectionEngine(_spec())
    assert engine.apply_events(_events()) == 3
    checkpoint = engine.checkpoint()
    assert checkpoint.last_seq == 3
    assert checkpoint.applied_count == 3
    assert checkpoint.state == {"count": 3, "seen": ["e1", "e2", "e3"], "last": "e3"}

    snapshot = checkpoint.to_snapshot_bytes()
    restored = ProjectionCheckpoint.from_snapshot_bytes(snapshot)
    assert restored == checkpoint

    resumed = ProjectionEngine(_spec())
    resumed.load_checkpoint(snapshot)
    assert resumed.state == engine.state
    assert resumed.apply_events([*_events(), {"event_id": "e4", "seq": 4}]) == 1
    assert resumed.checkpoint().state == {"count": 4, "seen": ["e1", "e2", "e3", "e4"], "last": "e4"}
    assert resumed.last_seq == 4


def test_rebuild_matches_checkpoint_and_detects_divergence():
    events = _events()
    engine = ProjectionEngine(_spec())
    engine.apply_events(events)
    comparison = engine.compare_with_rebuild(events)
    assert comparison["equivalent"] is True
    assert comparison["current_digest"] == comparison["rebuilt_digest"]
    assert comparison["schema"] == "uritime.urtlog.projection/v1"

    partial = ProjectionEngine(_spec())
    partial.apply_events(events[:2])
    assert partial.compare_with_rebuild(events)["equivalent"] is False
    rebuilt = partial.rebuild(events)
    assert rebuilt.state["count"] == 3
    assert partial.compare_with_rebuild(events)["equivalent"] is True
    assert run_projection(_spec(), events).state_digest == rebuilt.state_digest


def test_checkpoint_validation_version_and_state_immutability():
    engine = ProjectionEngine(_spec(version=2))
    engine.apply_events(_events())
    checkpoint = engine.checkpoint()
    checkpoint.state["seen"].append("tampered")
    engine_checkpoint = engine.checkpoint()
    assert engine_checkpoint.state["seen"] == ["e1", "e2", "e3"]
    assert checkpoint.state != engine_checkpoint.state

    tampered = engine_checkpoint.to_dict()
    tampered["state"]["count"] = 99
    with pytest.raises(ProjectionError):
        ProjectionCheckpoint.from_dict(tampered)
    with pytest.raises(ProjectionError):
        ProjectionEngine(_spec(version=1)).load_checkpoint(engine_checkpoint)
    with pytest.raises(ProjectionError):
        ProjectionEngine(ProjectionSpec(name="other", version=2, apply=_spec().apply)).load_checkpoint(engine_checkpoint)
    with pytest.raises(ProjectionError):
        ProjectionSpec(name="bad", version=1, apply=_spec().apply, initial_state={"x": float("nan")})
    with pytest.raises(ProjectionError):
        ProjectionEngine(ProjectionSpec(name="bad", version=0, apply=_spec().apply))
