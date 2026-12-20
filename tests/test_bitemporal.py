"""LOG-008 bitemporal replay regression tests including late events."""
from __future__ import annotations

import pytest

from urtlog.bitemporal import (
    event_time_us,
    knowledge_sequence,
    knowledge_time_us,
    replay_bitemporal,
)


def _record(event_id: str, event_us: int, knowledge_us: int, seq: int):
    return {
        "event_id": event_id,
        "kind": "log",
        "urt": {"at_us": event_us, "at": "2026-01-01T00:00:00Z"},
        "recorded_at_us": knowledge_us,
        "seq": seq,
        "metadata": {},
    }


def test_event_and_knowledge_time_extraction():
    wire = {
        "event_id": "w1",
        "occurred_at": "2026-01-01T10:00:00Z",
        "recorded_at": "2026-01-01T10:00:05Z",
        "seq": 4,
    }
    assert event_time_us(wire) == event_time_us(_record("x", 1767261600000000, 0, 0))
    assert knowledge_time_us(wire) == 1767261605000000
    assert knowledge_sequence(wire) == 4


def test_late_event_appears_when_knowledge_advances_and_sorts_by_event_time():
    early = _record("early", 10, 100, 1)
    known_later = _record("known-later", 30, 200, 2)
    late = _record("late", 20, 300, 3)
    records = [early, known_later, late]

    at_200 = replay_bitemporal(records, as_of_knowledge_us=200)
    assert [r["event_id"] for r in at_200] == ["early", "known-later"]

    at_300 = replay_bitemporal(records, as_of_knowledge_us=300)
    assert [r["event_id"] for r in at_300] == ["early", "late", "known-later"]

    by_seq = replay_bitemporal(records, as_of_knowledge_seq=2)
    assert [r["event_id"] for r in by_seq] == ["early", "known-later"]
    assert [r["event_id"] for r in replay_bitemporal(records, as_of_knowledge_seq=3)] == [
        "early", "late", "known-later"
    ]
    assert [r["event_id"] for r in replay_bitemporal(records, as_of_event_time_us=25)] == [
        "early", "late"
    ]


def test_missing_knowledge_is_excluded_fail_closed_and_strict_event_time_rejects():
    record = {"event_id": "missing", "urt": {"at_us": 10}, "metadata": {}}
    assert replay_bitemporal([record], as_of_knowledge_us=100) == []
    assert replay_bitemporal([record], as_of_knowledge_seq=1) == []
    broken = {"event_id": "broken", "metadata": {}}
    with pytest.raises(ValueError):
        replay_bitemporal([broken])
    assert replay_bitemporal([broken], strict_event_time=False) == [broken]
    with pytest.raises(ValueError):
        replay_bitemporal([], as_of_knowledge_us=True)
