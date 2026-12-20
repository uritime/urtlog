"""Deterministic bitemporal replay over event time and knowledge time (LOG-008).

Event time describes when a fact occurred; knowledge time describes when the
log learned about it.  A late event can have an earlier event time than an
already known fact, so replay orders by event time after filtering by the
as-of knowledge snapshot.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping

from .dsl import parse_utc_us

SCHEMA = "uritime.urtlog.bitemporal-replay/v1"


def _metadata(record: Mapping[str, Any]) -> Mapping[str, Any]:
    value = record.get("metadata")
    return value if isinstance(value, Mapping) else {}


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _time_value(value: Any) -> int | None:
    direct = _int_or_none(value)
    if direct is not None:
        return direct
    if isinstance(value, str) and value.strip():
        try:
            return parse_utc_us(value.strip())
        except (TypeError, ValueError, OverflowError):
            return None
    return None


def event_time_us(record: Mapping[str, Any]) -> int | None:
    """Return event time in UTC microseconds from canonical or wire fields."""
    meta = _metadata(record)
    urt = record.get("urt")
    candidates: list[Any] = []
    if isinstance(urt, Mapping):
        candidates.append(urt.get("at_us"))
        candidates.append(urt.get("at"))
    candidates.extend((
        record.get("event_time_us"),
        record.get("occurred_at_us"),
        record.get("occurred_at"),
        record.get("at_us"),
        record.get("at"),
        meta.get("event_time_us"),
        meta.get("occurred_at_us"),
    ))
    for candidate in candidates:
        parsed = _time_value(candidate)
        if parsed is not None:
            return parsed
    return None


def knowledge_time_us(record: Mapping[str, Any]) -> int | None:
    """Return knowledge/recorded time in UTC microseconds when present."""
    meta = _metadata(record)
    candidates = (
        record.get("knowledge_time_us"),
        record.get("recorded_at_us"),
        record.get("knowledge_time"),
        record.get("recorded_at"),
        meta.get("knowledge_time_us"),
        meta.get("recorded_at_us"),
        meta.get("knowledge_time"),
        meta.get("recorded_at"),
    )
    for candidate in candidates:
        parsed = _time_value(candidate)
        if parsed is not None:
            return parsed
    return None


def knowledge_sequence(record: Mapping[str, Any]) -> int | None:
    meta = _metadata(record)
    for candidate in (
        record.get("knowledge_seq"),
        meta.get("knowledge_seq"),
        record.get("seq"),
        meta.get("seq"),
    ):
        sequence = _int_or_none(candidate)
        if sequence is not None:
            return sequence
    return None


def _record_id(record: Mapping[str, Any]) -> str:
    value = record.get("event_id")
    return value.strip() if isinstance(value, str) and value.strip() else ""


def replay_bitemporal(
    records: Iterable[Mapping[str, Any]],
    *,
    as_of_knowledge_us: int | None = None,
    as_of_knowledge_seq: int | None = None,
    as_of_event_time_us: int | None = None,
    strict_event_time: bool = True,
) -> list[Mapping[str, Any]]:
    """Return the visible records in deterministic event-time order.

    ``as_of_knowledge_us`` and ``as_of_knowledge_seq`` restrict the knowledge
    snapshot; records missing the requested knowledge field are excluded
    fail-closed.  ``as_of_event_time_us`` additionally restricts event time.
    """
    for label, value in (
        ("as_of_knowledge_us", as_of_knowledge_us),
        ("as_of_knowledge_seq", as_of_knowledge_seq),
        ("as_of_event_time_us", as_of_event_time_us),
    ):
        if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
            raise ValueError(f"{label} must be an integer or None")

    selected: list[tuple[int, int, int, str, int, Mapping[str, Any]]] = []
    for index, record in enumerate(records):
        if not isinstance(record, Mapping):
            raise TypeError("bitemporal replay requires record mappings")
        knowledge = knowledge_time_us(record)
        sequence = knowledge_sequence(record)
        occurred = event_time_us(record)
        if as_of_knowledge_us is not None and (knowledge is None or knowledge > as_of_knowledge_us):
            continue
        if as_of_knowledge_seq is not None and (sequence is None or sequence > as_of_knowledge_seq):
            continue
        if as_of_event_time_us is not None and (occurred is None or occurred > as_of_event_time_us):
            continue
        if occurred is None:
            if strict_event_time:
                raise ValueError(f"record {_record_id(record) or index!r} has no parseable event time")
            occurred_sort = knowledge if knowledge is not None else 0
        else:
            occurred_sort = occurred
        knowledge_sort = knowledge if knowledge is not None else 0
        sequence_sort = sequence if sequence is not None else (1 << 62)
        selected.append((occurred_sort, knowledge_sort, sequence_sort, _record_id(record), index, record))
    selected.sort(key=lambda item: item[:5])
    return [item[-1] for item in selected]


__all__ = [
    "SCHEMA",
    "event_time_us",
    "knowledge_sequence",
    "knowledge_time_us",
    "replay_bitemporal",
]
