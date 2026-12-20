"""Deterministic causality audit for URTLog event records (LOG-007).

The helpers are read-only and work on canonical record mappings (for example
``UrtEventRecord.to_dict()`` or rows returned by ``UrtLogStore.query``).  They
do not require a database schema migration and never mutate their inputs.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable, Mapping

SCHEMA = "uritime.urtlog.causality-audit/v1"


def _record_mapping(record: Any) -> Mapping[str, Any]:
    if isinstance(record, Mapping):
        return record
    to_dict = getattr(record, "to_dict", None)
    if callable(to_dict):
        value = to_dict()
        if isinstance(value, Mapping):
            return value
    raise TypeError("record must be a mapping or provide to_dict()")


def _metadata(record: Mapping[str, Any]) -> Mapping[str, Any]:
    value = record.get("metadata")
    return value if isinstance(value, Mapping) else {}


def _uri_raw(record: Mapping[str, Any]) -> str | None:
    uri = record.get("uri")
    if isinstance(uri, str) and uri.strip():
        return uri.strip()
    if isinstance(uri, Mapping):
        raw = uri.get("raw")
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return None


def _nonempty_str(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def record_correlation_id(record: Any) -> str | None:
    """Return explicit correlation id, falling back to parent/run lineage."""
    mapping = _record_mapping(record)
    meta = _metadata(mapping)
    for value in (
        mapping.get("correlation_id"),
        meta.get("correlation_id"),
        mapping.get("parent_run_id"),
        mapping.get("run_id"),
        meta.get("run_id"),
    ):
        text = _nonempty_str(value)
        if text is not None:
            return text
    return None


def record_causation_id(record: Any) -> str | None:
    mapping = _record_mapping(record)
    return _nonempty_str(mapping.get("causation_id")) or _nonempty_str(_metadata(mapping).get("causation_id"))


def record_aggregate_identity(record: Any) -> tuple[str | None, int | None]:
    """Return ``(aggregate_id, sequence)`` without inventing a sequence from global order."""
    mapping = _record_mapping(record)
    meta = _metadata(mapping)
    aggregate = (
        _nonempty_str(mapping.get("aggregate_id"))
        or _nonempty_str(meta.get("aggregate_id"))
        or _nonempty_str(meta.get("aggregate"))
        or _uri_raw(mapping)
    )
    sequence = None
    for value in (
        mapping.get("aggregate_sequence"),
        meta.get("aggregate_sequence"),
        mapping.get("sequence"),
        meta.get("sequence"),
    ):
        sequence = _int_or_none(value)
        if sequence is not None:
            break
    return aggregate, sequence


def audit_causality(records: Iterable[Any]) -> dict[str, Any]:
    """Audit correlation/causation/aggregate consistency and list orphan records.

    Causation references are event ids.  Parent-run references are run ids.
    Results are sorted so the report is identical for the same record set.
    """
    items = [(record, _record_mapping(record)) for record in records]
    event_ids = {
        text for _raw, mapping in items
        if (text := _nonempty_str(mapping.get("event_id"))) is not None
    }
    run_ids = {
        text for _raw, mapping in items
        if (text := _nonempty_str(mapping.get("run_id"))) is not None
    }
    correlations: dict[str, list[str]] = defaultdict(list)
    missing_correlation: list[str] = []
    orphans: list[dict[str, Any]] = []
    aggregates: dict[str, list[tuple[int, str]]] = defaultdict(list)

    for raw, mapping in items:
        event_id = _nonempty_str(mapping.get("event_id")) or ""
        correlation = record_correlation_id(mapping)
        if correlation is None:
            if event_id:
                missing_correlation.append(event_id)
        elif event_id:
            correlations[correlation].append(event_id)

        causation = record_causation_id(mapping)
        if causation is not None and causation not in event_ids:
            orphans.append({
                "event_id": event_id,
                "field": "causation_id",
                "reference": causation,
                "reason": "missing_causation_target",
            })
        parent_run = _nonempty_str(mapping.get("parent_run_id"))
        if parent_run is not None and parent_run not in run_ids and parent_run not in event_ids:
            orphans.append({
                "event_id": event_id,
                "field": "parent_run_id",
                "reference": parent_run,
                "reason": "missing_parent_run",
            })

        aggregate_id, sequence = record_aggregate_identity(mapping)
        if aggregate_id is not None and sequence is not None and event_id:
            aggregates[aggregate_id].append((sequence, event_id))
        _ = raw

    aggregate_anomalies: dict[str, dict[str, Any]] = {}
    for aggregate_id in sorted(aggregates):
        entries = sorted(aggregates[aggregate_id])
        duplicates: dict[str, list[str]] = defaultdict(list)
        for sequence, event_id in entries:
            duplicates[str(sequence)].append(event_id)
        duplicate_map = {key: sorted(value) for key, value in sorted(duplicates.items(), key=lambda pair: int(pair[0])) if len(value) > 1}
        seen_sequences = sorted({sequence for sequence, _ in entries})
        gaps: list[dict[str, Any]] = []
        for previous, current in zip(seen_sequences, seen_sequences[1:]):
            if current - previous > 1:
                gaps.append({
                    "after": previous,
                    "before": current,
                    "missing": list(range(previous + 1, current)),
                })
        if duplicate_map or gaps:
            aggregate_anomalies[aggregate_id] = {
                "duplicates": duplicate_map,
                "gaps": gaps,
                "sequences": seen_sequences,
                "event_ids": [event_id for _sequence, event_id in entries],
            }

    return {
        "schema": SCHEMA,
        "event_count": len(items),
        "correlations": {key: sorted(value) for key, value in sorted(correlations.items())},
        "missing_correlation": sorted(missing_correlation),
        "orphans": sorted(orphans, key=lambda item: (item["event_id"], item["field"], item["reference"])),
        "aggregate_anomalies": aggregate_anomalies,
    }


__all__ = [
    "SCHEMA",
    "audit_causality",
    "record_aggregate_identity",
    "record_causation_id",
    "record_correlation_id",
]
