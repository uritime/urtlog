"""Append-only correction and supersession helpers for URTLog (LOG-010).

Facts are never overwritten.  A correction or supersession is a new record
that links to the original event through ``causation_id`` and structured
metadata.  Resolution returns derived views while keeping the source history
unchanged.
"""
from __future__ import annotations

import copy
from typing import Any, Iterable, Mapping

from .bitemporal import knowledge_sequence, knowledge_time_us
from .dsl import SCHEMA as RECORD_SCHEMA, format_utc_us

CORRECTION_SCHEMA = "uritime.urtlog.correction/v1"
SUPERSESSION_SCHEMA = "uritime.urtlog.supersession/v1"
RESOLUTION_SCHEMA = "uritime.urtlog.corrections/v1"


def _mapping(record: Any) -> Mapping[str, Any]:
    if isinstance(record, Mapping):
        return record
    to_dict = getattr(record, "to_dict", None)
    if callable(to_dict):
        value = to_dict()
        if isinstance(value, Mapping):
            return value
    raise TypeError("record must be a mapping or provide to_dict()")


def _required_text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty string")
    return value.strip()


def _target_id(original: Mapping[str, Any]) -> str:
    return _required_text(original.get("event_id"), "original.event_id")


def _record_time(original: Mapping[str, Any], at_us: int | None) -> dict[str, Any]:
    urt = copy.deepcopy(dict(original.get("urt") or {}))
    if at_us is not None:
        if isinstance(at_us, bool) or not isinstance(at_us, int) or at_us < 0:
            raise ValueError("at_us must be a non-negative integer microsecond timestamp")
        urt["at_us"] = at_us
        urt["at"] = format_utc_us(at_us)
    return urt


def _derived_record(
    original_record: Any,
    *,
    event_id: str,
    actor: str,
    at_us: int | None,
    metadata: Mapping[str, Any] | None,
    operation_key: str,
    operation_value: Mapping[str, Any],
    summary: str,
) -> dict[str, Any]:
    original = _mapping(original_record)
    target = _target_id(original)
    if not isinstance(event_id, str) or not event_id.strip():
        raise ValueError("event_id must be a non-empty string")
    copied = copy.deepcopy(dict(original))
    copied["schema"] = copied.get("schema") or RECORD_SCHEMA
    copied["event_id"] = event_id.strip()
    copied["kind"] = "log"
    copied["status"] = "succeeded"
    copied["stage"] = "completed"
    copied["log_type"] = "audit"
    copied["causation_id"] = target
    copied["actor"] = actor or "system"
    copied["summary"] = summary
    copied["urt"] = _record_time(original, at_us)
    new_metadata = copy.deepcopy(dict(metadata or {}))
    new_metadata[operation_key] = copy.deepcopy(dict(operation_value))
    copied["metadata"] = new_metadata
    copied.pop("dsl", None)
    return copied


def make_correction(
    original: Any,
    *,
    event_id: str,
    corrected: Mapping[str, Any],
    reason: str,
    actor: str = "system",
    at_us: int | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a new correction record without mutating ``original``."""
    if not isinstance(corrected, Mapping):
        raise ValueError("corrected must be a mapping of fields")
    target = _target_id(_mapping(original))
    reason_text = _required_text(reason, "reason")
    operation = {
        "schema": CORRECTION_SCHEMA,
        "target_event_id": target,
        "corrected": copy.deepcopy(dict(corrected)),
        "reason": reason_text,
    }
    return _derived_record(
        original,
        event_id=event_id,
        actor=actor,
        at_us=at_us,
        metadata=metadata,
        operation_key="correction",
        operation_value=operation,
        summary=f"CORRECTION {target}: {reason_text}",
    )


def make_supersession(
    original: Any,
    *,
    event_id: str,
    reason: str,
    actor: str = "system",
    at_us: int | None = None,
    replacement_event_id: str | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a new supersession record without mutating ``original``."""
    target = _target_id(_mapping(original))
    reason_text = _required_text(reason, "reason")
    if replacement_event_id is not None:
        replacement_event_id = _required_text(replacement_event_id, "replacement_event_id")
    operation = {
        "schema": SUPERSESSION_SCHEMA,
        "target_event_id": target,
        "reason": reason_text,
        "replacement_event_id": replacement_event_id,
    }
    return _derived_record(
        original,
        event_id=event_id,
        actor=actor,
        at_us=at_us,
        metadata=metadata,
        operation_key="supersession",
        operation_value=operation,
        summary=f"SUPERSESSION {target}: {reason_text}",
    )


def _operation(record: Mapping[str, Any]) -> tuple[str, Mapping[str, Any]] | None:
    metadata = record.get("metadata")
    if not isinstance(metadata, Mapping):
        return None
    for key in ("correction", "supersession"):
        value = metadata.get(key)
        if isinstance(value, Mapping) and isinstance(value.get("target_event_id"), str):
            return key, value
    return None


def _ordering_key(record: Mapping[str, Any], index: int) -> tuple[int, int, int, str, int]:
    operation = _operation(record)
    explicit_sequence = None
    if operation is not None:
        explicit_sequence = operation[1].get("sequence")
    if isinstance(explicit_sequence, bool) or not isinstance(explicit_sequence, int):
        metadata = record.get("metadata")
        candidate = metadata.get("sequence") if isinstance(metadata, Mapping) else None
        if isinstance(candidate, bool) or not isinstance(candidate, int):
            candidate = record.get("sequence")
        explicit_sequence = candidate if isinstance(candidate, int) and not isinstance(candidate, bool) else None
    if explicit_sequence is not None:
        order = explicit_sequence
    else:
        known = knowledge_time_us(record)
        if known is None:
            known = knowledge_sequence(record)
        order = known if known is not None else index
    known = knowledge_time_us(record)
    sequence = knowledge_sequence(record)
    return (
        0 if explicit_sequence is not None or known is not None or sequence is not None else 1,
        order if isinstance(order, int) else index,
        sequence if sequence is not None else index,
        str(record.get("event_id") or ""),
        index,
    )


def resolve_corrections(records: Iterable[Any]) -> dict[str, Any]:
    """Resolve append-only corrections/supersessions into a deterministic effective view."""
    items = [(index, _mapping(record)) for index, record in enumerate(records)]
    corrections: list[tuple[tuple[int, int, int, str, int], Mapping[str, Any]]] = []
    originals: dict[str, dict[str, Any]] = {}
    for index, record in items:
        operation = _operation(record)
        if operation is not None:
            corrections.append((_ordering_key(record, index), record))
        else:
            event_id = record.get("event_id")
            if isinstance(event_id, str) and event_id.strip():
                originals[event_id.strip()] = copy.deepcopy(dict(record))

    effective: dict[str, dict[str, Any]] = {key: copy.deepcopy(value) for key, value in originals.items()}
    history: dict[str, list[dict[str, Any]]] = {}
    orphans: list[dict[str, Any]] = []
    summary: list[dict[str, Any]] = []

    for _key, record in sorted(corrections, key=lambda item: item[0]):
        operation_key, operation = _operation(record)  # type: ignore[misc]
        target = str(operation["target_event_id"]).strip()
        event_id = str(record.get("event_id") or "").strip()
        entry: dict[str, Any] = {
            "event_id": event_id,
            "kind": operation_key,
            "reason": operation.get("reason"),
        }
        if operation_key == "correction":
            corrected = operation.get("corrected")
            entry["corrected_fields"] = sorted(corrected) if isinstance(corrected, Mapping) else []
        elif operation_key == "supersession":
            entry["replacement_event_id"] = operation.get("replacement_event_id")
        history.setdefault(target, []).append(entry)
        summary.append({"event_id": event_id, "target_event_id": target, "kind": operation_key})
        if target not in effective:
            orphans.append({"event_id": event_id, "target_event_id": target, "kind": operation_key})
            continue
        if operation_key == "correction" and isinstance(operation.get("corrected"), Mapping):
            for field, value in operation["corrected"].items():
                if field == "event_id":
                    continue
                effective[target][str(field)] = copy.deepcopy(value)
            effective[target]["corrected"] = True
        elif operation_key == "supersession":
            effective[target]["superseded"] = True
            replacement = operation.get("replacement_event_id")
            if isinstance(replacement, str) and replacement.strip():
                effective[target]["superseded_by"] = replacement.strip()
            else:
                effective[target]["superseded_by"] = event_id

    return {
        "schema": RESOLUTION_SCHEMA,
        "events_processed": len(items),
        "effective": effective,
        "history": {key: history[key] for key in sorted(history)},
        "orphans": sorted(orphans, key=lambda item: (item["event_id"], item["target_event_id"])),
        "corrections": sorted(summary, key=lambda item: (item["target_event_id"], item["event_id"])),
    }


def correction_chain(records: Iterable[Any], target_event_id: str) -> list[dict[str, Any]]:
    """Return the ordered correction/supersession entries for one target event."""
    target = _required_text(target_event_id, "target_event_id")
    items = [(index, _mapping(record)) for index, record in enumerate(records)]
    found = []
    for index, record in items:
        operation = _operation(record)
        if operation is None or str(operation[1].get("target_event_id")).strip() != target:
            continue
        key = _ordering_key(record, index)
        found.append((key, {
            "event_id": str(record.get("event_id") or ""),
            "kind": operation[0],
            "reason": operation[1].get("reason"),
            "metadata": copy.deepcopy(dict(operation[1])),
        }))
    return [entry for _key, entry in sorted(found, key=lambda item: item[0])]


__all__ = [
    "CORRECTION_SCHEMA",
    "RESOLUTION_SCHEMA",
    "SUPERSESSION_SCHEMA",
    "correction_chain",
    "make_correction",
    "make_supersession",
    "resolve_corrections",
]
