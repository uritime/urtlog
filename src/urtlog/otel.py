"""Payload-free deterministic OpenTelemetry trace/span mapping (LOG-014).

Spans carry identifiers, timing, status and safe metadata attributes only.
Raw summaries, metadata payloads, arguments and input/output references are
never copied into span attributes.  Export is an optional injectable callable
so the module has no OpenTelemetry SDK or network dependency.
"""
from __future__ import annotations

import hashlib
from typing import Any, Callable, Iterable, Mapping

SPAN_SCHEMA = "uritime.urtlog.otel-span/v1"
EXPORT_SCHEMA = "uritime.urtlog.otel-export/v1"


def _mapping(record: Any) -> Mapping[str, Any]:
    if isinstance(record, Mapping):
        return record
    to_dict = getattr(record, "to_dict", None)
    if callable(to_dict):
        value = to_dict()
        if isinstance(value, Mapping):
            return value
    raise TypeError("record must be a mapping or provide to_dict()")


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _hex_id(value: Any, length: int, fallback_seed: str) -> str:
    if isinstance(value, str):
        text = value.strip().lower()
        if len(text) == length and all(ch in "0123456789abcdef" for ch in text):
            return text
        if text:
            return _sha256_text(text)[:length]
    return _sha256_text(fallback_seed)[:length]


def _metadata(record: Mapping[str, Any]) -> Mapping[str, Any]:
    value = record.get("metadata")
    return value if isinstance(value, Mapping) else {}


def _uri_field(record: Mapping[str, Any], key: str, fallback: str = "") -> str:
    uri = record.get("uri")
    if isinstance(uri, Mapping) and isinstance(uri.get(key), str):
        return str(uri[key])
    if isinstance(uri, str):
        return uri if key == "raw" else fallback
    return fallback


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _timing(record: Mapping[str, Any]) -> tuple[int, int]:
    urt = record.get("urt")
    at_us = None
    start_us = None
    end_us = None
    if isinstance(urt, Mapping):
        at_us = _int_or_none(urt.get("at_us"))
        start_us = _int_or_none(urt.get("start_us"))
        end_us = _int_or_none(urt.get("end_us"))
    if at_us is None:
        at_us = _int_or_none(record.get("at_us")) or 0
    start = start_us if start_us is not None else at_us
    end = end_us if end_us is not None else at_us
    if end < start:
        end = start
    if start < 0 or end < 0:
        start = max(0, start)
        end = max(0, end)
    return start * 1000, end * 1000


def _status_code(record: Mapping[str, Any]) -> str:
    raw = record.get("status")
    status = raw.strip().lower() if isinstance(raw, str) else ""
    if status in {"failed", "error", "critical", "alert", "rejected", "denied", "revoked", "expired"}:
        return "ERROR"
    if status in {"succeeded", "ok", "done", "approved", "active", "planned", "armed", "fired", "deployed", "completed"}:
        return "OK"
    return "UNSET"


def _trace_seed(record: Mapping[str, Any]) -> str:
    meta = _metadata(record)
    for value in (
        record.get("trace_id"),
        record.get("correlation_id"),
        meta.get("correlation_id"),
        record.get("run_id"),
        record.get("parent_run_id"),
        record.get("event_id"),
    ):
        if isinstance(value, str) and value.strip():
            return value.strip()
    return "urtlog"


def trace_span_for_record(record: Any, *, service_name: str = "urtlog") -> dict[str, Any]:
    """Map one URTLog record to a payload-free deterministic OTel-like span."""
    mapping = _mapping(record)
    event_id = str(mapping.get("event_id") or "")
    trace_id = _hex_id(mapping.get("trace_id"), 32, _trace_seed(mapping))
    span_id = _hex_id(mapping.get("span_id"), 16, event_id or "urtlog")
    parent_seed = mapping.get("parent_span_id") or mapping.get("causation_id") or mapping.get("parent_run_id")
    parent_span_id = None
    if isinstance(parent_seed, str) and parent_seed.strip():
        parent_span_id = _hex_id(mapping.get("parent_span_id"), 16, parent_seed.strip())
    start_ns, end_ns = _timing(mapping)
    op_path = _uri_field(mapping, "op_path") or "urtlog.event"
    summary = mapping.get("summary")
    attributes: dict[str, Any] = {
        "urtlog.event_id": event_id,
        "urtlog.kind": str(mapping.get("kind") or ""),
        "urtlog.source": str(mapping.get("source") or ""),
        "urtlog.stage": str(mapping.get("stage") or ""),
        "urtlog.status": str(mapping.get("status") or ""),
        "urtlog.log_type": str(mapping.get("log_type") or ""),
        "urtlog.op_path": op_path,
    }
    for field in ("run_id", "parent_run_id", "causation_id", "correlation_id"):
        value = mapping.get(field)
        if not isinstance(value, str) or not value.strip():
            value = _metadata(mapping).get(field)
        if isinstance(value, str) and value.strip():
            attributes[f"urtlog.{field}"] = value.strip()
    if isinstance(summary, str) and summary:
        attributes["urtlog.summary_sha256"] = _sha256_text(summary)
    return {
        "schema": SPAN_SCHEMA,
        "service_name": str(service_name),
        "trace_id": trace_id,
        "span_id": span_id,
        "parent_span_id": parent_span_id,
        "name": op_path,
        "start_time_unix_nano": start_ns,
        "end_time_unix_nano": end_ns,
        "status": {"code": _status_code(mapping)},
        "attributes": {key: attributes[key] for key in sorted(attributes)},
    }


def export_trace_span(
    record: Any,
    exporter: Callable[[dict[str, Any]], Any],
    *,
    service_name: str = "urtlog",
) -> dict[str, Any]:
    """Send one mapped span to an injectable exporter."""
    if not callable(exporter):
        raise TypeError("exporter must be callable")
    span = trace_span_for_record(record, service_name=service_name)
    exporter(span)
    return {
        "schema": EXPORT_SCHEMA,
        "exported": 1,
        "failed": 0,
        "trace_id": span["trace_id"],
        "span_id": span["span_id"],
    }


def export_trace_spans(
    records: Iterable[Any],
    exporter: Callable[[dict[str, Any]], Any],
    *,
    service_name: str = "urtlog",
) -> dict[str, Any]:
    """Export mapped spans, counting failures without leaking payloads."""
    if not callable(exporter):
        raise TypeError("exporter must be callable")
    exported = 0
    failures: list[dict[str, Any]] = []
    for index, record in enumerate(records):
        try:
            span = trace_span_for_record(record, service_name=service_name)
            exporter(span)
            exported += 1
        except Exception as exc:  # noqa: BLE001 - isolation per record
            failures.append({"index": index, "error": str(exc)[:256]})
    return {
        "schema": EXPORT_SCHEMA,
        "exported": exported,
        "failed": len(failures),
        "failures": failures,
    }


__all__ = [
    "EXPORT_SCHEMA",
    "SPAN_SCHEMA",
    "export_trace_span",
    "export_trace_spans",
    "trace_span_for_record",
]
