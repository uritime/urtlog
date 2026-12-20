"""Bounded deterministic agent context queries over URTLog records (LOG-015).

Queries select records by URN, URI, URT and correlation identifiers, then apply
explicit record and token budgets.  The result carries deterministic provenance
and never calls an LLM or network service.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
import fnmatch
import json
from typing import Any, Iterable, Mapping

SCHEMA = "uritime.urtlog.agent-context/v1"


class ContextLimitError(ValueError):
    """Invalid context limit or query input."""


@dataclass(frozen=True)
class ContextLimits:
    max_records: int = 50
    max_tokens: int = 4000

    def __post_init__(self) -> None:
        for label, value in (("max_records", self.max_records), ("max_tokens", self.max_tokens)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ContextLimitError(f"{label} must be a positive integer")
        if self.max_records > 1000:
            raise ContextLimitError("max_records must not exceed 1000")
        if self.max_tokens > 10_000_000:
            raise ContextLimitError("max_tokens exceeds the bounded context ceiling")


def estimate_tokens(value: Any) -> int:
    """Deterministic local token estimate (UTF-8 bytes / 4, minimum 1)."""
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return max(1, (len(raw.encode("utf-8")) + 3) // 4)


def _metadata(record: Mapping[str, Any]) -> Mapping[str, Any]:
    value = record.get("metadata")
    return value if isinstance(value, Mapping) else {}


def _uri_raw(record: Mapping[str, Any]) -> str:
    uri = record.get("uri")
    if isinstance(uri, str):
        return uri
    if isinstance(uri, Mapping):
        raw = uri.get("raw")
        if isinstance(raw, str):
            return raw
    return ""


def _op_path(record: Mapping[str, Any]) -> str:
    uri = record.get("uri")
    if isinstance(uri, Mapping):
        value = uri.get("op_path")
        if isinstance(value, str):
            return value
    return ""


def _refs(record: Mapping[str, Any], field: str) -> list[Mapping[str, Any]]:
    value = record.get(field)
    if not isinstance(value, (list, tuple)):
        return []
    return [item for item in value if isinstance(item, Mapping)]


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _parse_time(value: Any) -> int | None:
    direct = _int_or_none(value)
    if direct is not None:
        return direct
    if isinstance(value, str) and value.strip():
        from .dsl import parse_utc_us

        try:
            return parse_utc_us(value.strip())
        except (TypeError, ValueError, OverflowError):
            return None
    return None


def _event_time_us(record: Mapping[str, Any]) -> int | None:
    urt = record.get("urt")
    candidates: list[Any] = []
    if isinstance(urt, Mapping):
        candidates.extend((urt.get("at_us"), urt.get("at")))
    candidates.extend((
        record.get("event_time_us"),
        record.get("occurred_at_us"),
        record.get("occurred_at"),
        record.get("at_us"),
        record.get("at"),
        _metadata(record).get("event_time_us"),
    ))
    for candidate in candidates:
        parsed = _parse_time(candidate)
        if parsed is not None:
            return parsed
    return None


def _knowledge_time_us(record: Mapping[str, Any]) -> int | None:
    meta = _metadata(record)
    for candidate in (
        record.get("knowledge_time_us"),
        record.get("recorded_at_us"),
        record.get("knowledge_time"),
        record.get("recorded_at"),
        meta.get("knowledge_time_us"),
        meta.get("recorded_at_us"),
        meta.get("knowledge_time"),
        meta.get("recorded_at"),
    ):
        parsed = _parse_time(candidate)
        if parsed is not None:
            return parsed
    return None


def _correlation_id(record: Mapping[str, Any]) -> str | None:
    meta = _metadata(record)
    for value in (
        record.get("correlation_id"),
        meta.get("correlation_id"),
        record.get("parent_run_id"),
        record.get("run_id"),
    ):
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _match_urn(record: Mapping[str, Any], query: str) -> bool:
    for field in ("inputs", "outputs"):
        for ref in _refs(record, field):
            urn = ref.get("urn")
            res_path = ref.get("res_path")
            if isinstance(urn, str) and (urn == query or fnmatch.fnmatchcase(urn, query)):
                return True
            if isinstance(res_path, str) and (
                res_path == query or (query.startswith("res/") and res_path.startswith(query))
            ):
                return True
    return False


def _match_uri(record: Mapping[str, Any], query: str) -> bool:
    raw, path = _uri_raw(record), _op_path(record)
    if query == raw or query == path:
        return True
    if any(ch in query for ch in "*?["):
        return fnmatch.fnmatchcase(raw, query) or fnmatch.fnmatchcase(path, query)
    return False


def _match_urt(record: Mapping[str, Any], query: str) -> bool:
    urt = record.get("urt")
    if isinstance(urt, Mapping):
        for key in ("urt_uri", "time_path", "at"):
            value = urt.get(key)
            if isinstance(value, str) and (value == query or (key == "time_path" and value.startswith(query))):
                return True
    return False


def _match_correlation(record: Mapping[str, Any], query: str) -> bool:
    if _correlation_id(record) == query:
        return True
    if record.get("causation_id") == query:
        return True
    return record.get("run_id") == query or record.get("parent_run_id") == query


def _record_id(record: Mapping[str, Any]) -> str:
    value = record.get("event_id")
    return value.strip() if isinstance(value, str) and value.strip() else ""


def _match_record(record: Mapping[str, Any], filters: Mapping[str, Any]) -> list[str]:
    matched: list[str] = []
    if filters.get("urn") is not None:
        if not _match_urn(record, filters["urn"]):
            return []
        matched.append("urn")
    if filters.get("uri") is not None:
        if not _match_uri(record, filters["uri"]):
            return []
        matched.append("uri")
    if filters.get("urt") is not None:
        if not _match_urt(record, filters["urt"]):
            return []
        matched.append("urt")
    if filters.get("correlation") is not None:
        if not _match_correlation(record, filters["correlation"]):
            return []
        matched.append("correlation")
    return matched or ["all"]


def build_agent_context(
    records: Iterable[Mapping[str, Any]],
    *,
    urn: str | None = None,
    uri: str | None = None,
    urt: str | None = None,
    correlation: str | None = None,
    limits: ContextLimits | None = None,
    token_counter: Any = None,
) -> dict[str, Any]:
    """Select bounded, deterministic context with per-item provenance."""
    for label, value in (("urn", urn), ("uri", uri), ("urt", urt), ("correlation", correlation)):
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise ContextLimitError(f"{label} must be a non-empty string or None")
    effective_limits = limits or ContextLimits()
    if not isinstance(effective_limits, ContextLimits):
        raise ContextLimitError("limits must be a ContextLimits instance")
    counter = estimate_tokens if token_counter is None else token_counter
    if not callable(counter):
        raise ContextLimitError("token_counter must be callable")
    filters = {
        key: value.strip() if isinstance(value, str) else value
        for key, value in (("urn", urn), ("uri", uri), ("urt", urt), ("correlation", correlation))
        if value is not None
    }

    candidates: list[tuple[int, int, int, str, int, Mapping[str, Any], list[str]]] = []
    for index, record in enumerate(records):
        if not isinstance(record, Mapping):
            raise ContextLimitError("records must be mappings")
        matched = _match_record(record, filters)
        if not matched:
            continue
        event_us = _event_time_us(record) or 0
        knowledge_us = _knowledge_time_us(record) or 0
        seq = _int_or_none(record.get("seq"))
        seq_sort = seq if seq is not None else (1 << 62)
        candidates.append((event_us, knowledge_us, seq_sort, _record_id(record), index, record, matched))
    candidates.sort(key=lambda item: (item[0], item[1], item[2], item[3], item[4]))

    included: list[dict[str, Any]] = []
    omitted = 0
    used_tokens = 0
    truncated = False
    for event_us, knowledge_us, _seq_sort, event_id, index, record, matched in candidates:
        if len(included) >= effective_limits.max_records:
            omitted += 1
            truncated = True
            continue
        provenance = {
            "event_id": event_id,
            "input_index": index,
            "event_time_us": event_us,
            "knowledge_time_us": knowledge_us or None,
            "correlation_id": _correlation_id(record),
            "matched": matched,
        }
        item = {"record": copy.deepcopy(dict(record)), "provenance": provenance}
        tokens = int(counter(item))
        if tokens < 0:
            raise ContextLimitError("token counter must return a non-negative integer")
        if used_tokens + tokens > effective_limits.max_tokens:
            truncated = True
            omitted += 1
            continue
        included.append(item)
        used_tokens += tokens

    return {
        "schema": SCHEMA,
        "query": filters,
        "limits": {
            "max_records": effective_limits.max_records,
            "max_tokens": effective_limits.max_tokens,
        },
        "total_matches": len(candidates),
        "included_count": len(included),
        "omitted_count": omitted,
        "truncated": truncated,
        "estimated_tokens": used_tokens,
        "items": included,
        "provenance": {
            "filters": filters,
            "ordering": "event_time,knowledge_time,seq,event_id,input_index",
            "estimation": "utf8_json_bytes_div_4",
            "no_llm": True,
        },
    }


__all__ = [
    "ContextLimitError",
    "ContextLimits",
    "SCHEMA",
    "build_agent_context",
    "estimate_tokens",
]
