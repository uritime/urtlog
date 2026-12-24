"""Strict allowed-metadata schema and file-state event helper for benchmark logs (UL-01)."""
from __future__ import annotations

import hashlib
import math
import re
from typing import Any

SCHEMA = "uritime.urtlog.benchmark-metadata/v1"

ALLOWED_FIELDS = frozenset(
    {
        "schema",
        "event_id",
        "kind",
        "run_id",
        "case_id",
        "attempt",
        "observed_at",
        "status",
        "latency_ms",
        "exit_code",
        "model_id",
        "revision",
        "scope",
        "input_urn",
        "output_urn",
        "file_path_hash",
        "state",
        "previous_sha256",
        "content_sha256",
        "byte_size",
    }
)

FORBIDDEN_KEYS = frozenset(
    {
        "prompt",
        "prompts",
        "code",
        "source_code",
        "content",
        "raw_content",
        "body",
        "raw_body",
        "diff",
        "patch",
        "transcript",
        "audio",
        "recording",
        "video",
        "delegated_link",
        "delegate_url",
        "magic_link",
        "token",
        "secret",
        "password",
        "authorization",
        "cookie",
    }
)

_ALLOWED_KINDS = frozenset({"benchmark_attempt", "file_state", "decision_summary"})
_ALLOWED_FILE_STATES = frozenset({"created", "modified", "deleted"})
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
_SENSITIVE_VALUE_RE = re.compile(
    r"(?:bearer\s+\S+|[?&](?:token|key|sig|signature|auth|code)=|delegat(?:e|ed)[-_]?(?:link|url)|https?://[^/\s]+@)",
    re.IGNORECASE,
)
_CODE_OR_PROMPT_RE = re.compile(r"(?:\bdef\s+\w+\s*\(|\bclass\s+\w+[:(]|\bfunction\s+\w+\s*\(|\n)")


def _check_str(key: str, value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{key} must be a non-empty string")
    if _SENSITIVE_VALUE_RE.search(value):
        raise ValueError(f"{key} contains forbidden delegated link or credential pattern")
    if _CODE_OR_PROMPT_RE.search(value):
        raise ValueError(f"{key} contains forbidden multi-line prompt or code content")
    return value


def _check_sha256(key: str, value: Any) -> str:
    if not isinstance(value, str) or _SHA256_RE.fullmatch(value) is None:
        raise ValueError(f"{key} must be a 64-character lowercase SHA-256 hex digest")
    return value


def validate_benchmark_metadata(record: dict[str, Any]) -> dict[str, Any]:
    """Validate one benchmark log record against the closed metadata allowlist."""
    if not isinstance(record, dict):
        raise ValueError("benchmark metadata record must be a dict")
    forbidden_present = FORBIDDEN_KEYS.intersection(k.lower() for k in record if isinstance(k, str))
    if forbidden_present:
        raise ValueError(f"forbidden benchmark metadata keys: {sorted(forbidden_present)}")
    unknown = set(record) - ALLOWED_FIELDS
    if unknown:
        raise ValueError(f"disallowed benchmark metadata keys: {sorted(unknown)}")
    if record.get("schema") != SCHEMA:
        raise ValueError(f"schema must equal {SCHEMA!r}")
    for required in ("event_id", "kind", "run_id", "case_id", "observed_at"):
        _check_str(required, record.get(required))
    kind = record["kind"]
    if kind not in _ALLOWED_KINDS:
        raise ValueError(f"unsupported kind {kind!r}")
    if "attempt" in record:
        attempt = record["attempt"]
        if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
            raise ValueError("attempt must be an integer >= 1")
    if "exit_code" in record:
        exit_code = record["exit_code"]
        if isinstance(exit_code, bool) or not isinstance(exit_code, int):
            raise ValueError("exit_code must be an integer")
    if "latency_ms" in record:
        latency = record["latency_ms"]
        if isinstance(latency, bool) or not isinstance(latency, (int, float)) or not math.isfinite(float(latency)) or float(latency) < 0:
            raise ValueError("latency_ms must be a finite non-negative number")
    if "byte_size" in record:
        size = record["byte_size"]
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValueError("byte_size must be a non-negative integer")
    for sha_key in ("file_path_hash", "previous_sha256", "content_sha256"):
        if sha_key in record and record[sha_key] is not None:
            _check_sha256(sha_key, record[sha_key])
    for str_key in ("status", "model_id", "revision", "scope", "input_urn", "output_urn"):
        if str_key in record and record[str_key] is not None:
            _check_str(str_key, record[str_key])
    if kind == "file_state":
        if record.get("state") not in _ALLOWED_FILE_STATES:
            raise ValueError("file_state event requires state in {'created', 'modified', 'deleted'}")
        _check_sha256("file_path_hash", record.get("file_path_hash"))
        if record["state"] != "deleted":
            _check_sha256("content_sha256", record.get("content_sha256"))
    elif "state" in record and record["state"] not in _ALLOWED_FILE_STATES:
        raise ValueError(f"invalid state {record['state']!r}")
    return dict(record)


def build_file_state_event(
    *,
    event_id: str,
    run_id: str,
    case_id: str,
    attempt: int,
    file_path: str,
    state: str,
    observed_at: str,
    previous_sha256: str | None = None,
    content_sha256: str | None = None,
    byte_size: int = 0,
    scope: str = "benchmark",
) -> dict[str, Any]:
    """Emit an auditable file-state change event without copying file contents or raw paths."""
    if not isinstance(file_path, str) or not file_path:
        raise ValueError("file_path must be a non-empty string")
    path_hash = hashlib.sha256(file_path.encode("utf-8")).hexdigest()
    event: dict[str, Any] = {
        "schema": SCHEMA,
        "event_id": event_id,
        "kind": "file_state",
        "run_id": run_id,
        "case_id": case_id,
        "attempt": attempt,
        "observed_at": observed_at,
        "scope": scope,
        "file_path_hash": path_hash,
        "state": state,
        "byte_size": byte_size,
    }
    if previous_sha256 is not None:
        event["previous_sha256"] = previous_sha256
    if content_sha256 is not None:
        event["content_sha256"] = content_sha256
    return validate_benchmark_metadata(event)
