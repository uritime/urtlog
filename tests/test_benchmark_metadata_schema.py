"""Fixture and regression tests for benchmark allowed-metadata schema (UL-01)."""
from __future__ import annotations

import copy
import hashlib

import pytest

from urtlog.benchmark_log_schema import (
    SCHEMA,
    build_file_state_event,
    validate_benchmark_metadata,
)


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def test_benchmark_log_fixture_and_file_state_audit_without_file_copy() -> None:
    attempt_event = validate_benchmark_metadata(
        {
            "schema": SCHEMA,
            "event_id": "evt-001",
            "kind": "benchmark_attempt",
            "run_id": "run-20261224",
            "case_id": "case-01",
            "attempt": 1,
            "observed_at": "2026-12-24T09:00:00Z",
            "status": "passed",
            "latency_ms": 12.5,
            "exit_code": 0,
            "model_id": "qwen-4b",
            "revision": "f6fa6db83da72637ed3e8fc706cf36743c92c922",
            "scope": "benchmark",
            "input_urn": "urn:urtlog:bench:input:case-01",
            "output_urn": "urn:urtlog:bench:output:case-01:a1",
        }
    )
    assert attempt_event["kind"] == "benchmark_attempt"

    raw_path = "/workspace/secret-project/src/billing.py"
    v1 = _sha("v1")
    v2 = _sha("v2")
    created = build_file_state_event(
        event_id="evt-002",
        run_id="run-20261224",
        case_id="case-01",
        attempt=1,
        file_path=raw_path,
        state="created",
        observed_at="2026-12-24T09:00:01Z",
        content_sha256=v1,
        byte_size=128,
    )
    modified = build_file_state_event(
        event_id="evt-003",
        run_id="run-20261224",
        case_id="case-01",
        attempt=1,
        file_path=raw_path,
        state="modified",
        observed_at="2026-12-24T09:00:02Z",
        previous_sha256=v1,
        content_sha256=v2,
        byte_size=144,
    )
    deleted = build_file_state_event(
        event_id="evt-004",
        run_id="run-20261224",
        case_id="case-01",
        attempt=1,
        file_path=raw_path,
        state="deleted",
        observed_at="2026-12-24T09:00:03Z",
        previous_sha256=v2,
        byte_size=0,
    )
    assert created["file_path_hash"] == modified["file_path_hash"] == deleted["file_path_hash"]
    assert raw_path not in str(created)
    assert created["content_sha256"] == modified["previous_sha256"]
    assert modified["content_sha256"] == deleted["previous_sha256"]
    assert "content" not in modified


@pytest.mark.parametrize(
    ("bad_key", "bad_val"),
    [
        ("prompt", "summarize this"),
        ("code", "def secret(): pass"),
        ("delegated_link", "https://example.test/magic"),
        ("recording", "audio.wav"),
        ("audio", "pcm16"),
        ("token", "abc"),
        ("unexpected_field", "x"),
        ("status", "https://example.test/delegate?token=secret"),
        ("status", "Bearer abc.def.ghi"),
        ("status", "def foo():\n    return 1"),
        ("attempt", True),
        ("latency_ms", float("nan")),
        ("byte_size", -1),
    ],
)
def test_forbidden_prompts_code_links_recordings_and_bad_types_rejected(
    bad_key: str, bad_val: object
) -> None:
    base = {
        "schema": SCHEMA,
        "event_id": "evt-bad",
        "kind": "benchmark_attempt",
        "run_id": "run-1",
        "case_id": "case-1",
        "attempt": 1,
        "observed_at": "2026-12-24T09:00:00Z",
        "status": "ok",
    }
    before = copy.deepcopy(base)
    base[bad_key] = bad_val
    with pytest.raises(ValueError):
        validate_benchmark_metadata(base)
    assert before["status"] == "ok"
