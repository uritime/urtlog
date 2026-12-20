"""LOG-014 payload-free OpenTelemetry mapping regression tests."""
from __future__ import annotations

import json

import pytest

from urtlog.otel import (
    EXPORT_SCHEMA,
    SPAN_SCHEMA,
    export_trace_span,
    export_trace_spans,
    trace_span_for_record,
)


def _record(event_id: str = "evt-1", **extra):
    record = {
        "event_id": event_id,
        "kind": "log",
        "source": "test",
        "status": "succeeded",
        "stage": "completed",
        "log_type": "lifecycle",
        "uri": {"raw": "proc://svc/jobs/run", "op_path": "op/proc/svc/jobs/run"},
        "urt": {"at_us": 1_700_000_000_000_000, "start_us": 1_700_000_000_000_000, "end_us": 1_700_000_000_500_000},
        "summary": "payload SECRET-VALUE should never leak",
        "metadata": {"password": "test-password-placeholder", "correlation_id": "corr-1"},
        "inputs": [{"urn": "urn:secret:payload"}],
        "causation_id": "parent-event",
    }
    record.update(extra)
    return record


def test_span_mapping_is_deterministic_and_payload_free():
    record = _record()
    span = trace_span_for_record(record, service_name="urtlog-test")
    assert span == trace_span_for_record(record, service_name="urtlog-test")
    assert span["schema"] == SPAN_SCHEMA
    assert len(span["trace_id"]) == 32 and all(ch in "0123456789abcdef" for ch in span["trace_id"])
    assert len(span["span_id"]) == 16 and all(ch in "0123456789abcdef" for ch in span["span_id"])
    assert span["parent_span_id"] is not None and len(span["parent_span_id"]) == 16
    assert span["name"] == "op/proc/svc/jobs/run"
    assert span["start_time_unix_nano"] == 1_700_000_000_000_000 * 1000
    assert span["end_time_unix_nano"] == 1_700_000_000_500_000 * 1000
    assert span["status"] == {"code": "OK"}
    serialized = json.dumps(span, sort_keys=True)
    assert "SECRET-VALUE" not in serialized
    assert "test-password-placeholder" not in serialized
    assert "urn:secret:payload" not in serialized
    assert "metadata" not in span["attributes"]
    assert not any(key in span["attributes"] for key in ("summary", "inputs", "outputs", "metadata"))
    assert "urtlog.summary_sha256" in span["attributes"]


def test_status_mapping_parent_ids_and_explicit_hex_ids():
    failed = trace_span_for_record(_record("evt-fail", status="failed", causation_id=None, parent_run_id=None))
    assert failed["status"] == {"code": "ERROR"}
    unknown = trace_span_for_record(_record("evt-unknown", status="queued"))
    assert unknown["status"] == {"code": "UNSET"}
    explicit = trace_span_for_record(_record(trace_id="a" * 32, span_id="b" * 16, parent_span_id="c" * 16))
    assert explicit["trace_id"] == "a" * 32
    assert explicit["span_id"] == "b" * 16
    assert explicit["parent_span_id"] == "c" * 16
    assert trace_span_for_record(_record("evt-2"))["span_id"] != trace_span_for_record(_record("evt-1"))["span_id"]


def test_optional_exporters_isolate_failures():
    received = []
    result = export_trace_span(_record(), received.append)
    assert result["schema"] == EXPORT_SCHEMA
    assert result["exported"] == 1 and result["failed"] == 0
    assert received[0]["schema"] == SPAN_SCHEMA

    def flaky(span):
        if span["attributes"]["urtlog.event_id"] == "e2":
            raise RuntimeError("collector down")

    summary = export_trace_spans([_record("e1"), _record("e2"), _record("e3")], flaky)
    assert summary["exported"] == 2
    assert summary["failed"] == 1
    assert summary["failures"][0]["index"] == 1

    with pytest.raises(TypeError):
        export_trace_span(_record(), "not-callable")
    with pytest.raises(TypeError):
        export_trace_spans([_record()], "not-callable")
    with pytest.raises(TypeError):
        trace_span_for_record("not-a-record")
