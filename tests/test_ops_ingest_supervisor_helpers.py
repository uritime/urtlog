"""Unit tests for decomposed adapt_supervisor_events_jsonl helpers."""

from __future__ import annotations

import json
from pathlib import Path

from urtlog.ops_ingest import (
    _collect_tail_jsonl_lines,
    _nonempty_str,
    _normalize_supervisor_status_stage,
    _parse_supervisor_at_us,
    _supervisor_event_id,
    _supervisor_event_to_record,
    _supervisor_event_uri,
    _supervisor_project_inputs_summary,
    adapt_supervisor_events_jsonl,
)


def _sample_loc() -> dict[str, str]:
    return {
        "ip6": "2001:db8::1",
        "location_urn": "urn:wellmanifest:loc:test",
        "host_urn": "urn:wellmanifest:host:test",
    }


def test_text_tail_and_timestamp_helpers(tmp_path: Path) -> None:
    assert _nonempty_str(None, "fallback") == "fallback"
    assert _nonempty_str("   ", "fallback") == "fallback"
    assert _nonempty_str(" ok ", "fallback") == "ok"

    log_file = tmp_path / "events.jsonl"
    log_file.write_text('{"a": 1}\n\n{"a": 2}\n{"a": 3}\n', encoding="utf-8")
    assert len(_collect_tail_jsonl_lines(log_file, limit=0)) == 3
    assert _collect_tail_jsonl_lines(log_file, limit=2) == ['{"a": 2}', '{"a": 3}']

    at_raw, at_us = _parse_supervisor_at_us({"timestamp": "2026-12-21T00:00:00Z"})
    assert at_raw == "2026-12-21T00:00:00Z"
    assert at_us > 0
    empty_raw, now_us = _parse_supervisor_at_us({})
    assert empty_raw == ""
    assert now_us > 0


def test_event_id_uri_status_stage_and_summary_helpers() -> None:
    assert _supervisor_event_id({}, {"eventId": "ev 123"}, "act", "", "raw") == "sup-ev-123"
    assert _supervisor_event_id({"event_id": "sup-99"}, {}, "act", "", "raw") == "sup-99"
    hashed = _supervisor_event_id({}, {}, "act", "t1", "raw")
    assert hashed.startswith("sup-") and len(hashed) == 20

    assert _supervisor_event_uri({"uri": "proc://custom/op"}, "act") == "proc://custom/op"
    assert _supervisor_event_uri({}, "Health Check!") == "proc://subactor/supervisor/event/health-check"

    assert _normalize_supervisor_status_stage({"status": "error", "stage": "verified"}) == (
        "error",
        "failed",
        "verified",
    )
    assert _normalize_supervisor_status_stage({"status": "odd", "stage": "invalid"}) == (
        "odd",
        "unknown",
        "completed",
    )

    inputs, summary = _supervisor_project_inputs_summary({"project": "URT/Log"}, "sync")
    assert inputs[0].urn == "urn:subactor:project:urt-log"
    assert summary == "sync (URT/Log)"
    no_inputs, plain_summary = _supervisor_project_inputs_summary({}, "tick")
    assert no_inputs == ()
    assert plain_summary == "tick"


def test_supervisor_event_to_record_and_adapt_stream(tmp_path: Path) -> None:
    item = {
        "schema": "wellmanifest.supervisor-event/v1",
        "action": "cycle.done",
        "status": "completed",
        "timestamp": "2026-12-21T01:02:03Z",
        "details": {"project": "uribus", "eventId": "evt-7"},
    }
    rec = _supervisor_event_to_record(
        item,
        raw_line=json.dumps(item),
        principal="subactor:supervisor",
        loc=_sample_loc(),
    )
    assert rec.event_id == "sup-evt-7"
    assert rec.status == "succeeded"
    assert rec.metadata["raw_status"] == "completed"

    stream = tmp_path / "sup.jsonl"
    receipt = {
        "schema": "wellmanifest.service-update-receipt/v1",
        "unit": "subactor-supervisor.service",
        "status": "deployed",
        "verifiedAt": "2026-12-21T01:03:00Z",
    }
    stream.write_text(
        '"skip-non-dict"\n' + json.dumps(receipt) + "\n" + json.dumps(item) + "\n",
        encoding="utf-8",
    )
    records = adapt_supervisor_events_jsonl(stream, location_ip6="fd00::1")
    assert len(records) == 2
    assert records[0].event_id.startswith("sup-receipt-")
    assert records[1].event_id == "sup-evt-7"
