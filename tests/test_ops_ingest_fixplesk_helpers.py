"""Unit tests for decomposed adapt_fixplesk_uribus_jsonl helpers."""

from __future__ import annotations

import json
from pathlib import Path

from urtlog.ops_ingest import (
    _adapt_fixplesk_line,
    _build_fixplesk_log_metadata,
    _normalize_fixplesk_sensor_item,
    _resolve_fixplesk_log_status,
    _resolve_fixplesk_log_summary,
    _resolve_fixplesk_log_uri,
    adapt_fixplesk_uribus_jsonl,
)


def _sample_loc() -> dict[str, str]:
    return {
        "ip6": "2001:db8::1",
        "location_urn": "urn:wellmanifest:loc:test",
        "host_urn": "urn:wellmanifest:host:test",
    }


def test_sensor_uri_status_summary_and_metadata_helpers() -> None:
    mapped = _normalize_fixplesk_sensor_item({"kind": "sensor", "status": "warn", "metadata": {"k": 1}})
    assert mapped["status"] == "degraded"
    assert mapped["metadata"] == {"k": 1, "raw_status": "warn"}

    unchanged = _normalize_fixplesk_sensor_item({"kind": "log", "status": "warn"})
    assert unchanged["status"] == "warn"

    assert _resolve_fixplesk_log_uri({"uri": "proc://fixplesk/custom"}, "scan") == "proc://fixplesk/custom"
    assert _resolve_fixplesk_log_uri({}, "HTTP Check!") == "proc://fixplesk/pentest/http-check"
    assert _resolve_fixplesk_log_uri({}, "") == "proc://fixplesk/security/probe"

    assert _resolve_fixplesk_log_status({"status": "pass"}) == ("pass", "succeeded")
    assert _resolve_fixplesk_log_status({"status": "mystery"}) == ("mystery", "unknown")

    assert _resolve_fixplesk_log_summary(
        {"summary": "  explicit  "}, event_type="e", control="c", target_id="t", uri_raw="proc://u"
    ) == "explicit"
    assert _resolve_fixplesk_log_summary(
        {}, event_type="e", control="c", target_id="", uri_raw="proc://u"
    ) == "e c"
    assert _resolve_fixplesk_log_summary(
        {}, event_type="", control="", target_id="", uri_raw="proc://u"
    ) == "proc://u"

    meta = _build_fixplesk_log_metadata(
        {"schema": "fixplesk.v1"},
        _sample_loc(),
        status="succeeded",
        raw_status="pass",
        event_type="probe",
        control="ctl-1",
        target_id="tgt-1",
    )
    assert meta["raw_status"] == "pass"
    assert meta["event_type"] == "probe"
    assert meta["control"] == "ctl-1"
    assert meta["target_id"] == "tgt-1"
    assert meta["schema"] == "fixplesk.v1"


def test_adapt_fixplesk_line_and_file_limit(tmp_path: Path) -> None:
    loc = _sample_loc()
    assert _adapt_fixplesk_line("   ", 1, principal="fixplesk", loc=loc) is None
    assert _adapt_fixplesk_line("[1, 2]", 1, principal="fixplesk", loc=loc) is None

    envelope = {
        "schema": "uritime.urtlog.record/v2",
        "event_id": "evt-env-1",
        "kind": "sensor",
        "source": "other-source",
        "actor": "fixplesk",
        "urt": {"at_us": 1_700_000_000_000_000},
        "uri": {"raw": "proc://fixplesk/sensor/cpu"},
        "status": "warning",
        "outputs": [{"urn": loc["location_urn"], "role": "output"}],
        "custody": {"commissioned_by": "fixplesk", "executed_by": "fixplesk"},
    }
    env_rec = _adapt_fixplesk_line(json.dumps(envelope), 1, principal="fixplesk", loc=loc)
    assert env_rec is not None
    assert env_rec.source == "fixplesk"
    assert env_rec.status == "degraded"
    assert len([r for r in env_rec.outputs if r.urn == loc["location_urn"]]) == 1

    log_item = {"at": "2026-12-21T10:00:00Z", "event_type": "port.scan", "status": "ok", "target_id": "node-1"}
    log_rec = _adapt_fixplesk_line(json.dumps(log_item), 2, principal="fixplesk", loc=loc)
    assert log_rec is not None
    assert log_rec.status == "succeeded"
    assert log_rec.uri.raw == "proc://fixplesk/pentest/port.scan"

    jsonl_path = tmp_path / "fixplesk.jsonl"
    jsonl_path.write_text(
        json.dumps(log_item) + "\n" + json.dumps({**log_item, "target_id": "node-2"}) + "\n",
        encoding="utf-8",
    )
    limited = adapt_fixplesk_uribus_jsonl(jsonl_path, location_ip6="fd00::1", limit=1)
    assert len(limited) == 1
