"""LOG-013 streaming JSONL quarantine, checksum and resume regression tests."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from urtlog.jsonl_stream import (
    JsonlStreamError,
    stream_export_jsonl,
    stream_import_jsonl,
)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_stream_import_quarantines_bad_lines_with_checksum(tmp_path: Path):
    source = tmp_path / "input.jsonl"
    source.write_text(
        '{"event_id":"e1","seq":1}\n'
        'not-json\n'
        '\n'
        '[1,2,3]\n'
        '{"event_id":"e2","seq":2}\n'
        '{"seq":3}\n',
        encoding="utf-8",
    )
    quarantine = tmp_path / "quarantine.jsonl"
    seen = []
    report = stream_import_jsonl(
        source,
        seen.append,
        quarantine_path=quarantine,
        expected_sha256=_sha(source),
        validate=lambda record: (_ for _ in ()).throw(ValueError("missing event_id")) if "event_id" not in record else None,
        checkpoint_interval=2,
    )
    assert report["status"] == "ok"
    assert report["source_sha256"] == _sha(source)
    assert [r["event_id"] for r in seen] == ["e1", "e2"]
    assert report["imported"] == 2
    assert report["quarantined"] == 3
    assert report["lines_read"] == 6
    entries = [json.loads(line) for line in quarantine.read_text(encoding="utf-8").splitlines()]
    assert [entry["line_number"] for entry in entries] == [2, 4, 6]
    assert entries[0]["error"].startswith("invalid JSON")
    assert entries[1]["error"] == "record must be a JSON object"
    assert entries[2]["error"].startswith("validation failed")
    assert all(entry["raw_sha256"] and entry["raw_bytes"] > 0 for entry in entries)


def test_import_checksum_mismatch_fails_closed_and_long_line_quarantines(tmp_path: Path):
    source = tmp_path / "input.jsonl"
    source.write_text('{"event_id":"e1"}\n', encoding="utf-8")
    seen = []
    report = stream_import_jsonl(source, seen.append, expected_sha256="0" * 64)
    assert report["status"] == "checksum_mismatch"
    assert seen == []

    long_source = tmp_path / "long.jsonl"
    long_source.write_text('{"event_id":"' + "x" * 100 + '"}\n{"event_id":"ok"}\n', encoding="utf-8")
    quarantine = tmp_path / "q.jsonl"
    seen = []
    report = stream_import_jsonl(long_source, seen.append, quarantine_path=quarantine, max_line_bytes=30)
    assert report["imported"] == 1
    assert report["quarantined"] == 1
    assert seen == [{"event_id": "ok"}]
    entry = json.loads(quarantine.read_text(encoding="utf-8").splitlines()[0])
    assert entry["error"].startswith("line exceeds max_line_bytes")


def test_import_checkpoint_resume_skips_committed_lines(tmp_path: Path):
    source = tmp_path / "input.jsonl"
    source.write_text("".join(json.dumps({"event_id": f"e{i}", "seq": i}) + "\n" for i in range(1, 5)), encoding="utf-8")
    checkpoint = tmp_path / "import.checkpoint.json"
    first_seen = []

    def failing_sink(record):
        first_seen.append(record["event_id"])
        if record["event_id"] == "e2":
            raise RuntimeError("crash after first committed line")

    with pytest.raises(RuntimeError):
        stream_import_jsonl(source, failing_sink, checkpoint_path=checkpoint, checkpoint_interval=1)
    assert first_seen == ["e1", "e2"]
    saved = json.loads(checkpoint.read_text(encoding="utf-8"))
    assert saved["imported"] == 1
    assert saved["offset"] > 0

    resumed = []
    report = stream_import_jsonl(source, resumed.append, checkpoint_path=checkpoint, resume=True, checkpoint_interval=10)
    assert report["resumed_from_offset"] == saved["offset"]
    assert [r["event_id"] for r in resumed] == ["e2", "e3", "e4"]
    assert report["imported"] == 4
    assert report["offset"] == source.stat().st_size

    final = stream_import_jsonl(source, resumed.append, checkpoint_path=checkpoint, resume=True)
    assert final["lines_read"] == 0
    assert final["imported"] == 4
    assert [r["event_id"] for r in resumed] == ["e2", "e3", "e4"]


def test_stream_export_canonical_checksum_and_resume(tmp_path: Path):
    destination = tmp_path / "out.jsonl"
    checkpoint = tmp_path / "export.checkpoint.json"
    records = [{"b": 2, "a": 1}, {"event_id": "e2"}]
    report = stream_export_jsonl(records, destination, checkpoint_path=checkpoint, checkpoint_interval=1)
    lines = destination.read_text(encoding="utf-8").splitlines()
    assert lines == ['{"a":1,"b":2}', '{"event_id":"e2"}']
    assert report["records_written"] == 2
    assert report["bytes_written"] == destination.stat().st_size
    assert report["sha256"] == _sha(destination)

    destination2 = tmp_path / "out2.jsonl"
    checkpoint2 = tmp_path / "export2.checkpoint.json"
    four = [{"event_id": f"e{i}", "seq": i} for i in range(1, 5)]

    def partial():
        for index, record in enumerate(four):
            if index == 2:
                raise RuntimeError("crash after checkpoint at two records")
            yield record

    with pytest.raises(RuntimeError):
        stream_export_jsonl(partial(), destination2, checkpoint_path=checkpoint2, checkpoint_interval=2)
    saved = json.loads(checkpoint2.read_text(encoding="utf-8"))
    assert saved["records_written"] == 2
    assert destination2.stat().st_size == saved["bytes_written"]

    resumed = stream_export_jsonl(four, destination2, checkpoint_path=checkpoint2, resume=True, checkpoint_interval=2)
    assert resumed["resumed_from_record"] == 2
    assert resumed["records_written"] == 4
    assert len(destination2.read_text(encoding="utf-8").splitlines()) == 4
    assert resumed["sha256"] == _sha(destination2)

    with pytest.raises(JsonlStreamError):
        destination2.write_text("corrupted", encoding="utf-8")
        stream_export_jsonl(four, destination2, checkpoint_path=checkpoint2, resume=True)
    with pytest.raises(JsonlStreamError):
        stream_export_jsonl(["not-a-mapping"], tmp_path / "bad.jsonl")
    with pytest.raises(JsonlStreamError):
        stream_import_jsonl(tmp_path / "missing.jsonl")
