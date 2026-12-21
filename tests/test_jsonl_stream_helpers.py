"""Unit tests for decomposed stream_import_jsonl helper functions."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from urtlog.jsonl_stream import (
    IMPORT_CHECKPOINT_SCHEMA,
    JsonlStreamError,
    _apply_parsed_jsonl_line,
    _checksum_mismatch_report,
    _decode_and_validate_jsonl_line,
    _drain_oversized_line,
    _load_import_checkpoint,
    _process_import_line,
    _validate_import_args,
    _validate_sha256_hex,
    _write_import_checkpoint,
    stream_import_jsonl,
)


def test_validate_sha256_hex_and_import_args(tmp_path: Path) -> None:
    _validate_sha256_hex(None)
    _validate_sha256_hex("0" * 64)
    with pytest.raises(JsonlStreamError):
        _validate_sha256_hex("A" * 64)

    missing = tmp_path / "missing.jsonl"
    with pytest.raises(JsonlStreamError):
        _validate_import_args(missing, None, None, 10, 1, None)

    src = tmp_path / "data.jsonl"
    src.write_text('{"id": 1}\n', encoding="utf-8")
    with pytest.raises(JsonlStreamError):
        _validate_import_args(src, "not-callable", None, 10, 1, None)  # type: ignore[arg-type]
    with pytest.raises(JsonlStreamError):
        _validate_import_args(src, None, "not-callable", 10, 1, None)  # type: ignore[arg-type]

    path, max_b, interval = _validate_import_args(src, None, None, 128, 5, "a" * 64)
    assert path == src
    assert max_b == 128
    assert interval == 5


def test_checkpoint_load_write_and_checksum_report(tmp_path: Path) -> None:
    src = tmp_path / "events.jsonl"
    report = _checksum_mismatch_report(src, "a" * 64, "b" * 64)
    assert report["status"] == "checksum_mismatch"
    assert report["imported"] == 0

    cp = tmp_path / "cp.json"
    assert _write_import_checkpoint(None, "a" * 64, 10, 1, 1, 0) is False
    assert _write_import_checkpoint(cp, "a" * 64, 42, 3, 2, 1) is True
    assert _load_import_checkpoint(cp, False, "a" * 64) == (0, 0, 0, 0, 0)
    assert _load_import_checkpoint(cp, True, "a" * 64) == (42, 3, 2, 1, 42)

    with pytest.raises(JsonlStreamError):
        _load_import_checkpoint(cp, True, "c" * 64)

    cp.write_text(json.dumps({"schema": "wrong"}), encoding="utf-8")
    with pytest.raises(JsonlStreamError):
        _load_import_checkpoint(cp, True, "a" * 64)


def test_decode_validate_and_apply_jsonl_line(tmp_path: Path) -> None:
    assert _decode_and_validate_jsonl_line(b"\xff\xfe", None)[0] is None
    assert "invalid UTF-8" in _decode_and_validate_jsonl_line(b"\xff\xfe", None)[1]
    assert "invalid JSON" in _decode_and_validate_jsonl_line(b"{bad", None)[1]
    assert _decode_and_validate_jsonl_line(b"[1, 2]", None)[1] == "record must be a JSON object"

    def fail_validate(_rec: dict) -> None:
        raise ValueError("bad payload")

    rec, err = _decode_and_validate_jsonl_line(b'{"x": 1}', fail_validate)
    assert rec is None
    assert "validation failed: bad payload" in err

    quarantine = tmp_path / "q.jsonl"
    seen: list[dict] = []
    assert _apply_parsed_jsonl_line({"x": 1}, "", seen.append, quarantine, 1, 0, b'{"x":1}\n') == (1, 0)
    assert seen == [{"x": 1}]
    assert _apply_parsed_jsonl_line(None, "oops", seen.append, quarantine, 2, 8, b"{bad\n") == (0, 1)
    assert len(quarantine.read_text(encoding="utf-8").splitlines()) == 1


def test_drain_oversized_and_process_line_and_resume(tmp_path: Path) -> None:
    src = tmp_path / "lines.jsonl"
    payload = b'{"ok": 1}\n' + b'   \n' + b'{"long": "' + b"x" * 50 + b'"}\n{"ok": 2}\n'
    src.write_bytes(payload)
    quarantine = tmp_path / "quarantine.jsonl"
    cp = tmp_path / "checkpoint.json"
    imported: list[dict] = []

    with src.open("rb") as fh:
        line1 = fh.readline(16)
        assert _process_import_line(fh, line1, 0, 1, 15, quarantine, imported.append, None) == (len(b'{"ok": 1}\n'), 1, 0)
        line2 = fh.readline(16)
        assert _process_import_line(fh, line2, len(b'{"ok": 1}\n'), 2, 15, quarantine, imported.append, None)[1:] == (0, 0)
        off3 = fh.tell()
        line3 = fh.readline(16)
        end3, imp3, quar3 = _process_import_line(fh, line3, off3, 3, 15, quarantine, imported.append, None)
        assert (imp3, quar3) == (0, 1)
        assert end3 > off3 + 16
        with src.open("rb") as fh2:
            fh2.seek(off3)
            raw_head = fh2.readline(16)
            assert _drain_oversized_line(fh2, raw_head) == end3

    imported.clear()
    quarantine.unlink()
    expected = hashlib.sha256(payload).hexdigest()
    res = stream_import_jsonl(
        src,
        imported.append,
        quarantine_path=quarantine,
        checkpoint_path=cp,
        expected_sha256=expected,
        max_line_bytes=20,
        checkpoint_interval=1,
    )
    assert res["status"] == "ok"
    assert res["imported"] == 2
    assert res["quarantined"] == 1
    assert json.loads(cp.read_text(encoding="utf-8"))["schema"] == IMPORT_CHECKPOINT_SCHEMA
