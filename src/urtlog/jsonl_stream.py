"""Streaming JSONL import/export with quarantine, checksums and resume (LOG-013).

Import reads one line at a time, rejects malformed or invalid records into a
quarantine JSONL file, and commits an offset checkpoint so a restart resumes
from the last committed line.  Export streams records to JSONL and can resume
from a verified checkpoint without rewriting already-exported bytes.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

REPORT_SCHEMA = "uritime.urtlog.jsonl-stream/v1"
IMPORT_CHECKPOINT_SCHEMA = "uritime.urtlog.jsonl-import-checkpoint/v1"
EXPORT_CHECKPOINT_SCHEMA = "uritime.urtlog.jsonl-export-checkpoint/v1"
QUARANTINE_SCHEMA = "uritime.urtlog.jsonl-quarantine/v1"
_DEFAULT_MAX_LINE_BYTES = 1_048_576
_DEFAULT_CHECKPOINT_INTERVAL = 100
_MAX_QUARANTINE_RAW = 4096


class JsonlStreamError(ValueError):
    """Invalid stream configuration, checksum or checkpoint state."""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _atomic_write_json(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    temp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    temp.write_bytes(data)
    os.replace(temp, path)


def _load_json(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise JsonlStreamError(f"Invalid checkpoint JSON: {path}") from exc
    if not isinstance(value, dict):
        raise JsonlStreamError("Checkpoint must contain a JSON object")
    return value


def _quarantine_file(path: Path, entry: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
    with path.open("a", encoding="utf-8", newline="") as stream:
        stream.write(line)


def _quarantine_entry(line_number: int, offset: int, error: str, raw: bytes) -> dict[str, Any]:
    digest = hashlib.sha256(raw).hexdigest()
    if len(raw) <= _MAX_QUARANTINE_RAW:
        raw_text = raw.decode("utf-8", errors="replace")
    else:
        raw_text = raw[:_MAX_QUARANTINE_RAW].decode("utf-8", errors="replace") + "...<truncated>"
    return {
        "schema": QUARANTINE_SCHEMA,
        "line_number": line_number,
        "offset": offset,
        "error": error[:512],
        "raw": raw_text,
        "raw_sha256": digest,
        "raw_bytes": len(raw),
    }


def _validate_int(value: Any, label: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise JsonlStreamError(f"{label} must be an integer >= {minimum}")
    return value


def _validate_sha256_hex(expected_sha256: Any) -> None:
    if expected_sha256 is None:
        return
    if (
        not isinstance(expected_sha256, str)
        or len(expected_sha256) != 64
        or any(ch not in "0123456789abcdef" for ch in expected_sha256)
    ):
        raise JsonlStreamError("expected_sha256 must be 64 lowercase hex characters")


def _validate_import_args(
    source: str | Path,
    sink: Callable[[dict[str, Any]], Any] | None,
    validate: Callable[[dict[str, Any]], None] | None,
    max_line_bytes: int,
    checkpoint_interval: int,
    expected_sha256: str | None,
) -> tuple[Path, int, int]:
    source_path = Path(source)
    if not source_path.is_file():
        raise JsonlStreamError(f"Source JSONL does not exist: {source_path}")
    if sink is not None and not callable(sink):
        raise JsonlStreamError("sink must be callable or None")
    if validate is not None and not callable(validate):
        raise JsonlStreamError("validate must be callable or None")
    max_bytes = _validate_int(max_line_bytes, "max_line_bytes", minimum=1)
    interval = _validate_int(checkpoint_interval, "checkpoint_interval", minimum=1)
    _validate_sha256_hex(expected_sha256)
    return source_path, max_bytes, interval


def _checksum_mismatch_report(
    source_path: Path,
    source_sha256: str,
    expected_sha256: str,
) -> dict[str, Any]:
    return {
        "schema": REPORT_SCHEMA,
        "status": "checksum_mismatch",
        "source": str(source_path),
        "source_sha256": source_sha256,
        "expected_sha256": expected_sha256,
        "imported": 0,
        "quarantined": 0,
        "lines_read": 0,
        "resumed_from_offset": 0,
        "offset": 0,
    }


def _load_import_checkpoint(
    checkpoint_file: Path | None,
    resume: bool,
    source_sha256: str,
) -> tuple[int, int, int, int, int]:
    if checkpoint_file is None or not resume:
        return 0, 0, 0, 0, 0
    checkpoint = _load_json(checkpoint_file)
    if checkpoint is None:
        return 0, 0, 0, 0, 0
    if checkpoint.get("schema") != IMPORT_CHECKPOINT_SCHEMA:
        raise JsonlStreamError("Unsupported import checkpoint schema")
    if checkpoint.get("source_sha256") != source_sha256:
        raise JsonlStreamError("Import checkpoint source checksum does not match current source")
    offset = _validate_int(checkpoint.get("offset"), "checkpoint.offset")
    line_number = _validate_int(checkpoint.get("line_number"), "checkpoint.line_number")
    imported = _validate_int(checkpoint.get("imported"), "checkpoint.imported")
    quarantined = _validate_int(checkpoint.get("quarantined"), "checkpoint.quarantined")
    return offset, line_number, imported, quarantined, offset


def _write_import_checkpoint(
    checkpoint_file: Path | None,
    source_sha256: str,
    offset: int,
    line_number: int,
    imported: int,
    quarantined: int,
) -> bool:
    if checkpoint_file is None:
        return False
    _atomic_write_json(
        checkpoint_file,
        {
            "schema": IMPORT_CHECKPOINT_SCHEMA,
            "source_sha256": source_sha256,
            "offset": offset,
            "line_number": line_number,
            "imported": imported,
            "quarantined": quarantined,
        },
    )
    return True


def _drain_oversized_line(stream: Any, raw: bytes) -> int:
    remainder = raw
    while remainder and not remainder.endswith(b"\n"):
        remainder = stream.readline(1 << 20)
    return stream.tell()


def _decode_and_validate_jsonl_line(
    stripped: bytes,
    validate: Callable[[dict[str, Any]], None] | None,
) -> tuple[dict[str, Any] | None, str]:
    try:
        text = stripped.decode("utf-8")
        record = json.loads(text)
    except UnicodeDecodeError as exc:
        return None, f"invalid UTF-8: {exc.reason}"
    except ValueError as exc:
        return None, f"invalid JSON: {exc}"
    if not isinstance(record, dict):
        return None, "record must be a JSON object"
    if validate is not None:
        try:
            validate(record)
        except Exception as exc:  # noqa: BLE001 - quarantine validation failure
            return None, f"validation failed: {str(exc)[:256]}"
    return record, ""


def _record_import_quarantine(
    quarantine: Path | None,
    line_number: int,
    line_offset: int,
    error: str,
    raw: bytes,
) -> None:
    if quarantine is not None:
        _quarantine_file(quarantine, _quarantine_entry(line_number, line_offset, error, raw))


def _apply_parsed_jsonl_line(
    record: dict[str, Any] | None,
    error: str,
    sink: Callable[[dict[str, Any]], Any] | None,
    quarantine: Path | None,
    line_number: int,
    line_offset: int,
    raw: bytes,
) -> tuple[int, int]:
    if record is None:
        _record_import_quarantine(
            quarantine, line_number, line_offset, error or "invalid record", raw
        )
        return 0, 1
    if sink is not None:
        sink(record)
    return 1, 0


def _process_import_line(
    stream: Any,
    raw: bytes,
    line_offset: int,
    line_number: int,
    max_line_bytes: int,
    quarantine: Path | None,
    sink: Callable[[dict[str, Any]], Any] | None,
    validate: Callable[[dict[str, Any]], None] | None,
) -> tuple[int, int, int]:
    too_long = len(raw) > max_line_bytes and not raw.endswith(b"\n")
    if too_long:
        current_offset = _drain_oversized_line(stream, raw)
        _record_import_quarantine(
            quarantine,
            line_number,
            line_offset,
            f"line exceeds max_line_bytes={max_line_bytes}",
            raw,
        )
        return current_offset, 0, 1
    current_offset = stream.tell()
    stripped = raw.strip()
    if not stripped:
        return current_offset, 0, 0
    record, error = _decode_and_validate_jsonl_line(stripped, validate)
    imp_delta, quar_delta = _apply_parsed_jsonl_line(
        record, error, sink, quarantine, line_number, line_offset, raw
    )
    if stream.tell() != current_offset:
        stream.seek(current_offset)
    return current_offset, imp_delta, quar_delta


def _run_import_stream_loop(
    source_path: Path,
    offset: int,
    line_number: int,
    imported: int,
    quarantined: int,
    max_line_bytes: int,
    checkpoint_interval: int,
    checkpoint_file: Path | None,
    source_sha256: str,
    quarantine: Path | None,
    sink: Callable[[dict[str, Any]], Any] | None,
    validate: Callable[[dict[str, Any]], None] | None,
) -> tuple[int, int, int, int, int]:
    lines_read = 0
    current_offset = offset
    with source_path.open("rb") as stream:
        if offset:
            stream.seek(offset)
        while True:
            line_offset = stream.tell()
            raw = stream.readline(max_line_bytes + 1)
            if not raw:
                break
            lines_read += 1
            line_number += 1
            current_offset, imp_delta, quar_delta = _process_import_line(
                stream, raw, line_offset, line_number, max_line_bytes, quarantine, sink, validate
            )
            imported += imp_delta
            quarantined += quar_delta
            if lines_read % checkpoint_interval == 0:
                _write_import_checkpoint(
                    checkpoint_file, source_sha256, current_offset, line_number, imported, quarantined
                )
    return current_offset, lines_read, line_number, imported, quarantined


def stream_import_jsonl(
    source: str | Path,
    sink: Callable[[dict[str, Any]], Any] | None = None,
    *,
    quarantine_path: str | Path | None = None,
    checkpoint_path: str | Path | None = None,
    expected_sha256: str | None = None,
    resume: bool = True,
    validate: Callable[[dict[str, Any]], None] | None = None,
    max_line_bytes: int = _DEFAULT_MAX_LINE_BYTES,
    checkpoint_interval: int = _DEFAULT_CHECKPOINT_INTERVAL,
) -> dict[str, Any]:
    """Validate/import JSONL one line at a time with quarantine and resume."""
    source_path, max_line_bytes, checkpoint_interval = _validate_import_args(
        source, sink, validate, max_line_bytes, checkpoint_interval, expected_sha256
    )
    source_sha256 = _sha256_file(source_path)
    if expected_sha256 is not None and source_sha256 != expected_sha256:
        return _checksum_mismatch_report(source_path, source_sha256, expected_sha256)
    checkpoint_file = Path(checkpoint_path) if checkpoint_path is not None else None
    offset, line_number, imported, quarantined, resumed_from = _load_import_checkpoint(
        checkpoint_file, resume, source_sha256
    )
    quarantine = Path(quarantine_path) if quarantine_path is not None else None
    current_offset, lines_read, line_number, imported, quarantined = _run_import_stream_loop(
        source_path,
        offset,
        line_number,
        imported,
        quarantined,
        max_line_bytes,
        checkpoint_interval,
        checkpoint_file,
        source_sha256,
        quarantine,
        sink,
        validate,
    )
    checkpoint_written = _write_import_checkpoint(
        checkpoint_file, source_sha256, current_offset, line_number, imported, quarantined
    )
    return {
        "schema": REPORT_SCHEMA,
        "status": "ok",
        "source": str(source_path),
        "source_sha256": source_sha256,
        "resumed_from_offset": resumed_from,
        "offset": current_offset,
        "lines_read": lines_read,
        "line_number": line_number,
        "imported": imported,
        "quarantined": quarantined,
        "checkpoint_written": checkpoint_written,
    }


def stream_export_jsonl(
    records: Iterable[Mapping[str, Any]],
    destination: str | Path,
    *,
    checkpoint_path: str | Path | None = None,
    resume: bool = True,
    validate: Callable[[Mapping[str, Any]], None] | None = None,
    checkpoint_interval: int = _DEFAULT_CHECKPOINT_INTERVAL,
) -> dict[str, Any]:
    """Stream records to canonical JSONL with checksum and resumable checkpoint."""
    destination_path = Path(destination)
    if validate is not None and not callable(validate):
        raise JsonlStreamError("validate must be callable or None")
    checkpoint_interval = _validate_int(checkpoint_interval, "checkpoint_interval", minimum=1)
    checkpoint_file = Path(checkpoint_path) if checkpoint_path is not None else None
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    records_written = 0
    bytes_written = 0
    digest = hashlib.sha256()
    resumed_from = 0
    mode = "wb"
    if checkpoint_file is not None and resume:
        checkpoint = _load_json(checkpoint_file)
        if checkpoint is not None:
            if checkpoint.get("schema") != EXPORT_CHECKPOINT_SCHEMA:
                raise JsonlStreamError("Unsupported export checkpoint schema")
            records_written = _validate_int(checkpoint.get("records_written"), "checkpoint.records_written")
            bytes_written = _validate_int(checkpoint.get("bytes_written"), "checkpoint.bytes_written")
            expected_sha = checkpoint.get("sha256")
            if not isinstance(expected_sha, str) or len(expected_sha) != 64:
                raise JsonlStreamError("Export checkpoint sha256 is invalid")
            if not destination_path.is_file() or destination_path.stat().st_size != bytes_written:
                raise JsonlStreamError("Export destination size does not match checkpoint")
            if _sha256_file(destination_path) != expected_sha:
                raise JsonlStreamError("Export destination checksum does not match checkpoint")
            digest = hashlib.sha256()
            with destination_path.open("rb") as existing:
                while True:
                    chunk = existing.read(1 << 20)
                    if not chunk:
                        break
                    digest.update(chunk)
            resumed_from = records_written
            mode = "ab"
    checkpoint_written = False

    def save_checkpoint() -> None:
        nonlocal checkpoint_written
        if checkpoint_file is None:
            return
        _atomic_write_json(checkpoint_file, {
            "schema": EXPORT_CHECKPOINT_SCHEMA,
            "records_written": records_written,
            "bytes_written": bytes_written,
            "sha256": digest.hexdigest(),
        })
        checkpoint_written = True

    with destination_path.open(mode) as stream:
        for index, record in enumerate(records):
            if index < resumed_from:
                continue
            if not isinstance(record, Mapping):
                raise JsonlStreamError(f"record {index} is not a mapping")
            if validate is not None:
                validate(record)
            payload = json.dumps(
                dict(record), ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
            ).encode("utf-8") + b"\n"
            stream.write(payload)
            digest.update(payload)
            bytes_written += len(payload)
            records_written += 1
            if records_written % checkpoint_interval == 0:
                save_checkpoint()
        stream.flush()
    save_checkpoint()
    return {
        "schema": REPORT_SCHEMA,
        "status": "ok",
        "destination": str(destination_path),
        "records_written": records_written,
        "bytes_written": bytes_written,
        "sha256": digest.hexdigest(),
        "resumed_from_record": resumed_from,
        "checkpoint_written": checkpoint_written,
    }


__all__ = [
    "EXPORT_CHECKPOINT_SCHEMA",
    "IMPORT_CHECKPOINT_SCHEMA",
    "JsonlStreamError",
    "QUARANTINE_SCHEMA",
    "REPORT_SCHEMA",
    "stream_export_jsonl",
    "stream_import_jsonl",
]
