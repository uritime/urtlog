"""Unit tests for decomposed verify_store_backup manifest and entry verifier helpers."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from urtlog.backup import (
    MANIFEST_NAME,
    MANIFEST_SCHEMA,
    VERIFY_SCHEMA,
    _collect_backup_tree_drift,
    _is_unsafe_manifest_path,
    _is_valid_sha256_hex,
    _load_backup_manifest,
    _validate_manifest_entry_fields,
    _verify_error_report,
    _verify_manifest_entries,
    _verify_manifest_file_entry,
    verify_store_backup,
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_error_report_manifest_loader_and_field_validators(tmp_path: Path) -> None:
    err_rep = _verify_error_report("boom")
    assert err_rep == {"schema": VERIFY_SCHEMA, "valid": False, "errors": ["boom"], "file_count": 0, "total_bytes": 0}

    missing = tmp_path / "missing"
    assert _load_backup_manifest(missing)[2] == "backup directory missing"

    bdir = tmp_path / "bak"
    bdir.mkdir()
    assert _load_backup_manifest(bdir)[2] == "manifest missing"

    (bdir / MANIFEST_NAME).write_text("{bad", encoding="utf-8")
    assert (_load_backup_manifest(bdir)[2] or "").startswith("invalid manifest:")

    (bdir / MANIFEST_NAME).write_text(json.dumps({"schema": "other", "files": []}), encoding="utf-8")
    assert _load_backup_manifest(bdir)[2] == "unsupported manifest schema"

    (bdir / MANIFEST_NAME).write_text(json.dumps({"schema": MANIFEST_SCHEMA, "files": "nope"}), encoding="utf-8")
    assert _load_backup_manifest(bdir)[2] == "manifest files must be a list"

    (bdir / MANIFEST_NAME).write_text(json.dumps({"schema": MANIFEST_SCHEMA, "files": []}), encoding="utf-8")
    _, files, lerr = _load_backup_manifest(bdir)
    assert files == [] and lerr is None

    assert _is_unsafe_manifest_path("") is True
    assert _is_unsafe_manifest_path("/etc/passwd") is True
    assert _is_unsafe_manifest_path("../x") is True
    assert _is_unsafe_manifest_path(MANIFEST_NAME) is True
    assert _is_unsafe_manifest_path("events.jsonl") is False

    valid_hex = "a" * 64
    assert _is_valid_sha256_hex(valid_hex) is True
    assert _is_valid_sha256_hex("A" * 64) is False
    assert _is_valid_sha256_hex("short") is False

    listed: set[str] = {"dup.txt"}
    assert _validate_manifest_entry_fields("not-dict", listed) == (None, "manifest entry is not an object")
    assert _validate_manifest_entry_fields({"path": "../bad"}, listed) == (None, "unsafe manifest path: '../bad'")
    assert _validate_manifest_entry_fields({"path": "f", "size": True, "sha256": valid_hex}, listed) == (
        None,
        "invalid size for f",
    )
    assert _validate_manifest_entry_fields({"path": "f", "size": 1, "sha256": "bad"}, listed) == (
        None,
        "invalid sha256 for f",
    )
    assert _validate_manifest_entry_fields({"path": "dup.txt", "size": 1, "sha256": valid_hex}, listed) == (
        None,
        "duplicate manifest path: dup.txt",
    )
    assert _validate_manifest_entry_fields({"path": "ok.txt", "size": 3, "sha256": valid_hex}, listed) == (
        ("ok.txt", 3, valid_hex),
        None,
    )


def test_file_entry_entries_drift_and_verify_end_to_end(tmp_path: Path) -> None:
    bdir = tmp_path / "backup"
    bdir.mkdir()
    payload = b"hello"
    digest = _sha256(payload)
    (bdir / "ok.txt").write_bytes(payload)
    (bdir / "extra.txt").write_bytes(b"extra")

    sym = bdir / "sym.txt"
    sym.symlink_to(bdir / "ok.txt")

    assert _verify_manifest_file_entry(bdir, "missing.txt", 5, digest) == (0, "missing backup file: missing.txt")
    assert _verify_manifest_file_entry(bdir, "ok.txt", 4, digest) == (5, "size mismatch for ok.txt")
    assert _verify_manifest_file_entry(bdir, "ok.txt", 5, "b" * 64) == (5, "sha256 mismatch for ok.txt")
    assert _verify_manifest_file_entry(bdir, "ok.txt", 5, digest) == (5, None)
    assert _verify_manifest_file_entry(bdir, "sym.txt", 5, digest)[1] is not None
    sym.unlink()

    listed, total, errs = _verify_manifest_entries(
        bdir,
        [{"path": "ok.txt", "size": len(payload), "sha256": digest}, "bad-entry"],
    )
    assert listed == {"ok.txt"} and total == 5 and errs == ["manifest entry is not an object"]

    drift_errors: list[str] = []
    _collect_backup_tree_drift(bdir, {"ok.txt", "absent.txt"}, drift_errors)
    assert "unexpected backup file: extra.txt" in drift_errors
    assert "missing backup file: absent.txt" in drift_errors

    (bdir / "extra.txt").unlink()
    (bdir / MANIFEST_NAME).write_text(
        json.dumps({"schema": MANIFEST_SCHEMA, "files": [{"path": "ok.txt", "size": len(payload), "sha256": digest}]}),
        encoding="utf-8",
    )
    ok_res = verify_store_backup(bdir)
    assert ok_res["valid"] is True and ok_res["file_count"] == 1 and ok_res["total_bytes"] == 5
