"""Verified URTLog store backup and restore regression tests."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from urtlog import AccessContext, OperationUri, UrtEventRecord, UrtLogStore, UrtTime
from urtlog.backup import (
    BACKUP_SCHEMA,
    BackupError,
    MANIFEST_NAME,
    RESTORE_SCHEMA,
    VERIFY_SCHEMA,
    create_store_backup,
    restore_store_backup,
    verify_store_backup,
)


def _store(tmp_path: Path, name: str = "state") -> Path:
    state = tmp_path / name
    store = UrtLogStore(state)
    operation = OperationUri.parse("proc://backup/test/run")
    for index in range(3):
        store.append(UrtEventRecord(
            event_id=f"ev-{index}",
            kind="log",
            source="backup-test",
            urt=UrtTime(at_us=1_700_000_000_000_000 + index),
            uri=operation,
            status="succeeded",
            summary=f"event {index}",
        ))
    store.close()
    return state


def test_backup_verify_and_restore_roundtrip(tmp_path: Path):
    source = _store(tmp_path)
    backup_dir = tmp_path / "backup"
    dry = create_store_backup(source, backup_dir, dry_run=True, created_at_us=100)
    assert dry["schema"] == BACKUP_SCHEMA
    assert dry["dry_run"] is True and dry["file_count"] >= 2 and dry["total_bytes"] > 0
    assert not backup_dir.exists()

    report = create_store_backup(source, backup_dir, created_at_us=100)
    assert report["dry_run"] is False
    assert report["manifest_sha256"] is not None
    assert (backup_dir / MANIFEST_NAME).is_file()
    verification = verify_store_backup(backup_dir)
    assert verification["schema"] == VERIFY_SCHEMA
    assert verification["valid"] is True and verification["errors"] == []
    assert verification["file_count"] == report["file_count"]

    restored_dir = tmp_path / "restored"
    restore_dry = restore_store_backup(backup_dir, restored_dir, dry_run=True)
    assert restore_dry["schema"] == RESTORE_SCHEMA and restore_dry["dry_run"] is True
    assert restore_dry["restored_files"] == report["file_count"]
    assert not restored_dir.exists()

    restore = restore_store_backup(backup_dir, restored_dir)
    assert restore["dry_run"] is False
    assert restore["chain_verified"] is True
    assert restore["chain"]["ok"] is True
    ctx = AccessContext(principal="reader", roles=frozenset({"ops"}), max_sensitivity="secret")
    reopened = UrtLogStore(restored_dir)
    try:
        rows = reopened.query(ctx, source="backup-test", limit=10, order_asc=True)
        assert [row["event_id"] for row in rows] == ["ev-0", "ev-1", "ev-2"]
        assert reopened.verify_chain()["ok"] is True
    finally:
        reopened.close()


def test_tampered_or_unsafe_backup_fails_closed(tmp_path: Path):
    source = _store(tmp_path)
    backup_dir = tmp_path / "backup"
    create_store_backup(source, backup_dir, created_at_us=100)

    tampered = tmp_path / "tampered"
    import shutil
    shutil.copytree(backup_dir, tampered)
    with (tampered / "events.jsonl").open("ab") as stream:
        stream.write(b"tamper\n")
    verification = verify_store_backup(tampered)
    assert verification["valid"] is False
    assert any("events.jsonl" in error for error in verification["errors"])
    with pytest.raises(BackupError):
        restore_store_backup(tampered, tmp_path / "restored-tampered")

    unsafe = tmp_path / "unsafe"
    shutil.copytree(backup_dir, unsafe)
    manifest = json.loads((unsafe / MANIFEST_NAME).read_text(encoding="utf-8"))
    manifest["files"].append({"path": "../escape", "size": 0, "sha256": "0" * 64})
    (unsafe / MANIFEST_NAME).write_text(json.dumps(manifest), encoding="utf-8")
    unsafe_report = verify_store_backup(unsafe)
    assert unsafe_report["valid"] is False
    assert any("unsafe manifest path" in error for error in unsafe_report["errors"])


def test_restore_refuses_nonempty_target_and_supports_forced_restore(tmp_path: Path):
    source = _store(tmp_path)
    backup_dir = tmp_path / "backup"
    create_store_backup(source, backup_dir, created_at_us=100)
    target = tmp_path / "existing"
    target.mkdir()
    (target / "keep.txt").write_text("local", encoding="utf-8")
    with pytest.raises(BackupError):
        restore_store_backup(backup_dir, target)
    restored = restore_store_backup(backup_dir, target, force=True)
    assert restored["chain_verified"] is True
    assert (target / "urilog.sqlite3").is_file()
    assert (target / "events.jsonl").is_file()


def test_backup_rejects_symlinks_and_unsafe_destination(tmp_path: Path):
    source = _store(tmp_path)
    backup_dir = tmp_path / "backup"
    create_store_backup(source, backup_dir, created_at_us=100)
    with pytest.raises(BackupError):
        create_store_backup(source, backup_dir, created_at_us=100)
    with pytest.raises(BackupError):
        create_store_backup(source, source / "nested", created_at_us=100)
    link = tmp_path / "linked-state"
    link.symlink_to(source, target_is_directory=True)
    with pytest.raises(BackupError):
        create_store_backup(link, tmp_path / "backup-link", created_at_us=100)
    assert verify_store_backup(tmp_path / "missing")["valid"] is False
