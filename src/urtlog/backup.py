"""Checksum-verified backup and restore for URTLog store state directories."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
from typing import Any
from urllib.parse import quote

MANIFEST_NAME = "urtlog-backup-manifest.json"
MANIFEST_SCHEMA = "uritime.urtlog.backup-manifest/v1"
BACKUP_SCHEMA = "uritime.urtlog.backup/v1"
VERIFY_SCHEMA = "uritime.urtlog.backup-verify/v1"
RESTORE_SCHEMA = "uritime.urtlog.restore/v1"


class BackupError(ValueError):
    """Backup or restore contract violation."""


def _reject_symlink(path: Path) -> None:
    if path.is_symlink():
        raise BackupError(f"Refusing symlinked path: {path}")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _copy_stream(source: Path, destination: Path) -> tuple[int, str]:
    destination.parent.mkdir(parents=True, exist_ok=True)
    _reject_symlink(destination)
    digest = hashlib.sha256()
    size = 0
    with source.open("rb") as src, destination.open("wb") as dst:
        while True:
            chunk = src.read(1 << 20)
            if not chunk:
                break
            dst.write(chunk)
            digest.update(chunk)
            size += len(chunk)
    return size, digest.hexdigest()


def _copy_sqlite(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    _reject_symlink(destination)
    if destination.exists():
        destination.unlink()
    src_uri = f"file:{quote(str(source.resolve()))}?mode=ro"
    src = sqlite3.connect(src_uri, uri=True, timeout=30.0)
    try:
        dst = sqlite3.connect(str(destination), timeout=30.0)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()


def _source_files(source: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(source.rglob("*")):
        if path.is_symlink():
            raise BackupError(f"Refusing symlinked source path: {path}")
        if not path.is_file():
            continue
        if path.name.endswith(("-wal", "-shm")):
            continue
        files.append(path)
    return files


def _atomic_manifest(path: Path, data: dict[str, Any]) -> str:
    raw = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    temp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    temp.write_bytes(raw)
    os.replace(temp, path)
    return hashlib.sha256(raw).hexdigest()


def create_store_backup(
    source_state_dir: str | Path,
    destination_dir: str | Path,
    *,
    dry_run: bool = False,
    overwrite: bool = False,
    created_at_us: int | None = None,
) -> dict[str, Any]:
    """Create a manifest-backed backup of a quiescent store state directory."""
    if created_at_us is not None and (
        isinstance(created_at_us, bool) or not isinstance(created_at_us, int) or created_at_us < 0
    ):
        raise BackupError("created_at_us must be a non-negative integer or None")
    source = Path(source_state_dir)
    destination = Path(destination_dir)
    _reject_symlink(source)
    _reject_symlink(destination)
    if not source.is_dir():
        raise BackupError(f"Source store directory does not exist: {source}")
    if destination.exists() and not destination.is_dir():
        raise BackupError(f"Backup destination is not a directory: {destination}")
    try:
        if destination.resolve().is_relative_to(source.resolve()):
            raise BackupError("Backup destination must not be inside the source store")
    except OSError:
        pass
    if destination.exists() and any(destination.iterdir()) and not overwrite:
        raise BackupError(f"Backup destination is not empty: {destination}")
    files = _source_files(source)
    entries: list[dict[str, Any]] = []
    total_bytes = 0
    if dry_run:
        for path in files:
            size = path.stat().st_size
            total_bytes += size
            entries.append({
                "path": path.relative_to(source).as_posix(),
                "size": size,
                "sha256": _sha256_file(path),
            })
        return {
            "schema": BACKUP_SCHEMA,
            "action": "backup",
            "dry_run": True,
            "source": str(source),
            "destination": str(destination),
            "file_count": len(entries),
            "total_bytes": total_bytes,
            "manifest_sha256": None,
        }
    destination.mkdir(parents=True, exist_ok=True)
    for path in files:
        relative = path.relative_to(source).as_posix()
        target = destination / relative
        _reject_symlink(target)
        if path.name.endswith(".sqlite3"):
            _copy_sqlite(path, target)
        else:
            _copy_stream(path, target)
        size = target.stat().st_size
        digest = _sha256_file(target)
        total_bytes += size
        entries.append({"path": relative, "size": size, "sha256": digest})
    manifest = {
        "schema": MANIFEST_SCHEMA,
        "created_at_us": created_at_us,
        "files": entries,
        "total_bytes": total_bytes,
    }
    manifest_sha = _atomic_manifest(destination / MANIFEST_NAME, manifest)
    return {
        "schema": BACKUP_SCHEMA,
        "action": "backup",
        "dry_run": False,
        "source": str(source),
        "destination": str(destination),
        "file_count": len(entries),
        "total_bytes": total_bytes,
        "manifest_sha256": manifest_sha,
    }


def _verify_error_report(error: str) -> dict[str, Any]:
    """Return a fail-closed `verify_store_backup` report for top-level manifest failures."""
    return {"schema": VERIFY_SCHEMA, "valid": False, "errors": [error], "file_count": 0, "total_bytes": 0}


def _load_backup_manifest(root: Path) -> tuple[Path, list[Any] | None, str | None]:
    """Validate backup root/manifest paths, parse JSON, and extract `files` list."""
    manifest_path = root / MANIFEST_NAME
    try:
        _reject_symlink(root)
        if not root.is_dir():
            return manifest_path, None, "backup directory missing"
        _reject_symlink(manifest_path)
    except BackupError as exc:
        return manifest_path, None, str(exc)
    if not manifest_path.is_file():
        return manifest_path, None, "manifest missing"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return manifest_path, None, f"invalid manifest: {exc}"
    if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA:
        return manifest_path, None, "unsupported manifest schema"
    raw_files = manifest.get("files")
    if not isinstance(raw_files, list):
        return manifest_path, None, "manifest files must be a list"
    return manifest_path, raw_files, None


def _is_unsafe_manifest_path(relative: Any) -> bool:
    """Reject empty, non-string, absolute, traversing, or manifest-colliding relative paths."""
    return (
        not isinstance(relative, str)
        or not relative
        or relative.startswith("/")
        or ".." in Path(relative).parts
        or relative == MANIFEST_NAME
    )


def _is_valid_sha256_hex(digest: Any) -> bool:
    """Check whether `digest` is a lowercase 64-character SHA-256 hex digest."""
    return isinstance(digest, str) and len(digest) == 64 and all(ch in "0123456789abcdef" for ch in digest)


def _validate_manifest_entry_fields(
    entry: Any,
    listed: set[str],
) -> tuple[tuple[str, int, str] | None, str | None]:
    """Validate schema, safety, and uniqueness of one manifest `files` entry."""
    if not isinstance(entry, dict):
        return None, "manifest entry is not an object"
    relative = entry.get("path")
    size = entry.get("size")
    digest = entry.get("sha256")
    if _is_unsafe_manifest_path(relative):
        return None, f"unsafe manifest path: {relative!r}"
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        return None, f"invalid size for {relative}"
    if not _is_valid_sha256_hex(digest):
        return None, f"invalid sha256 for {relative}"
    if relative in listed:
        return None, f"duplicate manifest path: {relative}"
    assert isinstance(relative, str)
    assert isinstance(size, int)
    assert isinstance(digest, str)
    return (relative, size, digest), None


def _verify_manifest_file_entry(root: Path, relative: str, size: int, digest: str) -> tuple[int, str | None]:
    """Verify symlink safety, file presence, byte size, and SHA-256 digest of one backed-up file."""
    target = root / relative
    try:
        _reject_symlink(target)
    except BackupError as exc:
        return 0, str(exc)
    if not target.is_file():
        return 0, f"missing backup file: {relative}"
    actual_size = target.stat().st_size
    if actual_size != size:
        return actual_size, f"size mismatch for {relative}"
    if _sha256_file(target) != digest:
        return actual_size, f"sha256 mismatch for {relative}"
    return actual_size, None


def _verify_manifest_entries(root: Path, raw_files: list[Any]) -> tuple[set[str], int, list[str]]:
    """Verify all entries declared in `manifest['files']` and accumulate errors/bytes."""
    listed: set[str] = set()
    total_bytes = 0
    errors: list[str] = []
    for entry in raw_files:
        parsed, err = _validate_manifest_entry_fields(entry, listed)
        if parsed is None:
            assert err is not None
            errors.append(err)
            continue
        relative, size, digest = parsed
        listed.add(relative)
        entry_bytes, file_err = _verify_manifest_file_entry(root, relative, size, digest)
        total_bytes += entry_bytes
        if file_err is not None:
            errors.append(file_err)
    return listed, total_bytes, errors


def _collect_backup_tree_drift(root: Path, listed: set[str], errors: list[str]) -> None:
    """Append unexpected or unlisted missing files found when walking `backup_dir`."""
    actual_files = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file() and path.relative_to(root).as_posix() != MANIFEST_NAME
    }
    for extra in sorted(actual_files - listed):
        errors.append(f"unexpected backup file: {extra}")
    for missing in sorted(listed - actual_files):
        if not any(missing in message for message in errors):
            errors.append(f"missing backup file: {missing}")


def verify_store_backup(backup_dir: str | Path) -> dict[str, Any]:
    """Verify manifest schema, relative paths, sizes and SHA-256 digests."""
    root = Path(backup_dir)
    manifest_path, raw_files, load_error = _load_backup_manifest(root)
    if load_error is not None or raw_files is None:
        return _verify_error_report(load_error or "invalid manifest")
    listed, total_bytes, errors = _verify_manifest_entries(root, raw_files)
    _collect_backup_tree_drift(root, listed, errors)
    return {
        "schema": VERIFY_SCHEMA,
        "valid": not errors,
        "errors": sorted(errors),
        "file_count": len(listed),
        "total_bytes": total_bytes,
        "manifest_sha256": _sha256_file(manifest_path) if manifest_path.is_file() else None,
    }


def restore_store_backup(
    backup_dir: str | Path,
    target_state_dir: str | Path,
    *,
    dry_run: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Verify and restore a backup into a target state directory."""
    backup = Path(backup_dir)
    target = Path(target_state_dir)
    verification = verify_store_backup(backup)
    if not verification["valid"]:
        raise BackupError("backup verification failed: " + "; ".join(verification["errors"]))
    _reject_symlink(target)
    if target.exists() and not target.is_dir():
        raise BackupError(f"Restore target is not a directory: {target}")
    if target.exists() and any(target.iterdir()) and not force:
        raise BackupError(f"Restore target is not empty: {target}")
    manifest = json.loads((backup / MANIFEST_NAME).read_text(encoding="utf-8"))
    files = manifest["files"]
    if dry_run:
        return {
            "schema": RESTORE_SCHEMA,
            "action": "restore",
            "dry_run": True,
            "backup": str(backup),
            "target": str(target),
            "restored_files": len(files),
            "total_bytes": verification["total_bytes"],
            "chain_verified": None,
        }
    target.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(dir=target.parent, prefix=f".{target.name}.restore-"))
    try:
        for entry in files:
            relative = entry["path"]
            source = backup / relative
            destination = staging / relative
            size, digest = _copy_stream(source, destination)
            if size != entry["size"] or digest != entry["sha256"]:
                raise BackupError(f"backup changed during restore: {relative}")
        if not target.exists():
            os.replace(staging, target)
        elif any(target.iterdir()):
            for entry in files:
                relative = entry["path"]
                source = staging / relative
                destination = target / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                _reject_symlink(destination)
                os.replace(source, destination)
            shutil.rmtree(staging, ignore_errors=True)
        else:
            target.rmdir()
            os.replace(staging, target)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    from .store import UrtLogStore

    reopened = UrtLogStore(target)
    try:
        chain_report = reopened.verify_chain()
    finally:
        reopened.close()
    if not chain_report.get("ok"):
        raise BackupError("restored store chain verification failed")
    return {
        "schema": RESTORE_SCHEMA,
        "action": "restore",
        "dry_run": False,
        "backup": str(backup),
        "target": str(target),
        "restored_files": len(files),
        "total_bytes": verification["total_bytes"],
        "chain_verified": True,
        "chain": chain_report,
    }


__all__ = [
    "BACKUP_SCHEMA",
    "BackupError",
    "MANIFEST_NAME",
    "MANIFEST_SCHEMA",
    "RESTORE_SCHEMA",
    "VERIFY_SCHEMA",
    "create_store_backup",
    "restore_store_backup",
    "verify_store_backup",
]
