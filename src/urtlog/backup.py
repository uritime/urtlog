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


def verify_store_backup(backup_dir: str | Path) -> dict[str, Any]:
    """Verify manifest schema, relative paths, sizes and SHA-256 digests."""
    root = Path(backup_dir)
    errors: list[str] = []
    try:
        _reject_symlink(root)
    except BackupError as exc:
        return {"schema": VERIFY_SCHEMA, "valid": False, "errors": [str(exc)], "file_count": 0, "total_bytes": 0}
    if not root.is_dir():
        return {"schema": VERIFY_SCHEMA, "valid": False, "errors": ["backup directory missing"], "file_count": 0, "total_bytes": 0}
    manifest_path = root / MANIFEST_NAME
    try:
        _reject_symlink(manifest_path)
    except BackupError as exc:
        return {"schema": VERIFY_SCHEMA, "valid": False, "errors": [str(exc)], "file_count": 0, "total_bytes": 0}
    if not manifest_path.is_file():
        return {"schema": VERIFY_SCHEMA, "valid": False, "errors": ["manifest missing"], "file_count": 0, "total_bytes": 0}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return {"schema": VERIFY_SCHEMA, "valid": False, "errors": [f"invalid manifest: {exc}"], "file_count": 0, "total_bytes": 0}
    if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA:
        return {"schema": VERIFY_SCHEMA, "valid": False, "errors": ["unsupported manifest schema"], "file_count": 0, "total_bytes": 0}
    raw_files = manifest.get("files")
    if not isinstance(raw_files, list):
        return {"schema": VERIFY_SCHEMA, "valid": False, "errors": ["manifest files must be a list"], "file_count": 0, "total_bytes": 0}
    listed: set[str] = set()
    total_bytes = 0
    for entry in raw_files:
        if not isinstance(entry, dict):
            errors.append("manifest entry is not an object")
            continue
        relative = entry.get("path")
        size = entry.get("size")
        digest = entry.get("sha256")
        if (
            not isinstance(relative, str)
            or not relative
            or relative.startswith("/")
            or ".." in Path(relative).parts
            or relative == MANIFEST_NAME
        ):
            errors.append(f"unsafe manifest path: {relative!r}")
            continue
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            errors.append(f"invalid size for {relative}")
            continue
        if not isinstance(digest, str) or len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            errors.append(f"invalid sha256 for {relative}")
            continue
        if relative in listed:
            errors.append(f"duplicate manifest path: {relative}")
            continue
        listed.add(relative)
        target = root / relative
        try:
            _reject_symlink(target)
        except BackupError as exc:
            errors.append(str(exc))
            continue
        if not target.is_file():
            errors.append(f"missing backup file: {relative}")
            continue
        actual_size = target.stat().st_size
        total_bytes += actual_size
        if actual_size != size:
            errors.append(f"size mismatch for {relative}")
            continue
        if _sha256_file(target) != digest:
            errors.append(f"sha256 mismatch for {relative}")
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
