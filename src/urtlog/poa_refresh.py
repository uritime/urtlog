"""Bounded periodic refresh and stale-entry expiry for URTLog POA catalogs and discovery sources.

Keeps the trusted verified ``poa_current`` snapshot (``127.0.0.1:11437/v1/poa/catalog``,
300s TTL) fresh before expiry, and periodically re-imports configured loopback
POA registry discovery sources (e.g., ``oqllm-proxy :11437`` and ``willman :8780``)
into ``registry_entries`` with TTL-based and diff-based expiry for removed or
unreachable entries. Discovery imports never write to ``poa_current``.
"""
from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPException
import ipaddress
import json
import math
import os
from pathlib import Path
import stat
import time
from typing import Any, Callable
from urllib.parse import urlsplit

from .dsl import format_utc_us, parse_utc_us
from .poa_catalog import fetch_poa_catalog, validate_snapshot
from .registry import RegistryEntry, UnifiedRegistry, url_prefix_path

DEFAULT_POA_REGISTRY_URLS: tuple[str, ...] = (
    "http://127.0.0.1:11437/v1/poa/registry",
    "http://127.0.0.1:8780/v1/poa/registry",
)
MAX_RESPONSE_BYTES = 1024 * 1024
MIN_TTL_SECONDS = 30
MAX_TTL_SECONDS = 3600
MIN_INTERVAL_SECONDS = 1.0
MAX_CATALOG_INTERVAL_SECONDS = 240.0
REPORT_SCHEMA = "uritime.urtlog.poa-refresh-report/v1"


def _utc_now_us() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1_000_000)


def _is_number(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float))


def validate_loopback_poa_url(url: str) -> tuple[str, int, str, str]:
    """Validate and canonicalize a bare loopback HTTP POA endpoint URL."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("POA source URL must be a non-empty string")
    parsed = urlsplit(url.strip())
    if (
        parsed.scheme != "http"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or parsed.hostname is None
    ):
        raise ValueError(f"POA source URL must be a plain loopback HTTP URL: {url}")
    raw_port = parsed.port
    if raw_port == 0:
        raise ValueError(f"POA source URL port must be 1..65535: {url}")
    port = 80 if raw_port is None else int(raw_port)
    if not 1 <= port <= 65535:
        raise ValueError(f"POA source URL port out of range: {url}")

    raw_host = parsed.hostname.strip().lower()
    connect_host = "127.0.0.1" if raw_host == "localhost" else raw_host
    try:
        addr = ipaddress.ip_address(connect_host)
    except ValueError as exc:
        raise ValueError(f"POA source URL host must be loopback IP or localhost: {url}") from exc
    if not addr.is_loopback:
        raise ValueError(f"POA source URL must target loopback only: {url}")

    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    path_and_query = f"{path}?{parsed.query}" if parsed.query else path
    authority_host = f"[{connect_host}]" if ":" in connect_host else connect_host
    canonical_url = f"http://{authority_host}:{port}{path_and_query}"
    return connect_host, port, path_and_query, canonical_url


def fetch_loopback_json(url: str, timeout: float = 5.0) -> dict[str, Any]:
    """Fetch a JSON object directly from a loopback HTTP endpoint without proxies or redirects."""
    if not _is_number(timeout) or not math.isfinite(timeout) or float(timeout) <= 0:
        raise ValueError("timeout must be a positive finite number")
    connect_host, port, path_and_query, _ = validate_loopback_poa_url(url)
    connection = HTTPConnection(connect_host, port, timeout=float(timeout))
    try:
        connection.request("GET", path_and_query, headers={"Accept": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"POA source returned HTTP {response.status}")
        raw = response.read(MAX_RESPONSE_BYTES + 1)
    except HTTPException as exc:
        raise ValueError(f"invalid HTTP response from POA source: {exc}") from exc
    finally:
        connection.close()
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("POA source response exceeds 1 MiB limit")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("POA source payload must be a JSON object")
    return data


def read_poa_file_json(path: Path | str) -> tuple[str, dict[str, Any]]:
    """Read one regular, non-symlinked local `/v1/poa/registry` JSON manifest safely."""
    if not isinstance(path, (Path, str)) or not str(path).strip():
        raise ValueError("POA source file path must be non-empty")
    candidate = Path(path)
    if candidate.is_symlink():
        raise ValueError(f"Refusing symlinked POA source file: {candidate}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(candidate, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"POA source path must be a regular file: {candidate}")
        if st.st_size > MAX_RESPONSE_BYTES:
            raise ValueError("POA source file exceeds 1 MiB limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_RESPONSE_BYTES:
                raise ValueError("POA source file exceeds 1 MiB limit")
            chunks.append(chunk)
    finally:
        os.close(fd)
    data = json.loads(b"".join(chunks).decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("POA source payload must be a JSON object")
    return f"file://{candidate.resolve()}", data


@dataclass(frozen=True)
class PoaRefreshConfig:
    """Validated bounds for one-shot or periodic POA catalog + registry synchronization."""

    refresh_catalog: bool = True
    source_urls: tuple[str, ...] = DEFAULT_POA_REGISTRY_URLS
    ttl_seconds: int = 300
    timeout_seconds: float = 5.0
    interval_seconds: float = 120.0
    max_cycles: int | None = None
    strict: bool = False
    dry_run: bool = False
    source_files: tuple[Path, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.refresh_catalog, bool):
            raise ValueError("refresh_catalog must be a boolean")
        if not isinstance(self.strict, bool) or not isinstance(self.dry_run, bool):
            raise ValueError("strict and dry_run must be booleans")
        if isinstance(self.ttl_seconds, bool) or not isinstance(self.ttl_seconds, int):
            raise ValueError("ttl_seconds must be an integer")
        if not MIN_TTL_SECONDS <= self.ttl_seconds <= MAX_TTL_SECONDS:
            raise ValueError(f"ttl_seconds must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}")
        if not _is_number(self.timeout_seconds) or not math.isfinite(self.timeout_seconds) or not 0 < float(self.timeout_seconds) <= 60.0:
            raise ValueError("timeout_seconds must be finite in (0, 60]")
        if not _is_number(self.interval_seconds) or not math.isfinite(self.interval_seconds) or float(self.interval_seconds) < MIN_INTERVAL_SECONDS:
            raise ValueError(f"interval_seconds must be finite and >= {MIN_INTERVAL_SECONDS}")
        if self.refresh_catalog and float(self.interval_seconds) > MAX_CATALOG_INTERVAL_SECONDS:
            raise ValueError(
                f"interval_seconds ({self.interval_seconds}) must be <= {MAX_CATALOG_INTERVAL_SECONDS}s when refreshing 300s POA catalog"
            )
        if self.max_cycles is not None:
            if isinstance(self.max_cycles, bool) or not isinstance(self.max_cycles, int) or self.max_cycles < 1:
                raise ValueError("max_cycles must be a positive integer")

        canonical_urls: list[str] = []
        seen: set[str] = set()
        for url in self.source_urls:
            _, _, _, canonical = validate_loopback_poa_url(url)
            if canonical not in seen:
                seen.add(canonical)
                canonical_urls.append(canonical)
        canonical_files: list[Path] = []
        seen_files: set[Path] = set()
        for raw_file in self.source_files:
            if not isinstance(raw_file, (Path, str)) or not str(raw_file).strip():
                raise ValueError("source_files entries must be non-empty paths")
            candidate = Path(raw_file)
            if candidate.is_symlink():
                raise ValueError(f"Refusing symlinked POA source file: {candidate}")
            resolved = candidate.resolve()
            if resolved not in seen_files:
                seen_files.add(resolved)
                canonical_files.append(candidate)
        if not self.refresh_catalog and not canonical_urls and not canonical_files:
            raise ValueError("PoaRefreshConfig requires refresh_catalog=True or at least one source")
        object.__setattr__(self, "source_urls", tuple(canonical_urls))
        object.__setattr__(self, "source_files", tuple(canonical_files))
        object.__setattr__(self, "timeout_seconds", float(self.timeout_seconds))
        object.__setattr__(self, "interval_seconds", float(self.interval_seconds))


@dataclass(frozen=True)
class CatalogRefreshOutcome:
    """Outcome of refreshing the verified local `/v1/poa/catalog` snapshot."""

    attempted: bool
    ok: bool
    revision: str | None
    issued_at: str | None
    expires_at: str | None
    declarations: int
    active_snapshot: bool
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempted": self.attempted,
            "ok": self.ok,
            "revision": self.revision,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "declarations": self.declarations,
            "active_snapshot": self.active_snapshot,
            "error": self.error,
        }


@dataclass(frozen=True)
class SourceRefreshOutcome:
    """Outcome of syncing one loopback `/v1/poa/registry` discovery source."""

    url: str
    ok: bool
    imported: int
    expired_removed: int
    expires_at: str | None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "ok": self.ok,
            "imported": self.imported,
            "expired_removed": self.expired_removed,
            "expires_at": self.expires_at,
            "error": self.error,
        }


@dataclass(frozen=True)
class PoaRefreshReport:
    """Structured single-cycle report returned by `refresh_poa_registry` and CLI."""

    schema: str
    at: str
    dry_run: bool
    ok: bool
    catalog: CatalogRefreshOutcome
    sources: tuple[SourceRefreshOutcome, ...]
    expired_by_ttl: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "at": self.at,
            "dry_run": self.dry_run,
            "ok": self.ok,
            "catalog": self.catalog.to_dict(),
            "sources": [s.to_dict() for s in self.sources],
            "expired_by_ttl": self.expired_by_ttl,
        }


def _mark_rows_expired(
    registry: UnifiedRegistry,
    rows: list[Any],
    *,
    now_us: int,
    stamp_expiry: bool,
) -> int:
    if not rows:
        return 0
    now_iso = format_utc_us(now_us)
    updated = 0
    with registry.conn:
        for row in rows:
            entry = json.loads(row["entry_json"])
            entry["available"] = False
            entry["canonical"] = False
            new_expires = now_iso if stamp_expiry else row["expires_at"]
            entry["expires_at"] = new_expires
            serialized = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            registry.conn.execute(
                """
                UPDATE registry_entries
                SET available = 0, canonical = 0, expires_at = ?, updated_at_us = ?, entry_json = ?
                WHERE address = ?
                """,
                (new_expires, now_us, serialized, row["address"]),
            )
            updated += 1
    return updated


def expire_stale_registry_entries(
    registry: UnifiedRegistry,
    *,
    now_us: int,
    source_url: str | None = None,
    active_addresses: set[str] | None = None,
) -> int:
    """Mark removed or TTL-expired discovery entries unavailable in ``registry_entries``."""
    if source_url is not None:
        keep = active_addresses or set()
        rows = registry.conn.execute(
            "SELECT address, expires_at, entry_json FROM registry_entries WHERE kind = 'uri' AND (available = 1 OR canonical = 1)"
        ).fetchall()
        stale = []
        for row in rows:
            entry = json.loads(row["entry_json"])
            meta = entry.get("metadata") if isinstance(entry.get("metadata"), dict) else {}
            if meta.get("poa_source_url") == source_url and str(row["address"]) not in keep:
                stale.append(row)
        return _mark_rows_expired(registry, stale, now_us=now_us, stamp_expiry=True)

    rows = registry.conn.execute(
        "SELECT address, expires_at, entry_json FROM registry_entries WHERE expires_at IS NOT NULL AND (available = 1 OR canonical = 1)"
    ).fetchall()
    expired = []
    for row in rows:
        raw_exp = row["expires_at"]
        try:
            is_expired = parse_utc_us(str(raw_exp)) <= now_us
        except (ValueError, TypeError, AttributeError):
            is_expired = True
        if is_expired:
            expired.append(row)
    return _mark_rows_expired(registry, expired, now_us=now_us, stamp_expiry=False)


def _sync_poa_payload(
    registry: UnifiedRegistry | None,
    *,
    source_key: str,
    payload: dict[str, Any],
    ttl_seconds: int,
    now_us: int,
    dry_run: bool,
    origin_url: str | None = None,
) -> SourceRefreshOutcome:
    ops_raw = payload.get("operations") if "operations" in payload else payload.get("data")
    if not isinstance(ops_raw, list):
        raise ValueError("POA source response missing 'operations' list")

    valid_ops = [op for op in ops_raw if isinstance(op, dict) and isinstance(op.get("uri"), str) and op["uri"].strip()]
    version = str(payload.get("version") or "1.0.0")
    systems = payload.get("systems")
    primary_system = str(systems[0]) if isinstance(systems, list) and systems else "poa"
    expires_iso = format_utc_us(now_us + int(ttl_seconds) * 1_000_000)

    if dry_run:
        return SourceRefreshOutcome(
            url=source_key,
            ok=True,
            imported=len(valid_ops),
            expired_removed=0,
            expires_at=expires_iso,
        )

    assert registry is not None
    if origin_url is not None:
        registry.upsert(
            RegistryEntry(
                entry_id=url_prefix_path(origin_url).replace("/", ":"),
                kind="url",
                address=origin_url,
                owner=primary_system,
                system=primary_system,
                description=f"POA registry source ({source_key})",
                effects=("read",),
                available=True,
                canonical=True,
                revision=version,
                expires_at=expires_iso,
                metadata={"poa_source_url": source_key, "total_operations": len(valid_ops)},
            )
        )

    seen_uris: set[str] = set()
    imported = 0
    for op in valid_ops:
        uri = str(op["uri"]).strip()
        seen_uris.add(uri)
        system = str(op.get("system") or primary_system)
        effects = tuple(str(e) for e in (op.get("effects") or ("pure",)))
        triggers = tuple(str(t) for t in (op.get("triggers") or ()))
        aliases = tuple(str(a) for a in (op.get("aliases") or ()))
        linked_urn = str(op["urn"]).strip() if op.get("urn") else None
        registry.upsert(
            RegistryEntry(
                entry_id=str(op.get("id") or f"poa:{system}:{uri}"),
                kind="uri",
                address=uri,
                owner=system,
                system=system,
                description=str(op.get("desc") or op.get("description") or uri),
                effects=effects,
                triggers=triggers,
                available=bool(op.get("available", True)),
                canonical=bool(op.get("canonical", True)),
                revision=version,
                expires_at=expires_iso,
                linked_urn=linked_urn,
                aliases=aliases,
                metadata={
                    "parameters": op.get("parameters") or {},
                    "kind": str(op.get("kind") or "proc"),
                    "poa_source_url": source_key,
                },
            )
        )
        imported += 1
        if linked_urn and linked_urn.startswith(("urn:", "ni:")):
            registry.register_urn(
                linked_urn,
                owner=system,
                system=system,
                description=f"Resource URN linked to {uri}",
                metadata={"linked_uri": uri, "poa_source_url": source_key},
            )

    expired_removed = expire_stale_registry_entries(
        registry,
        now_us=now_us,
        source_url=source_key,
        active_addresses=seen_uris,
    )
    return SourceRefreshOutcome(
        url=source_key,
        ok=True,
        imported=imported,
        expired_removed=expired_removed,
        expires_at=expires_iso,
    )


def sync_poa_source(
    registry: UnifiedRegistry | None,
    source_url: str,
    *,
    ttl_seconds: int = 300,
    timeout: float = 5.0,
    now_us: int | None = None,
    dry_run: bool = False,
    fetcher: Callable[[str, float], dict[str, Any]] | None = None,
) -> SourceRefreshOutcome:
    """Fetch one loopback POA registry and sync its operations into ``registry_entries``."""
    if registry is None and not dry_run:
        raise ValueError("A registry is required to persist POA discovery results")
    connect_host, port, _, canonical_url = validate_loopback_poa_url(source_url)
    ts = now_us if now_us is not None else _utc_now_us()
    payload = (fetcher or fetch_loopback_json)(canonical_url, float(timeout))
    origin = f"http://{f'[{connect_host}]' if ':' in connect_host else connect_host}:{port}"
    return _sync_poa_payload(
        registry,
        source_key=canonical_url,
        payload=payload,
        ttl_seconds=ttl_seconds,
        now_us=ts,
        dry_run=dry_run,
        origin_url=origin,
    )


def sync_poa_file(
    registry: UnifiedRegistry | None,
    source_file: Path | str,
    *,
    ttl_seconds: int = 300,
    now_us: int | None = None,
    dry_run: bool = False,
) -> SourceRefreshOutcome:
    """Read one local non-symlinked POA registry JSON manifest and sync into ``registry_entries``."""
    if registry is None and not dry_run:
        raise ValueError("A registry is required to persist POA discovery results")
    ts = now_us if now_us is not None else _utc_now_us()
    source_key, payload = read_poa_file_json(source_file)
    return _sync_poa_payload(
        registry,
        source_key=source_key,
        payload=payload,
        ttl_seconds=ttl_seconds,
        now_us=ts,
        dry_run=dry_run,
    )


def _inspect_poa_snapshot(registry: UnifiedRegistry, now_us: int) -> tuple[str | None, str | None, str | None, int, bool]:
    row = registry.conn.execute(
        "SELECT revision, issued_us, expires_us, declarations_json FROM poa_current WHERE id = 1"
    ).fetchone()
    if row is None:
        return None, None, None, 0, False
    decls = json.loads(row["declarations_json"])
    issued_us = int(row["issued_us"])
    expires_us = int(row["expires_us"])
    active = issued_us <= now_us < expires_us
    return str(row["revision"]), format_utc_us(issued_us), format_utc_us(expires_us), len(decls), active


def refresh_poa_registry(
    registry: UnifiedRegistry | None,
    config: PoaRefreshConfig | None = None,
    *,
    now_fn: Callable[[], int] | None = None,
    fetcher: Callable[[str, float], dict[str, Any]] | None = None,
) -> PoaRefreshReport:
    """Run one POA refresh cycle. Dry runs may omit the registry."""
    cfg = config or PoaRefreshConfig()
    if registry is None and not cfg.dry_run:
        raise ValueError("A registry is required to persist a POA refresh")
    if registry is not None and registry.db_path.is_symlink():
        raise ValueError(f"Refusing symlinked registry database: {registry.db_path}")
    clock = now_fn or _utc_now_us
    now_us = clock()

    catalog_error: str | None = None
    catalog_ok = not cfg.refresh_catalog
    preview = None
    if cfg.refresh_catalog:
        try:
            if cfg.dry_run:
                payload = fetch_poa_catalog(cfg.timeout_seconds)
                preview = validate_snapshot(payload, clock())
            else:
                registry.refresh_poa_catalog(timeout=cfg.timeout_seconds)
            catalog_ok = True
        except (OSError, ValueError, KeyError, TypeError) as exc:
            catalog_error = f"{type(exc).__name__}: {exc}"

    rev, issued_at, expires_at, decl_count, active_snapshot = None, None, None, 0, False
    if preview is not None:
        rev = preview.revision
        issued_at = format_utc_us(preview.issued_at_us)
        expires_at = format_utc_us(preview.expires_at_us)
        decl_count = len(preview.declarations)
    elif registry is not None and not cfg.dry_run:
        rev, issued_at, expires_at, decl_count, active_snapshot = _inspect_poa_snapshot(registry, clock())
    catalog_outcome = CatalogRefreshOutcome(
        attempted=cfg.refresh_catalog,
        ok=catalog_ok,
        revision=rev,
        issued_at=issued_at,
        expires_at=expires_at,
        declarations=decl_count,
        active_snapshot=active_snapshot,
        error=catalog_error,
    )

    source_outcomes: list[SourceRefreshOutcome] = []
    for url in cfg.source_urls:
        try:
            source_outcomes.append(
                sync_poa_source(
                    registry,
                    url,
                    ttl_seconds=cfg.ttl_seconds,
                    timeout=cfg.timeout_seconds,
                    now_us=now_us,
                    dry_run=cfg.dry_run,
                    fetcher=fetcher,
                )
            )
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            source_outcomes.append(
                SourceRefreshOutcome(
                    url=url,
                    ok=False,
                    imported=0,
                    expired_removed=0,
                    expires_at=None,
                    error=f"{type(exc).__name__}: {exc}",
                )
            )
    for source_file in cfg.source_files:
        try:
            source_outcomes.append(
                sync_poa_file(
                    registry,
                    source_file,
                    ttl_seconds=cfg.ttl_seconds,
                    now_us=now_us,
                    dry_run=cfg.dry_run,
                )
            )
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            source_outcomes.append(
                SourceRefreshOutcome(
                    url=f"file://{source_file}",
                    ok=False,
                    imported=0,
                    expired_removed=0,
                    expires_at=None,
                    error=f"{type(exc).__name__}: {exc}",
                )
            )

    expired_by_ttl = 0 if cfg.dry_run else expire_stale_registry_entries(registry, now_us=now_us)
    overall_ok = (catalog_outcome.ok if cfg.refresh_catalog else True) and all(s.ok for s in source_outcomes)
    return PoaRefreshReport(
        schema=REPORT_SCHEMA,
        at=format_utc_us(now_us),
        dry_run=cfg.dry_run,
        ok=overall_ok,
        catalog=catalog_outcome,
        sources=tuple(source_outcomes),
        expired_by_ttl=expired_by_ttl,
    )


def refresh_state_dir(
    state_dir: Path | str,
    config: PoaRefreshConfig | None = None,
    *,
    now_fn: Callable[[], int] | None = None,
    fetcher: Callable[[str, float], dict[str, Any]] | None = None,
) -> PoaRefreshReport:
    """Open ``state_dir/registry.sqlite3`` and run one bounded POA refresh cycle."""
    root = Path(state_dir)
    db_path = root / "registry.sqlite3"
    if db_path.is_symlink():
        raise ValueError(f"Refusing symlinked registry database: {db_path}")
    cfg = config or PoaRefreshConfig()
    if cfg.dry_run:
        return refresh_poa_registry(None, cfg, now_fn=now_fn, fetcher=fetcher)
    with UnifiedRegistry(root) as registry:
        return refresh_poa_registry(registry, cfg, now_fn=now_fn, fetcher=fetcher)


def run_periodic_refresh(
    state_dir: Path | str,
    config: PoaRefreshConfig,
    *,
    sleep_fn: Callable[[float], None] = time.sleep,
    now_fn: Callable[[], int] | None = None,
    fetcher: Callable[[str, float], dict[str, Any]] | None = None,
    on_report: Callable[[PoaRefreshReport], None] | None = None,
) -> list[PoaRefreshReport]:
    """Schedule from each cycle start and retain only the latest report in indefinite mode."""
    reports: deque[PoaRefreshReport] = deque(maxlen=1 if config.max_cycles is None else None)
    cycles = 0
    try:
        while config.max_cycles is None or cycles < config.max_cycles:
            cycle_started = time.monotonic()
            report = refresh_state_dir(state_dir, config, now_fn=now_fn, fetcher=fetcher)
            reports.append(report)
            if on_report is not None:
                on_report(report)
            cycles += 1
            if config.max_cycles is not None and cycles >= config.max_cycles:
                break
            wait = config.interval_seconds - (time.monotonic() - cycle_started)
            if wait > 0:
                sleep_fn(wait)
    except KeyboardInterrupt:
        pass
    return list(reports)


def _report_succeeded(report: PoaRefreshReport, cfg: PoaRefreshConfig) -> bool:
    if cfg.strict:
        return report.ok
    if cfg.refresh_catalog and not report.catalog.ok:
        return False
    if not cfg.refresh_catalog and report.sources and not any(s.ok for s in report.sources):
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m urtlog.poa_refresh",
        description="Bounded periodic POA catalog and registry refresh with stale-entry expiry",
    )
    parser.add_argument("--state", type=Path, required=True, help="URTLog state directory")
    parser.add_argument("--source-url", action="append", default=[], help="Loopback /v1/poa/registry source URL")
    parser.add_argument("--source-file", action="append", type=Path, default=[], help="Local non-symlinked POA registry JSON manifest file")
    parser.add_argument("--no-default-sources", action="store_true", help="Do not include :11437/:8780 default sources")
    parser.add_argument("--skip-catalog", action="store_true", help="Skip verified /v1/poa/catalog snapshot refresh")
    parser.add_argument("--ttl-seconds", type=int, default=300, help="Discovery entry TTL in seconds (30..3600)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Per-request HTTP timeout in seconds")
    parser.add_argument("--loop", action="store_true", help="Run periodic cycles until --max-cycles or SIGINT")
    parser.add_argument("--interval", type=float, default=120.0, help="Target seconds between cycle starts (<=240 when catalog active)")
    parser.add_argument("--max-cycles", type=int, default=None, help="Maximum periodic cycles when --loop is enabled")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any source or catalog refresh fails")
    parser.add_argument("--dry-run", action="store_true", help="Fetch and validate without opening the destination database")
    args = parser.parse_args(argv)

    env_urls = [u.strip() for u in os.environ.get("URTLOG_POA_SOURCE_URLS", "").split(",") if u.strip()]
    env_files = [Path(p.strip()) for p in os.environ.get("URTLOG_POA_SOURCE_FILES", "").split(",") if p.strip()]
    urls: list[str] = [] if args.no_default_sources else list(DEFAULT_POA_REGISTRY_URLS)
    urls.extend(env_urls)
    urls.extend(args.source_url)
    files: list[Path] = [*env_files, *args.source_file]
    cfg = PoaRefreshConfig(
        refresh_catalog=not args.skip_catalog,
        source_urls=tuple(urls),
        source_files=tuple(files),
        ttl_seconds=args.ttl_seconds,
        timeout_seconds=args.timeout,
        interval_seconds=args.interval,
        max_cycles=1 if not args.loop else args.max_cycles,
        strict=args.strict,
        dry_run=args.dry_run,
    )

    if args.loop:
        reports = run_periodic_refresh(
            args.state,
            cfg,
            on_report=lambda rep: print(json.dumps(rep.to_dict(), indent=2, sort_keys=True), flush=True),
        )
        return 0 if reports and _report_succeeded(reports[-1], cfg) else 1

    report = refresh_state_dir(args.state, cfg)
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    return 0 if _report_succeeded(report, cfg) else 1


if __name__ == "__main__":
    raise SystemExit(main())
