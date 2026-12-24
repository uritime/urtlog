"""Unified B-tree indexed Registry for URI processes, URL services, and URN resources.

Compatible with:
- `wellmanifest.mcp/registry/v1` (operation id, uri, owner, effect, availability, revision, expiry)
- Heyasa/OQLLM `/v1/poa/registry` (`operations` menu <= 64 canonical operations for Liquid AI D1)
- `dockuri`, `paxlet`, `taskand`, and `polycell` capability catalogs
"""
from __future__ import annotations

from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any
from urllib.parse import urlsplit
import urllib.request

from . import sqlite_lifecycle
from .adapters import PolyglotUriCatalog, ResolvedCapability
from .dsl import OperationUri, format_utc_us, parse_utc_us, prefix_upper_bound, res_prefix_path
from .poa_catalog import ADVISORY_EFFECTS, ISSUER, fetch_poa_catalog, validate_snapshot
from .security import AccessContext, SecurityPolicy, UrnVault
from .page_cursor import CursorError, decode_cursor, encode_cursor
from .store import (
    UrtLogStore,
    _sqlite_journal_size_limit,
    _wal_checkpoint_interval_seconds,
)

_DEFAULT_REGISTRY_JOURNAL_SIZE_LIMIT_BYTES = 8 * 1024 * 1024
_MAX_POA_REGISTRY_BYTES = 1_048_576
_APIFIT_CATALOG_LIMIT = 64
_APIFIT_OPERATION_SCHEMA_BYTES = 8_192


def _canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _apifit_schemas(cap: ResolvedCapability, declaration: dict[str, Any]) -> dict[str, Any] | None:
    keys = ("inputSchema", "outputSchema")
    binding = {key: cap.metadata[key] for key in keys if key in cap.metadata}
    published = {key: declaration[key] for key in keys if key in declaration}
    if published and declaration.get("version") != cap.version:
        return None
    schemas = binding or published
    if len(schemas) != len(keys) or not all(isinstance(value, dict) for value in schemas.values()):
        return None
    try:
        encoded = _canonical_json(schemas)
        if binding and published and encoded != _canonical_json(published):
            return None
    except (TypeError, ValueError, RecursionError):
        return None
    return json.loads(encoded) if len(encoded) <= _APIFIT_OPERATION_SCHEMA_BYTES else None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None

_REGISTRY_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS registry_entries (
    entry_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('uri', 'url', 'urn')),
    address TEXT NOT NULL UNIQUE,
    path_key TEXT NOT NULL,
    owner TEXT NOT NULL DEFAULT 'unknown',
    system TEXT NOT NULL DEFAULT 'unknown',
    description TEXT NOT NULL DEFAULT '',
    effects_json TEXT NOT NULL DEFAULT '["pure"]',
    triggers_json TEXT NOT NULL DEFAULT '[]',
    sensitivity TEXT NOT NULL DEFAULT 'internal',
    available INTEGER NOT NULL DEFAULT 1,
    canonical INTEGER NOT NULL DEFAULT 1,
    revision TEXT NOT NULL DEFAULT 'unpinned',
    expires_at TEXT,
    updated_at_us INTEGER NOT NULL,
    entry_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS poa_current (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    revision TEXT NOT NULL,
    issued_us INTEGER NOT NULL,
    expires_us INTEGER NOT NULL,
    declarations_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS poa_retired (
    revision TEXT PRIMARY KEY
);

CREATE INDEX IF NOT EXISTS idx_reg_kind_path ON registry_entries(kind, path_key);
CREATE INDEX IF NOT EXISTS idx_reg_system_avail ON registry_entries(system, available, kind);
CREATE INDEX IF NOT EXISTS idx_reg_path ON registry_entries(path_key);
"""


def _utc_now_us() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1_000_000)


_DEFAULT_URL_PORTS: dict[str, str] = {
    "http": "80",
    "ws": "80",
    "https": "443",
    "wss": "443",
    "ftp": "21",
    "ftps": "990",
    "sftp": "22",
    "ssh": "22",
}


def url_prefix_path(url: str) -> str:
    """Normalize a service URL into a B-tree sortable prefix path (`url/<scheme>/<host>/<port>/<path>`).

    Scheme and host are lowercased per RFC 3986, path segments preserve case,
    known schemes resolve their default ports, and unknown schemes without an
    explicit port use the unambiguous `"-"` port slot.
    """
    parsed = urlsplit(url.strip())
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "localhost").lower()
    port = str(parsed.port) if parsed.port is not None else _DEFAULT_URL_PORTS.get(scheme, "-")
    segs = [s for s in parsed.path.split("/") if s]
    return "url/" + "/".join([scheme, host, port, *segs])


@dataclass(frozen=True)
class RegistryEntry:
    """Canonical record for a registered URI process, URL service endpoint, or URN resource."""

    entry_id: str
    kind: str  # "uri" | "url" | "urn"
    address: str
    owner: str = "unknown"
    system: str = "unknown"
    description: str = ""
    effects: tuple[str, ...] = ("pure",)
    triggers: tuple[str, ...] = ()
    sensitivity: str = "internal"
    available: bool = True
    canonical: bool = True
    revision: str = "unpinned"
    expires_at: str | None = None
    linked_urn: str | None = None
    aliases: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def path_key(self) -> str:
        if self.kind == "uri":
            return OperationUri.parse(self.address).op_path
        if self.kind == "url":
            return url_prefix_path(self.address)
        return res_prefix_path(self.address)

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "kind": self.kind,
            "address": self.address,
            "path_key": self.path_key,
            "owner": self.owner,
            "system": self.system,
            "description": self.description,
            "effects": list(self.effects),
            "triggers": list(self.triggers),
            "sensitivity": self.sensitivity,
            "available": self.available,
            "canonical": self.canonical,
            "revision": self.revision,
            "expires_at": self.expires_at,
            "linked_urn": self.linked_urn,
            "aliases": list(self.aliases),
            "metadata": self.metadata,
        }


class UnifiedRegistry:
    """Fast B-tree indexed catalog of URI processes, URL services, and URN resources for humans, MCP, and Liquid D1."""

    def __init__(self, state_dir: Path | str, policy: SecurityPolicy | None = None) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.state_dir / "registry.sqlite3"
        sqlite_lifecycle.acquire_owner(self.db_path)
        self._reader_owner = True
        self.policy = policy or SecurityPolicy()
        self.conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_REGISTRY_SQL)
        self.conn.execute("PRAGMA busy_timeout=10000")
        self.conn.execute(
            f"PRAGMA journal_size_limit={_sqlite_journal_size_limit('URTLOG_REGISTRY_JOURNAL_SIZE_LIMIT', _DEFAULT_REGISTRY_JOURNAL_SIZE_LIMIT_BYTES)}"
        )
        self._wal_checkpoint_lock = threading.Lock()
        self._last_wal_checkpoint_monotonic = time.monotonic()
        self.inline_wal_checkpoint: bool = True

    def close(self) -> None:
        sqlite_lifecycle.close_store(self)

    @contextmanager
    def _reader_connection(self):
        """Open an isolated, query-only connection for registry reads.

        Reading through the shared writer connection races with commits from the
        ingestion thread; readers therefore get their own connection and cannot
        write.
        """

        with sqlite_lifecycle.persistent_reader(
            self.db_path, timeout=10.0, busy_timeout_ms=10000,
        ) as reader:
            yield reader

    def checkpoint_wal(self, mode: str = "PASSIVE") -> tuple[int, int, int]:
        """Run PRAGMA wal_checkpoint on registry.sqlite3 and return (busy, log, checkpointed)."""
        return sqlite_lifecycle.checkpoint_wal(self.conn, mode)

    def _maybe_passive_wal_checkpoint(self) -> None:
        if not getattr(self, "inline_wal_checkpoint", True):
            return
        interval = _wal_checkpoint_interval_seconds()
        if interval <= 0:
            return
        now = time.monotonic()
        with self._wal_checkpoint_lock:
            if (now - self._last_wal_checkpoint_monotonic) < interval:
                return
            self._last_wal_checkpoint_monotonic = now
        try:
            self.conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
        except sqlite3.OperationalError:
            pass

    def __enter__(self) -> "UnifiedRegistry":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def upsert(self, entry: RegistryEntry) -> None:
        now_us = int(datetime.now(timezone.utc).timestamp() * 1_000_000)
        serialized = json.dumps(entry.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO registry_entries(
                    entry_id, kind, address, path_key, owner, system, description,
                    effects_json, triggers_json, sensitivity, available, canonical,
                    revision, expires_at, updated_at_us, entry_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(address) DO UPDATE SET
                    entry_id=excluded.entry_id,
                    path_key=excluded.path_key,
                    owner=excluded.owner,
                    system=excluded.system,
                    description=excluded.description,
                    effects_json=excluded.effects_json,
                    triggers_json=excluded.triggers_json,
                    sensitivity=excluded.sensitivity,
                    available=excluded.available,
                    canonical=excluded.canonical,
                    revision=excluded.revision,
                    expires_at=excluded.expires_at,
                    updated_at_us=excluded.updated_at_us,
                    entry_json=excluded.entry_json
                """,
                (
                    entry.entry_id,
                    entry.kind,
                    entry.address,
                    entry.path_key,
                    entry.owner,
                    entry.system,
                    entry.description,
                    json.dumps(list(entry.effects)),
                    json.dumps(list(entry.triggers)),
                    entry.sensitivity,
                    int(entry.available),
                    int(entry.canonical),
                    entry.revision,
                    entry.expires_at,
                    now_us,
                    serialized,
                ),
            )
        self._maybe_passive_wal_checkpoint()

    def register_url(
        self,
        url: str,
        *,
        entry_id: str | None = None,
        owner: str = "local",
        system: str = "service",
        description: str = "",
        effects: tuple[str, ...] = ("network",),
        available: bool = True,
        revision: str = "observed",
        metadata: dict[str, Any] | None = None,
    ) -> RegistryEntry:
        entry = RegistryEntry(
            entry_id=entry_id or url_prefix_path(url).replace("/", ":"),
            kind="url",
            address=url.strip(),
            owner=owner,
            system=system,
            description=description,
            effects=effects,
            available=available,
            revision=revision,
            metadata=metadata or {},
        )
        self.upsert(entry)
        return entry

    def register_urn(
        self,
        urn: str,
        *,
        entry_id: str | None = None,
        owner: str = "local",
        system: str = "vault",
        description: str = "",
        sensitivity: str = "internal",
        revision: str = "observed",
        metadata: dict[str, Any] | None = None,
    ) -> RegistryEntry:
        entry = RegistryEntry(
            entry_id=entry_id or res_prefix_path(urn).replace("/", ":"),
            kind="urn",
            address=urn.strip(),
            owner=owner,
            system=system,
            description=description,
            effects=("read",),
            sensitivity=sensitivity,
            revision=revision,
            metadata=metadata or {},
        )
        self.upsert(entry)
        return entry

    def refresh_poa_catalog(self, *, timeout: float = 5.0) -> str:
        """Replace the trusted snapshot after validation of the fixed local publisher."""
        snapshot = validate_snapshot(fetch_poa_catalog(timeout), _utc_now_us())
        # A separate connection owns the full transaction even when REST threads
        # share the discovery connection.
        with closing(sqlite3.connect(self.db_path, timeout=10.0)) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("SELECT 1 FROM poa_retired WHERE revision = ?", (snapshot.revision,)).fetchone():
                raise ValueError("POA catalog revision was retired")
            current = conn.execute("SELECT revision, issued_us, expires_us FROM poa_current").fetchone()
            if current is not None:
                revision, issued, expires = current
                if snapshot.issued_at_us < issued or (
                    snapshot.issued_at_us == issued
                    and (snapshot.revision != revision or snapshot.expires_at_us != expires)
                ):
                    raise ValueError("POA catalog snapshot is older or conflicts with the current one")
                if snapshot.revision != revision:
                    conn.execute("INSERT INTO poa_retired VALUES (?)", (revision,))
            conn.execute(
                "INSERT OR REPLACE INTO poa_current VALUES (1, ?, ?, ?, ?)",
                (snapshot.revision, snapshot.issued_at_us, snapshot.expires_at_us, json.dumps(snapshot.declarations)),
            )
        return snapshot.revision

    def _current_poa_snapshot(self) -> sqlite3.Row | None:
        now = _utc_now_us()
        with self._reader_connection() as reader:
            return reader.execute(
                "SELECT * FROM poa_current WHERE issued_us <= ? AND expires_us > ?", (now, now),
            ).fetchone()

    def _qualify_decision_candidate(
        self,
        declaration: dict[str, Any],
        ctx: AccessContext,
        catalog: PolyglotUriCatalog,
        allowed_effects: frozenset[str],
        include_mutating_proposals: bool,
        prefix: str | None,
    ) -> tuple[str, ResolvedCapability | None]:
        uri = declaration["uri"]
        path = OperationUri.parse(uri).op_path
        if not self.policy.can_view_uri(uri, "internal", ctx, op_path=path)[0]:
            return "uri_not_visible", None
        if prefix and not path.startswith(prefix):
            return "prefix_mismatch", None

        effects = frozenset(declaration["effects"])
        if not effects:
            return "no_effects", None
        is_advisory_read = effects <= ADVISORY_EFFECTS
        if not effects <= allowed_effects or (not is_advisory_read and not include_mutating_proposals):
            return "effects_not_allowed", None

        cap = catalog.advisory_binding(uri)
        if cap is None:
            return "no_binding", None
        if frozenset(cap.effects) != effects:
            return "binding_effects_mismatch", None
        if (
            cap.metadata.get("status") in ("disabled", "revoked", "unavailable")
            or (cap.handler is None and (cap.entrypoint is None or not cap.entrypoint.is_file()))
        ):
            return "binding_unavailable", None
        if is_advisory_read:
            permissions = cap.advisory_permissions or cap.required_permissions
        else:
            if (
                cap.proposal_only is not True
                or not isinstance(cap.admission_owner, str)
                or not cap.admission_owner.strip()
                or not cap.advisory_permissions
            ):
                return "proposal_not_admitted", None
            permissions = cap.advisory_permissions
        if not set(permissions) <= ctx.all_memberships:
            return "permission_denied", None
        return "admissible", cap

    def candidate_diagnostics(
        self,
        ctx: AccessContext,
        catalog: PolyglotUriCatalog | None,
        *,
        allowed_effects: frozenset[str] = frozenset({"pure", "read"}),
        include_mutating_proposals: bool = False,
        prefix: str | None = None,
    ) -> dict[str, Any]:
        """Report D1 qualification counts before the candidate limit, with visible URI samples."""
        reasons = dict.fromkeys((
            "admissible", "no_snapshot", "prefix_mismatch", "no_effects", "effects_not_allowed",
            "no_binding", "binding_effects_mismatch", "binding_unavailable", "permission_denied",
            "proposal_not_admitted", "uri_not_visible",
        ), 0)
        if catalog is None:
            reasons["no_snapshot"] += 1
            return reasons
        snapshot = self._current_poa_snapshot()
        if snapshot is None:
            reasons["no_snapshot"] += 1
            return reasons
        samples: dict[str, list[str]] = {key: [] for key in reasons}
        for declaration in json.loads(snapshot["declarations_json"]):
            reason, _ = self._qualify_decision_candidate(
                declaration, ctx, catalog, allowed_effects, include_mutating_proposals, prefix,
            )
            reasons[reason] += 1
            if reason != "uri_not_visible" and len(samples[reason]) < 3:
                samples[reason].append(declaration["uri"])
        return {"counts": reasons, "samples": samples}

    def decision_candidates(
        self,
        ctx: AccessContext,
        catalog: PolyglotUriCatalog | None,
        *,
        allowed_effects: frozenset[str] = frozenset({"pure", "read"}),
        include_mutating_proposals: bool = False,
        prefix: str | None = None,
        limit: int = 64,
    ) -> list[dict[str, Any]]:
        """Return fresh declarations with an exact, permitted local binding."""
        if catalog is None or limit <= 0:
            return []
        snapshot = self._current_poa_snapshot()
        if snapshot is None:
            return []
        out: list[dict[str, Any]] = []
        for declaration in json.loads(snapshot["declarations_json"]):
            _, cap = self._qualify_decision_candidate(
                declaration, ctx, catalog, allowed_effects, include_mutating_proposals, prefix,
            )
            if cap is None:
                continue
            uri = declaration["uri"]
            is_advisory_read = set(cap.effects) <= ADVISORY_EFFECTS
            urn = declaration.get("urn")
            if urn and not self.policy.can_view_urn(urn, "internal", ctx)[0]:
                urn = None
            entry_meta: dict[str, Any] = {
                "kind": declaration["kind"],
                "binding_version": cap.version,
                "candidate_class": "advisory_read" if is_advisory_read else "mutating_proposal",
                "proposal_only": True if not is_advisory_read else bool(cap.proposal_only),
                "execution_allowed": False,
                "requires_owner_admission": not is_advisory_read,
            }
            if cap.admission_owner:
                entry_meta["admission_owner"] = cap.admission_owner
            out.append(RegistryEntry(
                entry_id=f"{ISSUER}:{uri}",
                kind="uri", address=uri, owner=ISSUER, system=declaration["system"],
                description=declaration["desc"], effects=tuple(declaration["effects"]),
                linked_urn=urn, revision=snapshot["revision"], expires_at=format_utc_us(snapshot["expires_us"]),
                metadata=entry_meta,
            ).to_dict())
            if len(out) >= limit:
                break
        return out

    def export_apifit_catalog(
        self, ctx: AccessContext, catalog: PolyglotUriCatalog, *,
        allowed_effects: frozenset[str], limit: int,
    ) -> dict[str, Any]:
        """Project explicit contracts for fresh, authorized local read bindings."""
        snapshot = self._current_poa_snapshot()
        operations: list[dict[str, Any]] = []
        if snapshot is not None:
            declarations = json.loads(snapshot["declarations_json"])
            for declaration in sorted(declarations, key=lambda row: row["uri"]):
                if len(operations) >= min(limit, _APIFIT_CATALOG_LIMIT):
                    break
                _, cap = self._qualify_decision_candidate(
                    declaration, ctx, catalog, allowed_effects & ADVISORY_EFFECTS, False, None,
                )
                if cap is None or not cap.version or not set(cap.required_permissions) <= ctx.all_memberships:
                    continue
                if cap.proposal_only:
                    continue
                schemas = _apifit_schemas(cap, declaration)
                if schemas is None:
                    continue
                operations.append({
                    "id": f"{ISSUER}:{cap.uri}",
                    "uri": cap.uri,
                    "owner": cap.admission_owner or ISSUER,
                    "version": cap.version,
                    "effects": sorted(cap.effects),
                    "requiredPermissions": sorted(cap.required_permissions),
                    "executorState": "available",
                    **schemas,
                })
        projection = {
            "schema": "urtlog.apifit-catalog/v1",
            "revision": snapshot["revision"] if snapshot is not None else None,
            "expiresAt": format_utc_us(snapshot["expires_us"]) if snapshot is not None else None,
            "ttlSeconds": (snapshot["expires_us"] - snapshot["issued_us"]) // 1_000_000 if snapshot is not None else 0,
            "operations": operations,
            "executionAllowed": False,
        }
        return {**projection, "catalogDigest": "sha256:" + sha256(_canonical_json(projection)).hexdigest()}

    def import_poa_registry(self, payload: dict[str, Any]) -> int:
        """Import live Heyasa/OQLLM `/v1/poa/registry` payload (`operations` list)."""
        ops = payload.get("operations") or payload.get("data") or ()
        count = 0
        for idx, op in enumerate(ops):
            if not isinstance(op, dict) or not op.get("uri"):
                continue
            uri = str(op["uri"]).strip()
            system = str(op.get("system") or "poa")
            effects = tuple(str(e) for e in (op.get("effects") or ("pure",)))
            triggers = tuple(str(t) for t in (op.get("triggers") or ()))
            aliases = tuple(str(a) for a in (op.get("aliases") or ()))
            linked_urn = str(op["urn"]).strip() if op.get("urn") else None
            self.upsert(
                RegistryEntry(
                    entry_id=str(op.get("id") or f"poa:{system}:{idx}"),
                    kind="uri",
                    address=uri,
                    owner=system,
                    system=system,
                    description=str(op.get("desc") or op.get("description") or uri),
                    effects=effects,
                    triggers=triggers,
                    available=bool(op.get("available", True)),
                    canonical=bool(op.get("canonical", True)),
                    revision=str(payload.get("version") or "1.0.0"),
                    linked_urn=linked_urn,
                    aliases=aliases,
                    metadata={"parameters": op.get("parameters") or {}, "kind": op.get("kind", "proc")},
                )
            )
            count += 1
            if linked_urn and linked_urn.startswith(("urn:", "ni:")):
                self.register_urn(
                    linked_urn,
                    owner=system,
                    system=system,
                    description=f"Resource URN linked to {uri}",
                    metadata={"linked_uri": uri},
                )
        return count

    def import_poa_registry_url(self, url: str = "http://127.0.0.1:11437/v1/poa/registry", *, timeout: float = 5.0) -> int:
        """Fetch loopback `/v1/poa/registry` and import both the URL service and its canonical URI/URN entries."""
        parsed = urlsplit(url)
        if (
            parsed.scheme != "http"
            or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
        ):
            raise ValueError("import_poa_registry_url only permits literal loopback HTTP origins")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        with opener.open(url, timeout=timeout) as resp:
            raw_bytes = resp.read(_MAX_POA_REGISTRY_BYTES + 1)
        if len(raw_bytes) > _MAX_POA_REGISTRY_BYTES:
            raise ValueError("POA registry response exceeded 1 MiB")
        payload = json.loads(raw_bytes.decode("utf-8"))
        self.register_url(
            f"{parsed.scheme}://{parsed.netloc}",
            owner="heyasa/oqllm",
            system="oqllm",
            description="Local POA operation registry & Liquid D1 decision gateway",
            effects=("read",),
            available=True,
            revision=str(payload.get("version") or "1.0.0"),
        )
        return self.import_poa_registry(payload)

    def import_wellmanifest_mcp_registry(self, payload: dict[str, Any]) -> int:
        """Import `wellmanifest.mcp/registry/v1` registry document."""
        revision = str(payload.get("revision") or "unpinned")
        expires_at = payload.get("expiresAt")
        count = 0
        for op in payload.get("operations") or ():
            if not isinstance(op, dict) or not op.get("uri"):
                continue
            effect = op.get("effect") or "pure"
            effects = (str(effect),) if isinstance(effect, str) else tuple(str(e) for e in effect)
            self.upsert(
                RegistryEntry(
                    entry_id=str(op.get("id") or op["uri"]),
                    kind="uri",
                    address=str(op["uri"]),
                    owner=str(op.get("owner") or "unknown"),
                    system=str(op.get("owner") or "mcp").split("/", 1)[0],
                    description=str(op.get("description") or ""),
                    effects=effects,
                    available=bool(op.get("available", False)),
                    canonical=True,
                    revision=str(op.get("deploymentRevision") or revision),
                    expires_at=str(expires_at) if expires_at else None,
                    metadata={"inputSchema": op.get("inputSchema"), "outputSchema": op.get("outputSchema")},
                )
            )
            count += 1
        return count

    def import_catalog(self, catalog: PolyglotUriCatalog) -> int:
        """Import all capabilities from a `PolyglotUriCatalog` (paxlet, dockuri, taskand, python)."""
        count = 0
        for uri in catalog.list_uris():
            cap = catalog.resolve(uri, strict=True)
            self.upsert(
                RegistryEntry(
                    entry_id=f"{cap.runtime}:{uri}",
                    kind="uri",
                    address=uri,
                    owner=cap.runtime,
                    system=cap.runtime,
                    description=f"{cap.runtime} ({cap.language}) capability -> {cap.target}",
                    effects=cap.effects,
                    available=True,
                    canonical=True,
                    revision=cap.version or "local",
                    metadata=dict(cap.metadata),
                )
            )
            count += 1
        return count

    def sync_from_store_and_vault(self, store: UrtLogStore, vault: UrnVault | None = None, *, limit: int = 500) -> dict[str, int]:
        """Discover observed URIs from `UrtLogStore` and stored URNs from `UrnVault` into the registry."""
        with sqlite_lifecycle.persistent_reader(store.db_path, timeout=10.0) as reader:
            uri_rows = reader.execute(
                "SELECT uri_raw, source, repository, count(*) AS cnt FROM events GROUP BY uri_raw ORDER BY cnt DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        # Snapshot the known addresses once instead of reading the shared writer
        # connection per row; `uri_rows` is already distinct by uri_raw.
        with self._reader_connection() as reader:
            known_addresses = {str(row[0]) for row in reader.execute("SELECT address FROM registry_entries")}
        uris_added = 0
        for row in uri_rows:
            uri = str(row["uri_raw"])
            if uri in known_addresses:
                continue
            self.upsert(
                RegistryEntry(
                    entry_id=f"observed:{uri}",
                    kind="uri",
                    address=uri,
                    owner=str(row["repository"] or row["source"]),
                    system=str(row["source"]),
                    description=f"Observed {row['source']} operation ({row['cnt']} events)",
                    effects=(),
                    available=False,
                    canonical=False,
                    revision="observed",
                )
            )
            uris_added += 1

        urns_added = 0
        if vault is not None and vault.meta_dir.is_dir():
            for meta_file in sorted(vault.meta_dir.glob("*.json"))[:limit]:
                meta = json.loads(meta_file.read_text(encoding="utf-8"))
                urn = meta.get("urn")
                if not urn:
                    continue
                self.register_urn(
                    str(urn),
                    owner=str(meta.get("owner_principal") or "vault"),
                    system="vault",
                    description=f"Vault artifact ({meta.get('media_type')}, {meta.get('size_bytes')}B)",
                    sensitivity=str(meta.get("sensitivity") or "internal"),
                    revision=str(meta.get("digest") or "observed"),
                    metadata={"recipients": meta.get("recipients") or [], "commissioned_by": meta.get("commissioned_by")},
                )
                urns_added += 1
        return {"uris_added": uris_added, "urns_added": urns_added}

    def search(
        self,
        ctx: AccessContext,
        *,
        kind: str | None = None,
        prefix: str | None = None,
        system: str | None = None,
        effect: str | None = None,
        only_available: bool = False,
        only_canonical: bool = False,
        exclude_observed: bool = False,
        text: str | None = None,
        limit: int = 64,
    ) -> list[dict[str, Any]]:
        """ACL-filtered, O(log N) prefix-tree search across URI processes, URL services, and URN resources.

        Filters and ACLs apply before the limit (BUS-03), identically for URI, URL and URN
        entries, so a visible entry is never hidden behind filtered or inaccessible ones.
        """
        filters = {"kind": kind, "prefix": prefix, "system": system, "effect": effect,
                   "only_available": only_available, "only_canonical": only_canonical,
                   "exclude_observed": exclude_observed, "text": text}
        items, _ = self._search_scan(ctx, filters, limit=limit, after=None)
        return items

    SEARCH_FILTERS = frozenset({"kind", "prefix", "system", "effect", "only_available", "only_canonical",
                                "exclude_observed", "text"})

    def search_page(self, ctx: AccessContext, *, cursor: str | None = None, limit: int = 64,
                    **filters: Any) -> dict[str, Any]:
        """One ACL-filtered registry page plus an opaque `next_cursor`; keyset (kind, path_key, entry_id)."""
        unknown = set(filters) - self.SEARCH_FILTERS
        if unknown:
            raise TypeError(f"unknown registry filters: {sorted(unknown)}")
        bound = {k: v for k, v in sorted(filters.items()) if v is not None and v is not False and v != ""}
        after = None
        if cursor:
            position = decode_cursor(cursor, "urtlog.registry", bound, ctx, arity=3)
            if not all(isinstance(v, str) for v in position):
                raise CursorError("cursor position is malformed")
            after = (position[0], position[1], position[2])
        items, last = self._search_scan(ctx, filters, limit=limit, after=after)
        next_cursor = encode_cursor("urtlog.registry", bound, ctx, list(last)) if last is not None else None
        return {"schema": "urtlog.registry.page/v1", "count": len(items), "items": items, "next_cursor": next_cursor}

    def _search_scan(
        self, ctx: AccessContext, filters: dict[str, Any], *, limit: int, after: tuple[str, str, str] | None,
    ) -> tuple[list[dict[str, Any]], tuple[str, str, str] | None]:
        kind, prefix, system = filters.get("kind"), filters.get("prefix"), filters.get("system")
        effect, text = filters.get("effect"), filters.get("text")
        only_available, only_canonical = bool(filters.get("only_available")), bool(filters.get("only_canonical"))
        exclude_observed = bool(filters.get("exclude_observed"))
        clauses: list[str] = []
        params: list[Any] = []
        if kind:
            clauses.append("kind = ?")
            params.append(kind)
        if prefix:
            clauses.append("path_key >= ? AND path_key < ?")
            params.extend([prefix, prefix_upper_bound(prefix)])
        if system:
            clauses.append("system = ?")
            params.append(system)
        if only_available:
            clauses.append("kind != 'uri' AND available = 1")
        if only_canonical:
            clauses.append("kind != 'uri' AND canonical = 1")
        if exclude_observed:
            clauses.append("revision != 'observed' AND entry_id NOT LIKE 'observed:%'")

        want = max(1, min(3072, int(limit)))
        batch = max(64, min(3072, want * 3))
        q_lower = text.strip().lower() if text else None
        now = _utc_now_us()
        position = after
        out: list[dict[str, Any]] = []
        last_returned: tuple[str, str, str] | None = None
        exhausted = False
        while len(out) < want:
            page_clauses, page_params = list(clauses), list(params)
            if position is not None:
                page_clauses.append("(kind, path_key, entry_id) > (?, ?, ?)")
                page_params.extend(position)
            sql = "SELECT entry_id, kind, path_key, entry_json FROM registry_entries"
            if page_clauses:
                sql += " WHERE " + " AND ".join(page_clauses)
            sql += " ORDER BY kind ASC, path_key ASC, entry_id ASC LIMIT ?"
            page_params.append(batch)
            rows = self.conn.execute(sql, page_params).fetchall()
            for index, row in enumerate(rows):
                position = (str(row["kind"]), str(row["path_key"]), str(row["entry_id"]))
                item = self._visible_entry(row["entry_json"], ctx, only_available=only_available,
                                           effect=effect, q_lower=q_lower, now=now)
                if item is None:
                    continue
                out.append(item)
                last_returned = position
                if len(out) >= want:
                    exhausted = index == len(rows) - 1 and len(rows) < batch
                    break
            else:
                if len(rows) < batch:
                    exhausted = True
                    break
        return out, (None if exhausted or len(out) < want else last_returned)

    def _visible_entry(self, entry_json: str, ctx: AccessContext, *, only_available: bool, effect: str | None,
                       q_lower: str | None, now: int) -> dict[str, Any] | None:
        item = json.loads(entry_json)
        if item["kind"] == "uri":
            item["available"] = item["canonical"] = False
        if only_available and item.get("expires_at") is not None:
            try:
                if parse_utc_us(item["expires_at"]) <= now:
                    return None
            except (ValueError, TypeError, AttributeError):
                return None
        if effect and effect.lower() not in [e.lower() for e in item.get("effects") or ()]:
            return None
        if q_lower:
            blob = " ".join(
                [
                    item["address"],
                    item["path_key"],
                    item.get("description", ""),
                    item.get("system", ""),
                    " ".join(item.get("triggers") or ()),
                ]
            ).lower()
            if q_lower not in blob:
                return None
        # Fail-closed ACL filtering, with the same rule shape for URI, URL and URN entries.
        if item["kind"] == "uri":
            ok, _ = self.policy.can_view_uri(item["address"], item["sensitivity"], ctx, op_path=item["path_key"])
        elif item["kind"] == "urn":
            ok, _ = self.policy.can_view_urn(item["address"], item["sensitivity"], ctx, res_path=item["path_key"])
        elif item["kind"] == "url":
            ok, _ = self.policy.can_view_url(item["address"], item["sensitivity"], ctx, url_path=item["path_key"])
        else:
            return None  # An unknown kind is not evidence of visibility.
        return item if ok else None

    def export_poa_registry(
        self, ctx: AccessContext, *, catalog: PolyglotUriCatalog | None = None,
        allowed_effects: frozenset[str] = frozenset({"pure", "read"}),
        include_mutating_proposals: bool = False,
        limit: int = 64,
    ) -> dict[str, Any]:
        """Export canonical URI operations in `/v1/poa/registry` format for Heyasa & Liquid AI D1."""
        rows = self.decision_candidates(
            ctx, catalog, allowed_effects=allowed_effects,
            include_mutating_proposals=include_mutating_proposals, limit=min(64, limit),
        )
        ops = [
            {
                "id": r["entry_id"],
                "uri": r["address"],
                "system": r["system"],
                "kind": r.get("metadata", {}).get("kind", "proc"),
                "desc": r["description"],
                "triggers": r.get("triggers") or [],
                "effects": r.get("effects") or ["pure"],
                "urn": r.get("linked_urn"),
                "aliases": r.get("aliases") or [],
                "parameters": r.get("metadata", {}).get("parameters") or {},
                "canonical": True,
                "revision": r["revision"],
                "expires_at": r["expires_at"],
                "candidate_class": r.get("metadata", {}).get("candidate_class", "advisory_read"),
                "proposal_only": bool(r.get("metadata", {}).get("proposal_only", False)),
                "requires_owner_admission": bool(r.get("metadata", {}).get("requires_owner_admission", False)),
                "admission_owner": r.get("metadata", {}).get("admission_owner"),
            }
            for r in rows
            if r["address"].startswith(("proc://", "task://", "subllm://", "urn:"))
        ]
        return {
            "object": "poa.registry",
            "version": "1.0.0",
            "total": len(ops),
            "systems": sorted({o["system"] for o in ops}),
            "operations": ops,
        }

    def export_wellmanifest_mcp_registry(self, ctx: AccessContext, *, limit: int = 64) -> dict[str, Any]:
        """Export registered operations in `wellmanifest.mcp/registry/v1` contract shape."""
        rows = self.search(ctx, kind="uri", limit=limit)
        now_iso = format_utc_us(int(datetime.now(timezone.utc).timestamp() * 1_000_000))
        return {
            "schema": "wellmanifest.mcp/registry/v1",
            "revision": f"urtlog-live-{now_iso}",
            "expiresAt": now_iso,
            "operations": [
                {
                    "id": r["entry_id"],
                    "uri": r["address"],
                    "description": r["description"],
                    "owner": r["owner"],
                    "effect": (r.get("effects") or ["pure"])[0],
                    "available": bool(r.get("available", True)),
                    "deploymentRevision": r.get("revision", "local"),
                    "inputSchema": r.get("metadata", {}).get("inputSchema") or {"type": "object"},
                    "outputSchema": r.get("metadata", {}).get("outputSchema") or {"type": "object"},
                }
                for r in rows
            ],
        }
