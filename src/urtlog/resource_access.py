"""Export the UnifiedRegistry as `wellmanifest.resource-access-catalog/v1`.

The standard lives in `wellmanifest/account-runtime` (`docs/RESOURCE_ACCESS.md`).
The export is evidence only and keeps the existing fail-closed availability rules:

- Only fresh POA declarations with an exact, permitted local binding
  (`UnifiedRegistry.decision_candidates`, advisory reads) become invocable operations.
- Other `uri` entries stay non-invocable, matching `UnifiedRegistry.search()`.
  Entries observed in the event log are exported as expiring `discovered` observations.
- `url` services and `urn` devices/data become invocable only when available,
  unexpired and read-only. Secret URNs become `credential-ref` entries behind `vault://`.
- Entries whose effects cannot be expressed without a grant and readback operation
  (mutating effects) or whose address is not a safe locator are skipped and counted.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from .dsl import parse_utc_us
from .uribus_delivery import DELIVERY_HANDLERS
from .uribus_vocabulary import VOCABULARY_HANDLERS

if TYPE_CHECKING:  # pragma: no cover
    from .adapters import PolyglotUriCatalog
    from .registry import UnifiedRegistry
    from .security import AccessContext

SCHEMA_URI = "https://wellmanifest.dev/schemas/resource-access/v1"
SCHEMA_ID = "wellmanifest.resource-access-catalog/v1"
CATALOG_ID = "uritime-urtlog-unified-registry"
DETAIL_REF = "schema://wellmanifest.dev/logs/urtlog-bridge-profile/v1"
MCP_DETAIL_REF = "schema://wellmanifest.dev/mcp/registry/v1"
SOURCE_POA = "registry://uritime.urtlog/poa-catalog/v1"
SELF_ADDRESS = "urn:uritime:urtlog:unified-registry"
DISCOVERED_TTL = timedelta(hours=24)
BOUNDARY = {
    "acts": False,
    "authority": "evidence-only",
    "knowledgeGrantsAuthority": False,
    "credentialValuesAllowed": False,
    "discoveryGrantsInvocation": False,
    "gapFallback": "knowledge-gap",
    "supervisorDecisionScope": "declared-resources-only",
    "supervisorMayAddResources": False,
    "supervisorMayGrantAuthority": False,
}
_EFFECT_MAP = {"pure": "observe", "observe": "observe", "read": "read", "fs:read": "read", "docker:read": "read"}
SOURCE_URIBUS = "registry://uritime.urtlog/uribus-handlers/v1"
_URIBUS_HANDLER_EFFECTS: dict[str, str] = {
    "proc://uribus/system/ping": "observe",
    "proc://uribus/profile/conformance": "observe",
    "proc://uribus/metrics/plan-to-log": "observe",
    "proc://uribus/telemetry/reuse-summary": "observe",
    "proc://uribus/sandbox/last-check": "observe",
    "proc://urirun/frameworks/list": "observe",
    "proc://uribus/permissions/check": "read",
    "proc://uribus/delegation/authorize": "read",
    "proc://uribus/registry/search": "read",
    "proc://uribus/registry/poa": "read",
    "proc://uribus/task/plan": "read",
    "proc://uribus/task/status": "read",
    "proc://uribus/decision/d1": "read",
    "proc://uribus/eval/circuit-breaker": "read",
    "proc://uribus/eval/scorecard": "read",
    "proc://uribus/device/discover": "read",
    "proc://uribus/app/discover": "read",
    "proc://uribus/code/discover": "read",
    "proc://uribus/sql/schema": "observe",
    "proc://uribus/sql/query": "read",
    "proc://uribus/heyasa/receipts-stats": "observe",
    "proc://uribus/heyasa/schedule": "observe",
    "proc://heyasa/status": "observe",
    "proc://willman/status": "observe",
    "proc://planfile/status": "observe",
    "proc://onedev/status": "observe",
    "proc://taskand/status": "observe",
    "proc://autonomy/status": "observe",
    "proc://willman/blockers/summary": "observe",
    "proc://uribus/eval/blockers": "observe",
    "proc://subactor/repo/audit": "observe",
    "proc://uribus/llm/providers/status": "observe",
    "proc://uribus/validator/status": "observe",
    "proc://uribus/wellman/fleet/conformance": "observe",
    "proc://uribus/deployment/drift": "observe",
    "proc://uribus/registry/list": "observe",
    **dict.fromkeys(DELIVERY_HANDLERS, "observe"),
    **dict.fromkeys(VOCABULARY_HANDLERS, "observe"),
}
_LOCATOR = re.compile(r"\A[a-z][a-z0-9+.-]{0,31}:[A-Za-z0-9._~:/@%+-]{1,287}\Z")
_IDENT_BAD = re.compile(r"[^a-z0-9._-]+")
_REPO_BAD = re.compile(r"[^a-z0-9._/-]+")
_CORE_URIBUS_PRIORITY = {
    "proc://uribus/system/ping": 0,
    "proc://uribus/profile/conformance": 1,
    "proc://uribus/decision/d1": 2,
    "proc://uribus/device/discover": 3,
}


def _iso(us: int) -> str:
    return datetime.fromtimestamp(us // 1_000_000, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha(value: Any) -> str:
    blob = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _identifier(raw: str, fallback: str) -> str:
    text = _IDENT_BAD.sub("-", str(raw or "").strip().lower()).strip("-.")[:96]
    return text if text[:1].isalpha() else fallback


def _owner_ref(owner: str) -> str:
    path = _REPO_BAD.sub("-", str(owner or "unknown").strip().lower()).strip("/-.")
    path = "/".join(seg for seg in path.split("/") if seg not in ("", ".", ".."))
    if not path[:1].isalpha():
        path = "unknown"
    authority = "github.com" if "/" in path else "local"
    return f"repository://{authority}/{path}"[:240]


def _safe_locator(address: str) -> bool:
    if not isinstance(address, str) or not _LOCATOR.fullmatch(address):
        return False
    if "://" in address:
        rest = address.partition("://")[2]
        authority, _, path = rest.partition("/")
        if not authority or "@" in authority and ":" in authority.rpartition("@")[0]:
            return False
        host, sep, port = authority.rpartition("@")[2].partition(":")
        if not host or ".." in host or host.startswith(".") or host.endswith("."):
            return False
        if sep and (not port.isdigit() or not 1 <= int(port) <= 65535):
            return False
        segments = re.split(r"[/:]", path) if path else []
    else:
        segments = address.split(":")
    return all(seg not in ("", ".", "..") for seg in segments)


def _effects(raw: Any) -> list[str] | None:
    """Map registry effects to the shared vocabulary; `None` when any effect mutates."""
    out: list[str] = []
    for effect in raw or ():
        mapped = _EFFECT_MAP.get(str(effect).strip().lower())
        if mapped is None:
            return None
        if mapped not in out:
            out.append(mapped)
    return out


def _resource(
    *, kind: str, cls: str, address: str, owner: str, source: str, observed_us: int,
    expires_us: int | None, effects: list[str], invocable: bool, detail: list[str],
    revision_basis: Any, source_ref: str | None = None,
) -> dict[str, Any]:
    return {
        "id": f"{kind}-{hashlib.sha256(address.encode('utf-8')).hexdigest()[:20]}",
        "kind": kind,
        "class": cls,
        "address": address,
        "ownerRef": _owner_ref(owner),
        "provenance": {
            "mode": source,
            "sourceRef": source_ref or f"registry://uritime.urtlog/unified-registry/{kind}/v1",
            "revision": _sha(revision_basis),
            "observedAt": _iso(observed_us),
            "expiresAt": None if expires_us is None else _iso(expires_us),
        },
        "effects": effects,
        "requires": [],
        "control": {"grantMode": "none", "readbackOperationRefs": []},
        "detailRefs": detail,
        "invocable": invocable,
    }


def _collect_registry_rows(registry: UnifiedRegistry, ctx: AccessContext, search_limit: int) -> list[dict[str, Any]]:
    """Fetch URL, URN, and URI entries per kind so observed entries cannot starve canonical resources."""
    def _search_kind(entry_kind: str, exclude_observed: bool) -> list[dict[str, Any]]:
        if exclude_observed:
            try:
                return registry.search(ctx, kind=entry_kind, limit=search_limit, exclude_observed=True)
            except TypeError:
                return registry.search(ctx, kind=entry_kind, limit=search_limit)
        return registry.search(ctx, kind=entry_kind, limit=search_limit)

    priority_rows: list[dict[str, Any]] = []
    observed_rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    batches = (
        _search_kind("url", True),
        _search_kind("urn", True),
        _search_kind("uri", True),
        _search_kind("url", False),
        _search_kind("urn", False),
        _search_kind("uri", False),
    )
    for batch in batches:
        for item in batch:
            key = (str(item.get("kind") or ""), str(item.get("address") or ""))
            if key in seen:
                continue
            seen.add(key)
            is_observed = item.get("revision") == "observed" or str(item.get("entry_id", "")).startswith("observed:")
            if key[0] == "url" or (key[0] == "urn" and str(item.get("sensitivity") or "") == "secret") or not is_observed:
                priority_rows.append(item)
            else:
                observed_rows.append(item)
    return [*priority_rows, *observed_rows]


def _add_catalog_resource(
    resources: dict[tuple[str, str], dict[str, Any]],
    skipped: dict[str, int],
    item: dict[str, Any],
    limit: int,
) -> None:
    key = (item["kind"], item["address"])
    if key in resources:
        return
    if len(resources) >= limit:
        skipped["limit"] += 1
        return
    resources[key] = item


def _export_poa_candidate(
    row: Mapping[str, Any],
    *,
    observed: int,
    now: int,
    limit: int,
    resources: dict[tuple[str, str], dict[str, Any]],
    skipped: dict[str, int],
) -> None:
    effects = _effects(row.get("effects"))
    address = str(row.get("address", ""))
    if not effects:
        skipped["mutating"] += 1
        return
    if not _safe_locator(address):
        skipped["unsafe_address"] += 1
        return
    raw_exp = row.get("expires_at")
    expires = parse_utc_us(raw_exp) if raw_exp else None
    if expires is not None and expires <= observed:
        skipped["expired"] += 1
        return
    _add_catalog_resource(
        resources,
        skipped,
        _resource(
            kind="operation",
            cls=_identifier(row.get("metadata", {}).get("kind", "proc"), "proc"),
            address=address,
            owner=str(row.get("system") or "oqllm"),
            source="generated",
            source_ref=SOURCE_POA,
            observed_us=observed,
            expires_us=expires,
            effects=effects,
            invocable=(expires is None or expires > now),
            detail=[DETAIL_REF],
            revision_basis=row,
        ),
        limit,
    )


def _export_poa_operations(
    registry: UnifiedRegistry,
    ctx: AccessContext,
    catalog: PolyglotUriCatalog | None,
    *,
    allowed_effects: frozenset[str],
    now: int,
    limit: int,
    resources: dict[tuple[str, str], dict[str, Any]],
    skipped: dict[str, int],
) -> None:
    snapshot = registry.conn.execute(
        "SELECT issued_us FROM poa_current WHERE issued_us <= ? AND expires_us > ?", (now, now),
    ).fetchone()
    observed = min(int(snapshot["issued_us"]) if snapshot else now, now)
    for row in registry.decision_candidates(ctx, catalog, allowed_effects=allowed_effects, limit=64):
        _export_poa_candidate(row, observed=observed, now=now, limit=limit, resources=resources, skipped=skipped)


def _export_uribus_handlers(
    uribus: Any | None,
    *,
    now: int,
    limit: int,
    resources: dict[tuple[str, str], dict[str, Any]],
    skipped: dict[str, int],
) -> None:
    if uribus is None:
        return
    raw_handlers = list((uribus.status() or {}).get("handlers") or ())
    # Export core UriBus routes ahead of extended observability probes when a tight catalog limit applies.
    handlers = sorted(raw_handlers, key=lambda item: (_CORE_URIBUS_PRIORITY.get(str(item), 10), str(item)))
    for pattern in handlers:
        address = str(pattern or "").strip()
        if "*" in address or not _safe_locator(address):
            if address:
                skipped["unsafe_address"] += 1
            continue
        handler_effect = _URIBUS_HANDLER_EFFECTS.get(address)
        if handler_effect is None:
            skipped["mutating"] += 1
            continue
        _add_catalog_resource(
            resources,
            skipped,
            _resource(
                kind="operation",
                cls="proc",
                address=address,
                owner="uritime/urtlog",
                source="declared",
                source_ref=SOURCE_URIBUS,
                observed_us=now,
                expires_us=None,
                effects=[handler_effect],
                invocable=True,
                detail=[DETAIL_REF],
                revision_basis={"handler": address, "effect": handler_effect},
            ),
            limit,
        )


def _parse_entry_expiry(item: Mapping[str, Any], observed: int) -> tuple[int | None, bool]:
    raw_exp = item.get("expires_at")
    if not raw_exp:
        return None, False
    try:
        expires = parse_utc_us(raw_exp)
    except (ValueError, TypeError, AttributeError):
        return None, True
    if expires <= observed:
        return expires, True
    return expires, False


def _classify_registry_entry(
    item: Mapping[str, Any],
    address: str,
    effects: list[str],
) -> tuple[str, str, bool]:
    reg_kind = item.get("kind")
    meta = item.get("metadata") or {}
    if reg_kind == "uri":
        return "operation", _identifier(meta.get("kind", "proc"), "proc"), False  # fail-closed parity with search()
    if reg_kind == "url":
        return "service", _identifier(address.partition(":")[0] + "-endpoint", "endpoint"), bool(item.get("available")) and bool(effects)
    is_device = bool(meta.get("device_id")) or str(item.get("description", "")).startswith("Device ")
    kind = "device" if is_device else "data-source"
    cls = "tellmesh-device" if is_device else _identifier(str(item.get("system") or "") + "-urn", "urn")
    return kind, cls, bool(item.get("available")) and bool(effects)


def _build_non_secret_registry_resource(
    item: Mapping[str, Any],
    address: str,
    observed: int,
    expires: int | None,
    effects: list[str],
    now: int,
) -> dict[str, Any]:
    meta = item.get("metadata") or {}
    kind, cls, invocable = _classify_registry_entry(item, address, effects)
    source = "generated"
    if item.get("revision") == "observed" or str(item.get("entry_id", "")).startswith("observed:"):
        source = "discovered"
        invocable = False
        if expires is None:
            expires = observed + int(DISCOVERED_TTL.total_seconds() * 1_000_000)
    if expires is not None and expires <= now:
        invocable = False
    detail = [DETAIL_REF] + ([MCP_DETAIL_REF] if "inputSchema" in meta else [])
    return _resource(
        kind=kind,
        cls=cls,
        address=address,
        owner=item.get("owner", ""),
        source=source,
        observed_us=observed,
        expires_us=expires,
        effects=effects,
        invocable=invocable,
        detail=detail,
        revision_basis=item,
    )


def _export_registry_entry(
    item: Mapping[str, Any],
    *,
    updated: Mapping[str, int],
    now: int,
    limit: int,
    resources: dict[tuple[str, str], dict[str, Any]],
    skipped: dict[str, int],
) -> None:
    address = str(item.get("address") or "")
    if not _safe_locator(address):
        skipped["unsafe_address"] += 1
        return
    observed = min(updated.get(address, now), now)
    observed -= observed % 1_000_000
    expires, is_expired = _parse_entry_expiry(item, observed)
    if is_expired:
        skipped["expired"] += 1
        return
    sensitivity = str(item.get("sensitivity") or "internal")
    if item.get("kind") == "urn" and sensitivity == "secret":
        _add_catalog_resource(
            resources,
            skipped,
            _resource(
                kind="credential-ref",
                cls="vault-ref",
                address=f"vault://uritime.urtlog/{address}",
                owner=item.get("owner") or "unknown",
                source="generated",
                observed_us=observed,
                expires_us=expires,
                effects=[],
                invocable=False,
                detail=[],
                revision_basis=item,
            ),
            limit,
        )
        return
    effects = _effects(item.get("effects"))
    if effects is None:
        skipped["mutating"] += 1
        return
    _add_catalog_resource(
        resources,
        skipped,
        _build_non_secret_registry_resource(item, address, observed, expires, effects, now),
        limit,
    )


def _export_registry_rows(
    registry: UnifiedRegistry,
    ctx: AccessContext,
    *,
    now: int,
    limit: int,
    resources: dict[tuple[str, str], dict[str, Any]],
    skipped: dict[str, int],
) -> None:
    search_limit = max(1, min(1023, limit))
    rows = _collect_registry_rows(registry, ctx, search_limit)
    updated = {
        r["address"]: int(r["updated_at_us"])
        for r in registry.conn.execute("SELECT address, updated_at_us FROM registry_entries").fetchall()
    }
    for item in rows:
        _export_registry_entry(
            item,
            updated=updated,
            now=now,
            limit=limit,
            resources=resources,
            skipped=skipped,
        )


def export_resource_access_catalog(
    registry: UnifiedRegistry,
    ctx: AccessContext,
    *,
    catalog: PolyglotUriCatalog | None = None,
    uribus: Any | None = None,
    allowed_effects: frozenset[str] = frozenset({"pure", "read"}),
    limit: int = 256,
    now_us: int | None = None,
    skipped_out: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Return an ACL-filtered `wellmanifest.resource-access-catalog/v1` document.

    Counts of entries that could not be exported conformantly are written into
    `skipped_out` when given; the document itself stays closed.
    """
    now = int(now_us if now_us is not None else datetime.now(UTC).timestamp() * 1_000_000)
    now = now - now % 1_000_000
    limit = max(1, min(1023, int(limit)))  # one slot stays reserved for the registry itself
    resources: dict[tuple[str, str], dict[str, Any]] = {}
    skipped = {"mutating": 0, "unsafe_address": 0, "expired": 0, "limit": 0}

    _export_poa_operations(
        registry,
        ctx,
        catalog,
        allowed_effects=allowed_effects,
        now=now,
        limit=limit,
        resources=resources,
        skipped=skipped,
    )
    _export_uribus_handlers(uribus, now=now, limit=limit, resources=resources, skipped=skipped)
    _export_registry_rows(registry, ctx, now=now, limit=limit, resources=resources, skipped=skipped)

    # The registry itself is always a readable data source, so the catalog is never empty.
    resources.setdefault(("data-source", SELF_ADDRESS), _resource(
        kind="data-source", cls="unified-registry", address=SELF_ADDRESS, owner="uritime/urtlog",
        source="declared", observed_us=now, expires_us=None, effects=["read"], invocable=True,
        detail=[DETAIL_REF], revision_basis={"registry": registry.db_path.name},
    ))
    if skipped_out is not None:
        skipped_out.update(skipped)
    ordered = [resources[key] for key in sorted(resources)]
    return {
        "$schema": SCHEMA_URI,
        "schema": SCHEMA_ID,
        "catalogId": CATALOG_ID,
        "sourceRevision": _sha(ordered),
        "observedAt": _iso(now),
        "resources": ordered,
        "gaps": [],
        "boundary": dict(BOUNDARY),
    }
