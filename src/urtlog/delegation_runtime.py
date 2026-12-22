"""Stage 2+3 runtime collectors (`new-project` leases + TellMesh routes/services/devices) and MCP registry enforcer."""
from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import re
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit
import urllib.request

from .dsl import (
    Custody,
    DataRef,
    OperationUri,
    UrtEventRecord,
    UrtTime,
    VALID_SENSITIVITIES,
    parse_utc_us,
    res_prefix_path,
)
from .registry import RegistryEntry, UnifiedRegistry, url_prefix_path
from .service_permissions import (
    CapabilityGrant,
    ShellGuardPolicy,
    VALID_EFFECT_CLASSES,
    infer_subject_kind,
    parse_uriguard_limits,
)
from .store import UrtLogStore

_MAX_TASK_REGISTRY_BYTES = 1_048_576


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None

DELEGATION_RUNTIME_SCHEMA = "uritime.urtlog.delegation-runtime/v1"
DELEGATION_SURFACE_SCHEMA = "uritime.urtlog.delegation-surface/v1"
MCP_REGISTRY_SCHEMA = "wellmanifest.mcp/registry/v1"
RUNTIME_ENFORCE_URI = "proc://uritime/urtlog/delegation/enforce-mcp-call"

_MCP_OP_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_MCP_OP_URI_RE = re.compile(r"^[a-z][a-z0-9+.-]*://[^\s?#]+$")
_URN_CLEAN_RE = re.compile(r"[^a-z0-9._-]+")
_FORBIDDEN_REF_KEYS = frozenset({"$ref", "$dynamicRef", "$recursiveRef"})
_GOVERNANCE_PATH_PREFIXES = ("project/ticket-", "project/TICKETS.md", "TODO.md")
_CREDENTIAL_PROP_KEYS = ("credential_ref", "_credential_ref")

_REGISTRY_ROOT_KEYS = frozenset({"schema", "revision", "expiresAt", "operations"})
_OP_REQUIRED_KEYS = frozenset(
    {
        "id",
        "uri",
        "description",
        "owner",
        "effect",
        "available",
        "deploymentRevision",
        "inputSchema",
        "outputSchema",
    }
)
_OP_ALLOWED_KEYS = _OP_REQUIRED_KEYS | {"unavailableReason"}


class RegistryValidationError(ValueError):
    """Raised when a `wellmanifest.mcp/registry/v1` contract or digest check fails."""


class RegistryExpiredError(PermissionError):
    """Raised when a task-scoped MCP registry has passed its `expiresAt` TTL."""


class OperationNotFoundError(LookupError):
    """Raised when a requested MCP operation ID or URI is absent from the registry."""


class OperationUnavailableError(PermissionError):
    """Raised when a requested MCP operation is disabled (`available: false`)."""


class ArgumentConstraintError(ValueError):
    """Raised when tool call arguments violate the compiled `inputSchema` constraints."""


def _now_us() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1_000_000)


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sanitize_urn_segment(value: str) -> str:
    cleaned = _URN_CLEAN_RE.sub("-", value.strip().lower()).strip("-")
    return cleaned or "unknown"


def _has_forbidden_refs(node: Any) -> bool:
    if isinstance(node, list):
        return any(_has_forbidden_refs(item) for item in node)
    if isinstance(node, dict):
        if any(k in _FORBIDDEN_REF_KEYS for k in node):
            return True
        return any(_has_forbidden_refs(v) for v in node.values())
    return False


def _clean_str_tuple(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        items = [s.strip() for s in raw.split(",")]
    else:
        items = [str(s).strip() for s in raw]
    return tuple(s for s in items if s)


def _normalize_sens(raw: Any, default: str = "internal") -> str:
    val = str(raw or default).strip().lower()
    if val not in VALID_SENSITIVITIES:
        raise ValueError(f"invalid sensitivity: {raw!r}")
    return val


def _read_active_change_lease(lease_file: Path) -> Mapping[str, Any] | None:
    """Load one lease JSON file and return it only if active under `wellmanifest.change-lease/v1`."""
    try:
        lease = json.loads(lease_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(lease, Mapping):
        return None
    if lease.get("schema") != "wellmanifest.change-lease/v1" or lease.get("phase") != "claimed":
        return None
    return lease


def _is_lease_expired(expires_at: Any, ts_us: int) -> bool:
    """Return True when `expires_at` is missing, unparseable, or `<= ts_us`."""
    if not isinstance(expires_at, str) or not expires_at.strip():
        return True
    try:
        return parse_utc_us(expires_at) <= ts_us
    except (ValueError, TypeError):
        return True


def _extract_allowed_paths_from_intent(intent_path: Path, *, include_governance_paths: bool) -> list[str]:
    """Read deduplicated `allowedPaths` from `intent_path`, optionally skipping governance paths."""
    try:
        intent_data = json.loads(intent_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        intent_data = {}
    raw_paths = intent_data.get("allowedPaths") if isinstance(intent_data, Mapping) else ()
    allowed_paths: list[str] = []
    for raw in raw_paths or ():
        path_str = str(raw).strip()
        if not path_str:
            continue
        if not include_governance_paths and path_str.startswith(_GOVERNANCE_PATH_PREFIXES):
            continue
        if path_str not in allowed_paths:
            allowed_paths.append(path_str)
    return allowed_paths


def _resolve_lease_allowed_paths(
    root: Path, worktree_id: str, ticket_id: str, *, include_governance_paths: bool,
) -> list[str]:
    """Return allowed paths from the worktree or primary `intent.json` for `ticket_id`."""
    candidates = (
        root / ".worktrees" / worktree_id / "project" / ticket_id / "intent.json" if worktree_id else None,
        root / "project" / ticket_id / "intent.json",
    )
    for candidate in candidates:
        if candidate is not None and candidate.is_file():
            return _extract_allowed_paths_from_intent(
                candidate, include_governance_paths=include_governance_paths
            )
    return []


def _build_lease_resource_binding(
    root: Path,
    lease: Mapping[str, Any],
    *,
    include_expired: bool,
    include_governance_paths: bool,
    ts_us: int,
) -> dict[str, Any] | None:
    """Convert an active lease mapping into a TellMesh `ResourceBinding` dict, or `None` if skipped."""
    expires_at = lease.get("expiresAt")
    expired = _is_lease_expired(expires_at, ts_us)
    if expired and not include_expired:
        return None

    ticket_id = str(lease.get("ticketId") or "").strip()
    if not ticket_id:
        return None
    repo_ref = _nonempty_text(lease.get("repositoryRef"), root.name)
    worktree_id = str(lease.get("worktreeId") or "").strip()
    allowed_paths = _resolve_lease_allowed_paths(
        root, worktree_id, ticket_id, include_governance_paths=include_governance_paths
    )
    lease_urn = f"urn:wellmanifest:lease:{_sanitize_urn_segment(repo_ref.replace('/', '-'))}:{_sanitize_urn_segment(ticket_id)}"
    DataRef(urn=lease_urn)
    return {
        "urn": lease_urn,
        "kind": "repository",
        "repository": repo_ref,
        "paths": allowed_paths,
        "online": not expired,
        "lease_ref": lease_urn,
        "lease_owner": str(lease.get("ownerActor") or "").strip() or None,
        "credential_refs": [],
        "sensitivity": "internal",
        "metadata": {
            "ticket_id": ticket_id,
            "lease_id": lease.get("leaseId"),
            "owner_session": lease.get("ownerSession"),
            "lease_revision": lease.get("leaseRevision"),
            "fencing_token": lease.get("fencingToken"),
            "branch_ref": lease.get("branchRef"),
            "worktree_id": worktree_id or None,
            "expires_at": expires_at,
            "expired": expired,
        },
    }


def _collect_root_change_leases(
    root: Path,
    *,
    include_expired: bool,
    include_governance_paths: bool,
    ts_us: int,
) -> list[dict[str, Any]]:
    """Collect active lease resource bindings under a single repository `root`."""
    leases_dir = root / ".subactor" / "leases"
    if not leases_dir.is_dir():
        return []
    bindings: list[dict[str, Any]] = []
    for lease_file in sorted(leases_dir.glob("*.json")):
        lease = _read_active_change_lease(lease_file)
        if lease is None:
            continue
        binding = _build_lease_resource_binding(
            root,
            lease,
            include_expired=include_expired,
            include_governance_paths=include_governance_paths,
            ts_us=ts_us,
        )
        if binding is not None:
            bindings.append(binding)
    return bindings


def collect_change_leases(
    repo_roots: Iterable[Path | str],
    *,
    include_expired: bool = False,
    include_governance_paths: bool = False,
    now_us: int | None = None,
) -> list[dict[str, Any]]:
    """Collect active `wellmanifest.change-lease/v1` tickets + `intent.json` paths as `ResourceBinding` dicts."""
    ts_us = _now_us() if now_us is None else int(now_us)
    out: list[dict[str, Any]] = []
    for raw_root in repo_roots:
        out.extend(
            _collect_root_change_leases(
                Path(raw_root),
                include_expired=include_expired,
                include_governance_paths=include_governance_paths,
                ts_us=ts_us,
            )
        )
    return out


def grants_from_tellmesh_routes(
    routes_cfg: Iterable[Mapping[str, Any]],
    *,
    default_tenant: str = "default",
) -> tuple[CapabilityGrant, ...]:
    """Translate TellMesh `uriguard`/`uricontrol` route descriptors into canonical `CapabilityGrant` tuples."""
    grants: list[CapabilityGrant] = []
    for idx, route in enumerate(routes_cfg):
        if not isinstance(route, Mapping):
            raise ValueError("tellmesh route config must be a mapping")
        uri_pattern = str(route.get("uri_pattern") or route.get("uri") or "").strip()
        if not uri_pattern:
            raise ValueError(f"route[{idx}] requires 'uri' or 'uri_pattern'")
        subj = str(route.get("subject_kind") or "").strip() or infer_subject_kind(uri_pattern.replace("*", "item"))

        raw_effects = route.get("allowed_effects")
        if raw_effects is not None:
            effects = frozenset(_clean_str_tuple(raw_effects))
        else:
            side_effects = bool(route.get("side_effects", False))
            if not side_effects:
                effects = frozenset({"read"})
            elif subj == "device":
                effects = frozenset({"read", "actuate"})
            elif subj == "code_service":
                effects = frozenset({"read", "exec"})
            else:
                effects = frozenset({"read", "write"})
        unknown = effects - VALID_EFFECT_CLASSES
        if unknown:
            raise ValueError(f"route[{idx}] invalid effects: {sorted(unknown)}")

        limits_cfg = route.get("numeric_limits") or route.get("limits") or route.get("operations")
        numeric_limits = parse_uriguard_limits(limits_cfg) if isinstance(limits_cfg, Mapping) else ()

        allow_pfx = _clean_str_tuple(route.get("shell_allow_prefixes"))
        deny_pat = _clean_str_tuple(route.get("shell_deny_patterns"))
        shell_policy = ShellGuardPolicy(allow_prefixes=allow_pfx, deny_patterns=deny_pat) if (allow_pfx or deny_pat) else None

        approval_raw = route.get("require_approval_for_mutating")
        grant_id = str(route.get("grant_id") or route.get("route_id") or f"tellmesh-route-{idx + 1}").strip()
        grants.append(
            CapabilityGrant(
                grant_id=grant_id,
                subject_kind=subj,
                uri_pattern=uri_pattern,
                allowed_effects=effects,
                allowed_principals=frozenset(_clean_str_tuple(route.get("allowed_principals"))),
                allowed_roles=frozenset(_clean_str_tuple(route.get("allowed_roles"))),
                allowed_groups=frozenset(_clean_str_tuple(route.get("allowed_groups"))),
                sensitivity=_normalize_sens(route.get("sensitivity"), "internal"),
                placement_mode=str(route["placement_mode"]).strip() if route.get("placement_mode") else None,
                allow_cloud=bool(route.get("allow_cloud", False)),
                require_approval_for_mutating=bool(approval_raw) if approval_raw is not None else None,
                require_lease_for_mutating=bool(route.get("require_lease_for_mutating", False)),
                require_trusted_node=bool(route.get("require_trusted_node", False)),
                numeric_limits=numeric_limits,
                shell_policy=shell_policy,
                tenant=str(route.get("tenant") or default_tenant).strip() or None,
                approval=str(route.get("approval") or "optional").strip(),
            )
        )
    return tuple(grants)


def _nonempty_text(value: Any, default: str) -> str:
    """Coerce `value` to trimmed text or fall back to `default` when blank."""
    return str(value or default).strip() or default


def _optional_str(mapping: Mapping[str, Any], key: str) -> str | None:
    """Return `str(mapping[key])` when present and truthy, else `None`."""
    return str(mapping[key]) if mapping.get(key) else None


def _entry_available(mapping: Mapping[str, Any]) -> bool:
    """Resolve availability boolean from `available` with `online` fallback."""
    return bool(mapping.get("available", mapping.get("online", True)))


def _build_tellmesh_service_entry(svc: Mapping[str, Any]) -> RegistryEntry:
    """Validate and construct a Pillar-2 URL `RegistryEntry` from TellMesh metadata."""
    url = str(svc.get("url") or svc.get("address") or "").strip()
    if not url:
        raise ValueError("service entry requires non-empty url")
    system = _nonempty_text(svc.get("system"), "tellmesh")
    return RegistryEntry(
        entry_id=str(svc.get("entry_id") or url_prefix_path(url).replace("/", ":")),
        kind="url",
        address=url,
        owner=_nonempty_text(svc.get("owner"), system),
        system=system,
        description=str(svc.get("description") or f"Service {url}").strip(),
        effects=tuple(_clean_str_tuple(svc.get("effects") or ("read",))),
        available=_entry_available(svc),
        canonical=True,
        revision=str(svc.get("revision") or "tellmesh"),
        expires_at=_optional_str(svc, "expires_at"),
        metadata=dict(svc.get("metadata") or {}),
    )


def _build_tellmesh_device_entry(dev: Mapping[str, Any]) -> RegistryEntry:
    """Validate and construct a Pillar-3 device URN `RegistryEntry`."""
    urn = str(dev.get("urn") or "").strip()
    DataRef(urn=urn)
    system = _nonempty_text(dev.get("system"), "tellmesh")
    meta = dict(dev.get("metadata") or {})
    if dev.get("device_id"):
        meta.setdefault("device_id", str(dev["device_id"]).strip())
    return RegistryEntry(
        entry_id=str(dev.get("entry_id") or res_prefix_path(urn).replace("/", ":")),
        kind="urn",
        address=urn,
        owner=_nonempty_text(dev.get("owner"), system),
        system=system,
        description=str(dev.get("description") or f"Device {urn}").strip(),
        effects=("read",),
        available=_entry_available(dev),
        canonical=True,
        sensitivity=_normalize_sens(dev.get("sensitivity"), "internal"),
        revision=str(dev.get("revision") or "tellmesh"),
        expires_at=_optional_str(dev, "expires_at"),
        metadata=meta,
    )


def _build_tellmesh_credential_entry(cred: Mapping[str, Any]) -> RegistryEntry:
    """Validate an opaque credential reference URN and construct its `RegistryEntry`."""
    urn = str(cred.get("urn") or "").strip()
    # Reject raw secret tokens fail-closed: only opaque `urn:` / `ni://` refs are accepted.
    DataRef(urn=urn, sensitivity="secret")
    system = _nonempty_text(cred.get("system"), "vault")
    return RegistryEntry(
        entry_id=str(cred.get("entry_id") or res_prefix_path(urn).replace("/", ":")),
        kind="urn",
        address=urn,
        owner=_nonempty_text(cred.get("owner"), system),
        system=system,
        description=str(cred.get("description") or f"Credential ref {urn}").strip(),
        effects=("read",),
        available=_entry_available(cred),
        canonical=True,
        sensitivity=_normalize_sens(cred.get("sensitivity"), "secret"),
        revision=str(cred.get("revision") or "vault"),
        expires_at=_optional_str(cred, "expires_at"),
        metadata=dict(cred.get("metadata") or {}),
    )


def _upsert_entries(
    registry: UnifiedRegistry,
    items: Iterable[Mapping[str, Any]],
    builder: Callable[[Mapping[str, Any]], RegistryEntry],
) -> int:
    """Build and upsert each entry from `items`, returning the processed count."""
    count = 0
    for item in items:
        registry.upsert(builder(item))
        count += 1
    return count


def sync_tellmesh_services_and_devices(
    registry: UnifiedRegistry,
    *,
    services: Iterable[Mapping[str, Any]] = (),
    devices: Iterable[Mapping[str, Any]] = (),
    credentials: Iterable[Mapping[str, Any]] = (),
) -> dict[str, int]:
    """Upsert Pillar-2 URL services and Pillar-3 device/credential URNs into `UnifiedRegistry`."""
    return {
        "services": _upsert_entries(registry, services, _build_tellmesh_service_entry),
        "devices": _upsert_entries(registry, devices, _build_tellmesh_device_entry),
        "credentials": _upsert_entries(registry, credentials, _build_tellmesh_credential_entry),
    }


def _unwrap_mcp_registry_document(
    document: Mapping[str, Any],
) -> tuple[dict[str, Any], str | None, str | None]:
    if not isinstance(document, Mapping):
        raise RegistryValidationError("registry document must be an object")
    if document.get("schema") != DELEGATION_SURFACE_SCHEMA:
        return deepcopy(dict(document)), None, None
    inner = document.get("mcp_registry")
    if not isinstance(inner, Mapping):
        raise RegistryValidationError("delegation bundle missing 'mcp_registry' object")
    raw_bd = document.get("registry_digest")
    bundle_digest = raw_bd.strip().lower() if isinstance(raw_bd, str) and raw_bd.strip() else None
    raw_bu = document.get("registry_urn")
    bundle_urn = raw_bu.strip().lower() if isinstance(raw_bu, str) and raw_bu.strip() else None
    return deepcopy(dict(inner)), bundle_digest, bundle_urn


def _validate_mcp_registry_header(reg: Mapping[str, Any]) -> list[Any]:
    if set(reg.keys()) != _REGISTRY_ROOT_KEYS:
        raise RegistryValidationError(f"invalid registry root keys: {sorted(reg.keys())}")
    if reg.get("schema") != MCP_REGISTRY_SCHEMA:
        raise RegistryValidationError(f"unsupported registry schema: {reg.get('schema')!r}")
    if not isinstance(reg.get("revision"), str) or not reg["revision"].strip():
        raise RegistryValidationError("registry revision must be a non-empty string")
    if not isinstance(reg.get("expiresAt"), str):
        raise RegistryValidationError("registry expiresAt must be an RFC3339 date-time string")
    try:
        parse_utc_us(reg["expiresAt"])
    except (ValueError, TypeError) as exc:
        raise RegistryValidationError(f"invalid expiresAt timestamp: {exc}") from exc
    ops = reg.get("operations")
    if not isinstance(ops, list) or not (1 <= len(ops) <= 128):
        raise RegistryValidationError("operations must contain between 1 and 128 items")
    return ops


def _validate_mcp_operation_identity(
    idx: int,
    op: Any,
    seen_ids: set[str],
    seen_uris: set[str],
) -> None:
    if not isinstance(op, Mapping):
        raise RegistryValidationError(f"operations[{idx}] must be an object")
    keys = set(op.keys())
    if not (_OP_REQUIRED_KEYS <= keys <= _OP_ALLOWED_KEYS):
        raise RegistryValidationError(f"operations[{idx}] has invalid keys: {sorted(keys)}")
    op_id = op["id"]
    if not isinstance(op_id, str) or not _MCP_OP_ID_RE.fullmatch(op_id) or op_id in seen_ids:
        raise RegistryValidationError(f"operations[{idx}] invalid or duplicate id: {op_id!r}")
    seen_ids.add(op_id)
    op_uri = op["uri"]
    if not isinstance(op_uri, str) or not _MCP_OP_URI_RE.fullmatch(op_uri) or op_uri in seen_uris:
        raise RegistryValidationError(f"operations[{idx}] invalid or duplicate uri: {op_uri!r}")
    seen_uris.add(op_uri)


def _validate_mcp_operation_availability(idx: int, op: Mapping[str, Any]) -> None:
    if not isinstance(op["available"], bool):
        raise RegistryValidationError(f"operations[{idx}] available must be boolean")
    if op["available"] and "unavailableReason" in op:
        raise RegistryValidationError(f"operations[{idx}] must omit unavailableReason when available=True")
    if not op["available"] and (
        not isinstance(op.get("unavailableReason"), str) or not op["unavailableReason"].strip()
    ):
        raise RegistryValidationError(f"operations[{idx}] unavailableReason required when available=False")


def _validate_mcp_operation_fields(idx: int, op: Mapping[str, Any]) -> None:
    desc = op["description"]
    if not isinstance(desc, str) or not (1 <= len(desc) <= 2000):
        raise RegistryValidationError(f"operations[{idx}] invalid description length")
    if not isinstance(op["owner"], str) or not op["owner"].strip():
        raise RegistryValidationError(f"operations[{idx}] invalid owner")
    if op["effect"] not in {"read", "pure", "mutating"}:
        raise RegistryValidationError(f"operations[{idx}] invalid effect: {op['effect']!r}")
    _validate_mcp_operation_availability(idx, op)
    if not isinstance(op["deploymentRevision"], str) or not op["deploymentRevision"].strip():
        raise RegistryValidationError(f"operations[{idx}] invalid deploymentRevision")


def _validate_mcp_operation_schemas(idx: int, op: Mapping[str, Any]) -> None:
    for schema_key in ("inputSchema", "outputSchema"):
        schema_obj = op[schema_key]
        if not isinstance(schema_obj, Mapping) or schema_obj.get("type") != "object":
            raise RegistryValidationError(f"operations[{idx}].{schema_key} must be a JSON object schema")
        if _has_forbidden_refs(schema_obj):
            raise RegistryValidationError(f"operations[{idx}].{schema_key} must not contain $ref/$dynamicRef")


def _verify_mcp_registry_digests(
    reg: Mapping[str, Any],
    expected_digests: tuple[str | None, ...],
    expected_urns: tuple[str | None, ...],
) -> None:
    actual_digest = hashlib.sha256(_canonical_json(reg).encode("utf-8")).hexdigest().lower()
    actual_urn = f"ni:///sha-256;{actual_digest}"
    for expected in expected_digests:
        if expected is not None and not hmac.compare_digest(actual_digest, expected.strip().lower()):
            raise RegistryValidationError("registry sha256 digest mismatch")
    for expected in expected_urns:
        if expected is not None and not hmac.compare_digest(actual_urn, expected.strip().lower()):
            raise RegistryValidationError("registry ni:// URN mismatch")


def validate_mcp_registry_document(
    document: Mapping[str, Any],
    *,
    expected_digest: str | None = None,
    expected_urn: str | None = None,
) -> dict[str, Any]:
    """Validate `wellmanifest.mcp/registry/v1` (or unwrap & verify `uritime.urtlog.delegation-surface/v1`)."""
    reg, bundle_digest, bundle_urn = _unwrap_mcp_registry_document(document)
    ops = _validate_mcp_registry_header(reg)

    seen_ids: set[str] = set()
    seen_uris: set[str] = set()
    for idx, op in enumerate(ops):
        _validate_mcp_operation_identity(idx, op, seen_ids, seen_uris)
        _validate_mcp_operation_fields(idx, op)
        _validate_mcp_operation_schemas(idx, op)

    _verify_mcp_registry_digests(reg, (bundle_digest, expected_digest), (bundle_urn, expected_urn))
    return reg


_SCHEMA_SIMPLE_TYPES: dict[str, tuple[type | tuple[type, ...], str]] = {
    "boolean": (bool, "a boolean"),
    "array": (list, "an array"),
    "object": (Mapping, "an object"),
}


def _validate_schema_string(name: str, val: Any, prop_schema: Mapping[str, Any]) -> None:
    """Validate string type and `minLength`/`maxLength` schema constraints."""
    if not isinstance(val, str):
        raise ArgumentConstraintError(f"{name} must be a string")
    min_len = prop_schema.get("minLength")
    max_len = prop_schema.get("maxLength")
    if isinstance(min_len, int) and len(val) < min_len:
        raise ArgumentConstraintError(f"{name} length < {min_len}")
    if isinstance(max_len, int) and len(val) > max_len:
        raise ArgumentConstraintError(f"{name} length > {max_len}")


def _validate_schema_numeric_type(name: str, val: Any, expected_type: str) -> None:
    """Validate `integer` and `number` JSON-schema types while rejecting booleans."""
    if expected_type == "integer":
        if isinstance(val, bool) or not isinstance(val, int):
            raise ArgumentConstraintError(f"{name} must be an integer")
    elif expected_type == "number":
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise ArgumentConstraintError(f"{name} must be a number")


def _validate_schema_type(name: str, val: Any, prop_schema: Mapping[str, Any]) -> None:
    """Validate `val` against the expected JSON-schema `type`, if declared."""
    expected_type = prop_schema.get("type")
    if expected_type == "string":
        _validate_schema_string(name, val, prop_schema)
    elif expected_type in ("integer", "number"):
        _validate_schema_numeric_type(name, val, expected_type)
    elif expected_type in _SCHEMA_SIMPLE_TYPES:
        expected_cls, label = _SCHEMA_SIMPLE_TYPES[expected_type]
        if not isinstance(val, expected_cls):
            raise ArgumentConstraintError(f"{name} must be {label}")


def _validate_schema_const_enum(name: str, val: Any, prop_schema: Mapping[str, Any]) -> None:
    """Validate `const` and `enum` schema value restrictions."""
    if "const" in prop_schema and val != prop_schema["const"]:
        raise ArgumentConstraintError(f"{name}={val!r} != const={prop_schema['const']!r}")
    if "enum" in prop_schema and val not in prop_schema["enum"]:
        raise ArgumentConstraintError(f"{name}={val!r} not in allowed enum {prop_schema['enum']!r}")


def _validate_schema_numeric_bounds(name: str, val: Any, prop_schema: Mapping[str, Any]) -> None:
    """Validate `minimum` and `maximum` bounds for non-boolean numeric values."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return
    if "minimum" in prop_schema and val < prop_schema["minimum"]:
        raise ArgumentConstraintError(f"{name}={val} < minimum={prop_schema['minimum']}")
    if "maximum" in prop_schema and val > prop_schema["maximum"]:
        raise ArgumentConstraintError(f"{name}={val} > maximum={prop_schema['maximum']}")


def _validate_credential_prop(name: str, val: Any) -> None:
    """Enforce opaque URN/`ni://` reference values on credential-named arguments."""
    if not any(name == key or name.endswith(key) for key in _CREDENTIAL_PROP_KEYS):
        return
    if not isinstance(val, str):
        raise ArgumentConstraintError(f"{name} must be an opaque URN/ni reference string")
    try:
        DataRef(urn=val.strip(), sensitivity="secret")
    except ValueError as exc:
        raise ArgumentConstraintError(f"{name} rejected: only URN/ni credential references are allowed") from exc


def _validate_schema_value(name: str, val: Any, prop_schema: Mapping[str, Any]) -> None:
    _validate_schema_type(name, val, prop_schema)
    _validate_schema_const_enum(name, val, prop_schema)
    _validate_schema_numeric_bounds(name, val, prop_schema)
    _validate_credential_prop(name, val)


def _validate_arguments(input_schema: Mapping[str, Any], arguments: Mapping[str, Any]) -> dict[str, Any]:
    args = dict(arguments)
    props_raw = input_schema.get("properties")
    props = props_raw if isinstance(props_raw, Mapping) else {}
    required = input_schema.get("required") or ()
    for req_key in required:
        if req_key not in args:
            raise ArgumentConstraintError(f"missing required argument: {req_key}")
    if input_schema.get("additionalProperties") is False:
        unknown = sorted(set(args.keys()) - set(props.keys()))
        if unknown:
            raise ArgumentConstraintError(f"unexpected arguments rejected by closed schema: {unknown}")
    for key, val in args.items():
        if key in props and isinstance(props[key], Mapping):
            _validate_schema_value(key, val, props[key])
        elif any(key == suffix or key.endswith(suffix) for suffix in _CREDENTIAL_PROP_KEYS):
            _validate_schema_value(key, val, {"type": "string"})
    return args


class TaskRegistryEnforcer:
    """Stage 3 MCP client runtime enforcer for short-lived `wellmanifest.mcp/registry/v1` contracts."""

    def __init__(
        self,
        document: Mapping[str, Any],
        *,
        expected_digest: str | None = None,
        expected_urn: str | None = None,
        store: UrtLogStore | None = None,
        principal: str = "mcp-client",
        task_id: str | None = None,
        repository: str | None = None,
    ) -> None:
        self.registry = validate_mcp_registry_document(
            document,
            expected_digest=expected_digest,
            expected_urn=expected_urn,
        )
        self.revision = str(self.registry["revision"])
        self.expires_at = str(self.registry["expiresAt"])
        self.expires_us = parse_utc_us(self.expires_at)
        self.registry_digest = hashlib.sha256(_canonical_json(self.registry).encode("utf-8")).hexdigest().lower()
        self.registry_urn = f"ni:///sha-256;{self.registry_digest}"
        self.store = store
        self.principal = principal.strip() or "mcp-client"
        self.task_id = task_id or (str(document.get("task_id")) if isinstance(document, Mapping) and document.get("task_id") else None)
        self.repository = repository
        self._by_id: dict[str, dict[str, Any]] = {op["id"]: op for op in self.registry["operations"]}
        self._by_uri: dict[str, dict[str, Any]] = {op["uri"]: op for op in self.registry["operations"]}

    def is_expired(self, *, now_us: int | None = None) -> bool:
        ts_us = _now_us() if now_us is None else int(now_us)
        return ts_us >= self.expires_us

    def _audit(self, *, ts_us: int, operation_ref: str, status: str, reason: str, target_uri: str | None = None) -> str | None:
        if self.store is None:
            return None
        basis = f"{ts_us}|{self.principal}|{operation_ref}|{status}|{reason}|{self.registry_digest}"
        eid = f"enfr-{hashlib.sha256(basis.encode('utf-8')).hexdigest()[:20]}"
        inputs = (DataRef(urn=self.registry_urn, role="mcp_registry", digest=f"sha256:{self.registry_digest}"),)
        outputs = (
            DataRef(urn=f"urn:wellmanifest:op-call:{_sanitize_urn_segment(target_uri or operation_ref)}", role="target"),
        )
        rec = UrtEventRecord(
            event_id=eid,
            kind="log",
            source="task-registry-enforcer",
            urt=UrtTime(at_us=ts_us),
            uri=OperationUri.parse(RUNTIME_ENFORCE_URI),
            inputs=inputs,
            outputs=outputs,
            status=status,
            repository=self.repository,
            actor=self.principal,
            owner_principal=self.principal,
            run_id=self.task_id,
            stage="completed",
            log_type="audit",
            custody=Custody(commissioned_by=self.principal, executed_by=self.principal),
            summary=f"{status} op={operation_ref} {reason}".strip(),
            metadata={
                "schema": DELEGATION_RUNTIME_SCHEMA,
                "operation_ref": operation_ref,
                "target_uri": target_uri,
                "revision": self.revision,
                "registry_urn": self.registry_urn,
                "reason": reason,
            },
        )
        self.store.append(rec)
        return eid

    def available_operations(self, *, now_us: int | None = None) -> list[dict[str, Any]]:
        if self.is_expired(now_us=now_us):
            raise RegistryExpiredError(f"MCP registry expired at {self.expires_at}")
        return [deepcopy(op) for op in self.registry["operations"] if op["available"]]

    def authorize_call(
        self,
        operation_ref: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        now_us: int | None = None,
    ) -> dict[str, Any]:
        ts_us = _now_us() if now_us is None else int(now_us)
        ref = str(operation_ref or "").strip()
        if self.is_expired(now_us=ts_us):
            self._audit(ts_us=ts_us, operation_ref=ref or "unknown", status="failed", reason="registry_expired")
            raise RegistryExpiredError(f"MCP registry expired at {self.expires_at}")

        op = self._by_id.get(ref) or self._by_uri.get(ref)
        if op is None:
            self._audit(ts_us=ts_us, operation_ref=ref or "unknown", status="failed", reason="operation_not_found")
            raise OperationNotFoundError(f"operation {ref!r} not in task MCP registry")

        if not op["available"]:
            reason = str(op.get("unavailableReason") or "unavailable")
            self._audit(ts_us=ts_us, operation_ref=op["id"], status="failed", reason=reason, target_uri=op["uri"])
            raise OperationUnavailableError(f"operation {op['id']} unavailable: {reason}")

        if arguments is not None and not isinstance(arguments, Mapping):
            self._audit(ts_us=ts_us, operation_ref=op["id"], status="failed", reason="invalid_arguments_type", target_uri=op["uri"])
            raise ArgumentConstraintError("arguments must be an object mapping")

        try:
            validated_args = _validate_arguments(op["inputSchema"], arguments or {})
        except ArgumentConstraintError as exc:
            self._audit(ts_us=ts_us, operation_ref=op["id"], status="failed", reason=str(exc), target_uri=op["uri"])
            raise

        audit_id = self._audit(ts_us=ts_us, operation_ref=op["id"], status="succeeded", reason="allowed", target_uri=op["uri"])
        return {
            "schema": DELEGATION_RUNTIME_SCHEMA,
            "allowed": True,
            "operation_id": op["id"],
            "uri": op["uri"],
            "effect": op["effect"],
            "revision": self.revision,
            "registry_urn": self.registry_urn,
            "audit_event_id": audit_id,
            "arguments": validated_args,
        }


def fetch_task_registry(
    base_url: str,
    task_payload: Mapping[str, Any],
    *,
    principal: str | None = None,
    roles: Iterable[str] = (),
    groups: Iterable[str] = (),
    clearance: str | None = None,
    timeout_seconds: float = 5.0,
    store: UrtLogStore | None = None,
) -> TaskRegistryEnforcer:
    """Fetch a compiled task registry over loopback HTTP (`POST /v1/delegation/mcp-registry`) and enforce it."""
    parsed = urlsplit(base_url.strip())
    host = (parsed.hostname or "").strip().lower()
    if (
        parsed.scheme not in {"http", "https"}
        or not host
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(f"invalid loopback URTLog URL: {base_url!r}")
    if host != "localhost":
        try:
            is_loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loopback = False
        if not is_loopback:
            raise ValueError(f"fetch_task_registry permits loopback hosts only (refused {host!r})")

    endpoint = f"{parsed.scheme}://{parsed.netloc}/v1/delegation/mcp-registry"
    headers = {"Content-Type": "application/json"}
    if principal:
        headers["X-Urtlog-Principal"] = principal.strip()
    roles_clean = _clean_str_tuple(roles)
    if roles_clean:
        headers["X-Urtlog-Roles"] = ",".join(roles_clean)
    groups_clean = _clean_str_tuple(groups)
    if groups_clean:
        headers["X-Urtlog-Groups"] = ",".join(groups_clean)
    if clearance:
        headers["X-Urtlog-Clearance"] = clearance.strip()

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(dict(task_payload), ensure_ascii=False).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    with opener.open(req, timeout=float(timeout_seconds)) as resp:
        raw_bytes = resp.read(_MAX_TASK_REGISTRY_BYTES + 1)
    if len(raw_bytes) > _MAX_TASK_REGISTRY_BYTES:
        raise ValueError("task registry response exceeded 1 MiB")
    data = json.loads(raw_bytes.decode("utf-8"))

    return TaskRegistryEnforcer(
        data,
        expected_digest=data.get("registry_digest"),
        expected_urn=data.get("registry_urn"),
        store=store,
        principal=principal or str(data.get("principal") or "mcp-client"),
        task_id=str(data.get("task_id") or task_payload.get("task_id") or "") or None,
        repository=str(task_payload.get("repository") or "") or None,
    )


__all__ = [
    "ArgumentConstraintError",
    "DELEGATION_RUNTIME_SCHEMA",
    "DELEGATION_SURFACE_SCHEMA",
    "MCP_REGISTRY_SCHEMA",
    "OperationNotFoundError",
    "OperationUnavailableError",
    "RUNTIME_ENFORCE_URI",
    "RegistryExpiredError",
    "RegistryValidationError",
    "TaskRegistryEnforcer",
    "collect_change_leases",
    "fetch_task_registry",
    "grants_from_tellmesh_routes",
    "sync_tellmesh_services_and_devices",
    "validate_mcp_registry_document",
]
