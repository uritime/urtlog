"""3-pillar delegation (Permissions x Services x Resources) and task-scoped MCP registry compiler."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any, Mapping
from urllib.parse import urlsplit

from .dsl import (
    Custody,
    DataRef,
    OperationUri,
    UrtEventRecord,
    UrtTime,
    VALID_SENSITIVITIES,
    format_utc_us,
    parse_utc_us,
)
from .evaluation import evaluate_circuit_breaker, executor_scorecard
from .registry import UnifiedRegistry
from .security import AccessContext, SENSITIVITY_RANK
from .store import UrtLogStore
from .service_permissions import (
    PermissionRequest,
    ServicePermissionEngine,
    VALID_EFFECT_CLASSES,
    VALID_PLACEMENTS,
    infer_subject_kind,
)

DELEGATION_SURFACE_SCHEMA = "uritime.urtlog.delegation-surface/v1"
MCP_REGISTRY_SCHEMA = "wellmanifest.mcp/registry/v1"
DELEGATION_COMPILE_URI = "proc://uritime/urtlog/delegation/compile-mcp-registry"

VALID_TASK_PHASES = frozenset({"investigate", "plan", "execute", "verify", "review", "deploy"})
READ_ONLY_PHASES = frozenset({"investigate", "plan", "verify", "review"})
VALID_RESOURCE_KINDS = frozenset(
    {"repository", "device", "credential", "service_account", "dataset", "worktree", "artifact"}
)
MAX_REGISTRY_TTL_SECONDS = 300
MAX_REGISTRY_OPERATIONS = 64

_MCP_OP_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_MCP_OP_URI_RE = re.compile(r"^[a-z][a-z0-9+.-]*://[^\s?#]+$")
_PROTECTED_MERGE_RE = re.compile(
    r"(^|[/:_-])(pr[_-]?merge|merge[_-]?pr|git[_-]?merge|pull[_-]?request[_-]?merge)($|[/:_-])"
)
_FORBIDDEN_SCHEMA_REF_KEYS = frozenset({"$ref", "$dynamicRef", "$recursiveRef"})
_MUTATING_RAW_EFFECTS = frozenset({"mutating", "write", "exec", "actuate", "deploy", "merge"})
_PERMISSION_RANK = {"deploy": 5, "merge": 5, "actuate": 4, "exec": 3, "write": 2, "mutating": 2, "read": 1, "pure": 0}


def _now_us() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1_000_000)


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _clean_str_tuple(raw: Any, *, allow_empty_item: bool = False) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        items = [s.strip() for s in raw.split(",")]
    else:
        items = [str(s).strip() for s in raw]
    return tuple(s for s in items if allow_empty_item or s)


def _strip_forbidden_refs(node: Any) -> Any:
    if isinstance(node, list):
        return [_strip_forbidden_refs(item) for item in node]
    if isinstance(node, dict):
        return {
            k: _strip_forbidden_refs(v)
            for k, v in node.items()
            if k not in _FORBIDDEN_SCHEMA_REF_KEYS
        }
    return deepcopy(node)


def _sanitize_mcp_id(raw_id: str, uri: str, used: set[str]) -> str:
    seed = (raw_id or uri).strip().lower()
    cleaned = re.sub(r"[^a-z0-9_-]+", "_", seed).strip("_-")
    if not cleaned or not cleaned[0].isalpha():
        cleaned = f"op_{cleaned}" if cleaned else "op"
    base = cleaned[:64]
    candidate = base
    suffix = 2
    while candidate in used or not _MCP_OP_ID_RE.fullmatch(candidate):
        tag = f"_{suffix}"
        candidate = f"{base[: 64 - len(tag)]}{tag}"
        suffix += 1
    used.add(candidate)
    return candidate


def _normalize_mcp_uri(raw_uri: str) -> str | None:
    text = raw_uri.strip()
    if not text or "://" not in text:
        return None
    base = text.split("#", 1)[0].split("?", 1)[0].strip()
    if _MCP_OP_URI_RE.fullmatch(base):
        return base
    return None


def _is_expired(expires_at: Any, now_us: int) -> bool:
    if expires_at is None:
        return False
    try:
        return parse_utc_us(str(expires_at)) <= now_us
    except (ValueError, TypeError, AttributeError):
        return True


def _is_protected_merge_operation(uri: str, op_id: str, metadata: Mapping[str, Any]) -> bool:
    if metadata.get("protected_merge") is True:
        return True
    lowered = uri.lower()
    if _PROTECTED_MERGE_RE.search(lowered) or _PROTECTED_MERGE_RE.search(op_id.lower()):
        return True
    parsed = urlsplit(lowered)
    segments = [seg for seg in parsed.path.split("/") if seg]
    if segments and segments[-1] == "merge" and any(k in lowered for k in ("git", "pr", "pull", "repo", "github")):
        return True
    return False


def _resolve_effects(
    raw_effects: Any,
    subject_kind: str,
) -> tuple[str, str]:
    """Map registry effects into `(mcp_effect, permission_effect)`."""
    tokens = [str(e).strip().lower() for e in (raw_effects or ()) if str(e).strip()]
    if not tokens:
        return "pure", "read"
    strongest = max(tokens, key=lambda t: _PERMISSION_RANK.get(t, 0))
    if strongest in _MUTATING_RAW_EFFECTS:
        mcp_effect = "mutating"
        if strongest in VALID_EFFECT_CLASSES:
            perm_effect = strongest
        elif subject_kind == "device":
            perm_effect = "actuate"
        elif subject_kind == "code_service":
            perm_effect = "exec"
        else:
            perm_effect = "write"
        return mcp_effect, perm_effect
    if strongest == "read":
        return "read", "read"
    return "pure", "read"


def _probe_payload_for_eval(
    permission_engine: ServicePermissionEngine,
    *,
    base_payload: Mapping[str, Any],
    uri: str,
    subject_kind: str,
    perm_effect: str,
) -> dict[str, Any]:
    """Supply matching shell allowlist prefix during compile-time projection if no preview command was sent."""
    probe = dict(base_payload)
    if perm_effect != "exec" or "command" in probe or "cmd" in probe:
        return probe
    for grant in permission_engine.grants:
        if grant.subject_kind == subject_kind and grant.matches_uri(uri) and grant.shell_policy is not None:
            prefixes = [p for p in grant.shell_policy.allow_prefixes if p]
            if prefixes:
                probe["command"] = prefixes[0]
                return probe
    return probe


@dataclass(frozen=True)
class ResourceBinding:
    """Bounded Pillar-3 resource reference (repository, device, or opaque URN credential ref)."""

    urn: str
    kind: str = "repository"
    repository: str | None = None
    paths: tuple[str, ...] = ()
    device_id: str | None = None
    online: bool = True
    lease_ref: str | None = None
    lease_owner: str | None = None
    credential_refs: tuple[str, ...] = ()
    sensitivity: str = "internal"
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        normalized_urn = self.urn.strip()
        DataRef(urn=normalized_urn)
        object.__setattr__(self, "urn", normalized_urn)
        if self.kind not in VALID_RESOURCE_KINDS:
            raise ValueError(f"invalid resource kind: {self.kind!r}")
        if self.sensitivity not in VALID_SENSITIVITIES:
            raise ValueError(f"invalid resource sensitivity: {self.sensitivity!r}")
        validated_creds: list[str] = []
        for raw_ref in self.credential_refs:
            cred = raw_ref.strip()
            # Fail closed if raw credential strings/tokens are passed instead of opaque URN/ni refs.
            DataRef(urn=cred, sensitivity="secret")
            validated_creds.append(cred)
        object.__setattr__(self, "credential_refs", tuple(validated_creds))
        object.__setattr__(self, "paths", _clean_str_tuple(self.paths))
        if self.repository is not None:
            repo = self.repository.strip() or None
            object.__setattr__(self, "repository", repo)
        if self.device_id is not None:
            dev = self.device_id.strip() or None
            object.__setattr__(self, "device_id", dev)
        if self.lease_ref is not None:
            lref = self.lease_ref.strip() or None
            object.__setattr__(self, "lease_ref", lref)
        if self.lease_owner is not None:
            lowner = self.lease_owner.strip() or None
            object.__setattr__(self, "lease_owner", lowner)

    def to_dict(self) -> dict[str, Any]:
        return {
            "urn": self.urn,
            "kind": self.kind,
            "repository": self.repository,
            "paths": list(self.paths),
            "device_id": self.device_id,
            "online": self.online,
            "lease_ref": self.lease_ref,
            "lease_owner": self.lease_owner,
            "credential_refs": list(self.credential_refs),
            "sensitivity": self.sensitivity,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ResourceBinding":
        if not isinstance(data, Mapping):
            raise ValueError("resource binding must be an object")
        urn = str(data.get("urn") or "").strip()
        if not urn:
            raise ValueError("resource binding requires non-empty urn")
        cred_raw = data.get("credential_refs") or ()
        if isinstance(cred_raw, str):
            cred_refs = tuple(s.strip() for s in cred_raw.split(",") if s.strip())
        else:
            cred_refs = tuple(str(s).strip() for s in cred_raw if str(s).strip())
        return cls(
            urn=urn,
            kind=str(data.get("kind") or "repository").strip(),
            repository=data.get("repository"),
            paths=_clean_str_tuple(data.get("paths")),
            device_id=data.get("device_id"),
            online=bool(data.get("online", True)),
            lease_ref=data.get("lease_ref"),
            lease_owner=data.get("lease_owner"),
            credential_refs=cred_refs,
            sensitivity=str(data.get("sensitivity") or "internal").strip(),
            metadata=dict(data.get("metadata") or {}),
        )


@dataclass(frozen=True)
class DelegationTask:
    """Task context driving short-lived 3-pillar delegation & MCP registry compilation."""

    task_id: str
    goal: str = ""
    phase: str = "execute"
    repository: str | None = None
    op_prefixes: tuple[str, ...] = ()
    systems: tuple[str, ...] = ()
    resources: tuple[ResourceBinding, ...] = ()
    placement: str = "local"
    tenant: str = "default"
    lease_ref: str | None = None
    approved: bool = False
    approval_receipt: str | None = None
    trusted_node: bool = False
    sensitivity: str = "internal"
    ttl_seconds: int = 120
    max_operations: int = MAX_REGISTRY_OPERATIONS
    history_window_seconds: int = 86400
    max_zero_progress_repeats: int = 2
    payload_preview: Mapping[str, Any] = field(default_factory=dict)
    commissioned_by: str | None = None
    delegation_chain: tuple[str, ...] = ()
    recipients: tuple[str, ...] = ()
    record_audit_log: bool = True
    emit_plan_intent: bool = False

    def __post_init__(self) -> None:
        tid = self.task_id.strip()
        if not tid:
            raise ValueError("task_id must be a non-empty string")
        object.__setattr__(self, "task_id", tid)
        norm_phase = self.phase.strip().lower()
        if norm_phase not in VALID_TASK_PHASES:
            raise ValueError(f"invalid task phase: {self.phase!r}")
        object.__setattr__(self, "phase", norm_phase)
        norm_placement = self.placement.strip().lower()
        if norm_placement not in VALID_PLACEMENTS:
            raise ValueError(f"invalid placement: {self.placement!r}")
        object.__setattr__(self, "placement", norm_placement)
        if self.sensitivity not in VALID_SENSITIVITIES:
            raise ValueError(f"invalid sensitivity: {self.sensitivity!r}")
        if isinstance(self.ttl_seconds, bool) or not (1 <= int(self.ttl_seconds) <= MAX_REGISTRY_TTL_SECONDS):
            raise ValueError(f"ttl_seconds must be within 1..{MAX_REGISTRY_TTL_SECONDS}")
        object.__setattr__(self, "ttl_seconds", int(self.ttl_seconds))
        if isinstance(self.max_operations, bool) or not (1 <= int(self.max_operations) <= 128):
            raise ValueError("max_operations must be within 1..128")
        object.__setattr__(self, "max_operations", int(self.max_operations))
        object.__setattr__(self, "op_prefixes", _clean_str_tuple(self.op_prefixes))
        object.__setattr__(self, "systems", _clean_str_tuple(self.systems))
        object.__setattr__(self, "delegation_chain", _clean_str_tuple(self.delegation_chain))
        object.__setattr__(self, "recipients", _clean_str_tuple(self.recipients))
        if self.lease_ref is not None:
            object.__setattr__(self, "lease_ref", self.lease_ref.strip() or None)
        if self.repository is not None:
            object.__setattr__(self, "repository", self.repository.strip() or None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "goal": self.goal,
            "phase": self.phase,
            "repository": self.repository,
            "op_prefixes": list(self.op_prefixes),
            "systems": list(self.systems),
            "resources": [r.to_dict() for r in self.resources],
            "placement": self.placement,
            "tenant": self.tenant,
            "lease_ref": self.lease_ref,
            "approved": self.approved,
            "approval_receipt": self.approval_receipt,
            "trusted_node": self.trusted_node,
            "sensitivity": self.sensitivity,
            "ttl_seconds": self.ttl_seconds,
            "max_operations": self.max_operations,
            "history_window_seconds": self.history_window_seconds,
            "max_zero_progress_repeats": self.max_zero_progress_repeats,
            "payload_preview": dict(self.payload_preview),
            "commissioned_by": self.commissioned_by,
            "delegation_chain": list(self.delegation_chain),
            "recipients": list(self.recipients),
            "record_audit_log": self.record_audit_log,
            "emit_plan_intent": self.emit_plan_intent,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "DelegationTask":
        if not isinstance(data, Mapping):
            raise ValueError("delegation task payload must be an object")
        resources_raw = data.get("resources") or ()
        if not isinstance(resources_raw, (list, tuple)):
            raise ValueError("resources must be an array")
        resources = tuple(
            r if isinstance(r, ResourceBinding) else ResourceBinding.from_dict(r)
            for r in resources_raw
        )
        payload_preview = data.get("payload_preview") or {}
        if not isinstance(payload_preview, Mapping):
            raise ValueError("payload_preview must be an object")
        return cls(
            task_id=str(data.get("task_id") or "").strip(),
            goal=str(data.get("goal") or ""),
            phase=str(data.get("phase") or "execute"),
            repository=data.get("repository"),
            op_prefixes=_clean_str_tuple(data.get("op_prefixes")),
            systems=_clean_str_tuple(data.get("systems")),
            resources=resources,
            placement=str(data.get("placement") or "local"),
            tenant=str(data.get("tenant") or "default").strip() or "default",
            lease_ref=data.get("lease_ref"),
            approved=bool(data.get("approved", False)),
            approval_receipt=data.get("approval_receipt"),
            trusted_node=bool(data.get("trusted_node", False)),
            sensitivity=str(data.get("sensitivity") or "internal"),
            ttl_seconds=int(data.get("ttl_seconds", 120)),
            max_operations=int(data.get("max_operations", MAX_REGISTRY_OPERATIONS)),
            history_window_seconds=int(data.get("history_window_seconds", 86400)),
            max_zero_progress_repeats=int(data.get("max_zero_progress_repeats", 2)),
            payload_preview=dict(payload_preview),
            commissioned_by=data.get("commissioned_by"),
            delegation_chain=_clean_str_tuple(data.get("delegation_chain")),
            recipients=_clean_str_tuple(data.get("recipients")),
            record_audit_log=bool(data.get("record_audit_log", True)),
            emit_plan_intent=bool(data.get("emit_plan_intent", False)),
        )


@dataclass(frozen=True)
class CompiledDelegationBundle:
    """Task-scoped MCP registry + 3-pillar audit/history evidence bundle."""

    task_id: str
    phase: str
    principal: str
    revision: str
    expires_at: str
    ttl_seconds: int
    mcp_registry: dict[str, Any]
    registry_digest: str
    registry_urn: str
    audit_event_id: str | None
    plan_event_id: str | None
    allowed_count: int
    unavailable_count: int
    denied_operations: tuple[dict[str, Any], ...]
    history_signals: dict[str, Any]
    resource_bindings: tuple[dict[str, Any], ...]
    active_services: tuple[dict[str, Any], ...]
    executor_scorecard: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": DELEGATION_SURFACE_SCHEMA,
            "task_id": self.task_id,
            "phase": self.phase,
            "principal": self.principal,
            "revision": self.revision,
            "expires_at": self.expires_at,
            "ttl_seconds": self.ttl_seconds,
            "mcp_registry": deepcopy(self.mcp_registry),
            "registry_digest": self.registry_digest,
            "registry_urn": self.registry_urn,
            "audit_event_id": self.audit_event_id,
            "plan_event_id": self.plan_event_id,
            "allowed_count": self.allowed_count,
            "unavailable_count": self.unavailable_count,
            "denied_operations": [dict(d) for d in self.denied_operations],
            "history_signals": deepcopy(self.history_signals),
            "resource_bindings": [dict(r) for r in self.resource_bindings],
            "active_services": [dict(s) for s in self.active_services],
            "executor_scorecard": deepcopy(self.executor_scorecard),
        }


def _collect_history_signals(
    store: UrtLogStore,
    ctx: AccessContext,
    task: DelegationTask,
    *,
    ts_us: int,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    breakers: dict[str, dict[str, Any]] = {}
    for rb in task.resources:
        breakers[rb.urn] = evaluate_circuit_breaker(
            store,
            ctx,
            target_urn=rb.urn,
            repository=rb.repository or task.repository,
            window_seconds=task.history_window_seconds,
            max_zero_progress_repeats=task.max_zero_progress_repeats,
            now_us=ts_us,
        )

    scorecard = executor_scorecard(
        store,
        ctx,
        repository=task.repository,
        window_seconds=task.history_window_seconds,
        now_us=ts_us,
    )

    settled = store.settled_plan_statuses()
    bound_urns = {rb.urn for rb in task.resources}
    planned_rows = store.query(
        ctx,
        kind="intent",
        repository=task.repository,
        status="planned",
        limit=200,
    )
    conflicting_plans: list[dict[str, Any]] = []
    for ev in planned_rows:
        if ev["event_id"] in settled:
            continue
        if ev.get("actor") == ctx.principal or ev.get("run_id") == task.task_id:
            continue
        ev_lease = (ev.get("metadata") or {}).get("lease_ref")
        if task.lease_ref and ev_lease == task.lease_ref:
            continue
        ev_urns = {
            ref.get("urn")
            for ref in (*ev.get("inputs", ()), *ev.get("outputs", ()))
            if ref.get("urn") and not ref.get("redacted")
        }
        overlaps_urn = bool(bound_urns and not bound_urns.isdisjoint(ev_urns))
        overlaps_repo = bool(task.repository and ev.get("repository") == task.repository)
        if overlaps_urn or overlaps_repo or not bound_urns:
            conflicting_plans.append(
                {
                    "event_id": ev["event_id"],
                    "actor": ev.get("actor"),
                    "run_id": ev.get("run_id"),
                    "repository": ev.get("repository"),
                    "urns": sorted(ev_urns),
                }
            )

    recent_logs = store.query(
        ctx,
        kind="log",
        repository=task.repository,
        since_us=ts_us - task.history_window_seconds * 1_000_000,
        until_us=ts_us,
        limit=200,
    )
    signals = {
        "circuit_breakers": breakers,
        "conflicting_plans": conflicting_plans,
        "recent_log_count": len(recent_logs),
        "tripped_urns": sorted(urn for urn, cb in breakers.items() if cb.get("tripped")),
    }
    return signals, breakers, conflicting_plans, scorecard


def _apply_string_property_constraint(
    props: dict[str, Any],
    name: str,
    constraint_key: str,
    value: Any,
) -> None:
    """Apply a constant or enum string constraint onto `props[name]` when present."""
    if value and name in props and isinstance(props[name], dict):
        bound = list(value) if constraint_key == "enum" else value
        props[name] = {**props[name], "type": "string", constraint_key: bound}


def _apply_numeric_limit_to_property(prop: dict[str, Any], limit: Any) -> dict[str, Any]:
    """Intersect an existing JSON Schema numeric property with a capability grant's bounds."""
    updated = dict(prop)
    if limit.min_value is not None:
        prev_min = updated.get("minimum")
        updated["minimum"] = max(prev_min, limit.min_value) if isinstance(prev_min, (int, float)) else limit.min_value
    if limit.max_value is not None:
        prev_max = updated.get("maximum")
        updated["maximum"] = min(prev_max, limit.max_value) if isinstance(prev_max, (int, float)) else limit.max_value
    return updated


def _apply_shell_policy_to_command(props: dict[str, Any], shell_policy: Any) -> None:
    """Annotate `command` property description with allowed shell command prefixes."""
    if shell_policy is None or "command" not in props or not isinstance(props["command"], dict):
        return
    prefixes = [p for p in shell_policy.allow_prefixes if p]
    if not prefixes:
        return
    desc = str(props["command"].get("description") or "").strip()
    note = f"Allowed prefixes: {', '.join(prefixes)}"
    props["command"] = {
        **props["command"],
        "description": f"{desc} ({note})" if desc else note,
    }


def _apply_grant_schema_constraints(props: dict[str, Any], matched_grant: Any | None) -> None:
    """Apply numeric bounds and shell prefix policy from a matched grant to schema properties."""
    if matched_grant is None:
        return
    for param_name, limit in matched_grant.numeric_limits:
        if param_name in props and isinstance(props[param_name], dict):
            props[param_name] = _apply_numeric_limit_to_property(props[param_name], limit)
    _apply_shell_policy_to_command(props, matched_grant.shell_policy)


def _finalize_narrowed_schema(
    cleaned: dict[str, Any],
    props: dict[str, Any],
    raw_schema: Any,
) -> dict[str, Any]:
    """Attach narrowed properties and closed `additionalProperties` policy to the schema."""
    if props:
        cleaned["properties"] = props
        cleaned["additionalProperties"] = False
    elif isinstance(raw_schema, Mapping):
        cleaned["additionalProperties"] = (
            bool(raw_schema["additionalProperties"]) if "additionalProperties" in raw_schema else False
        )
    return cleaned


def _narrow_input_schema(
    raw_schema: Any,
    *,
    task: DelegationTask,
    effective_lease_ref: str | None,
    online_device_ids: tuple[str, ...],
    all_paths: tuple[str, ...],
    all_cred_refs: tuple[str, ...],
    matched_grant: Any | None,
) -> dict[str, Any]:
    cleaned = _strip_forbidden_refs(raw_schema) if isinstance(raw_schema, Mapping) else {}
    if not isinstance(cleaned, dict):
        cleaned = {}
    cleaned["type"] = "object"
    props_raw = cleaned.get("properties")
    props: dict[str, Any] = dict(props_raw) if isinstance(props_raw, Mapping) else {}

    _apply_string_property_constraint(props, "repository", "const", task.repository)
    _apply_string_property_constraint(props, "path", "enum", all_paths)
    _apply_string_property_constraint(props, "device_id", "enum", online_device_ids)
    _apply_string_property_constraint(props, "credential_ref", "enum", all_cred_refs)
    _apply_string_property_constraint(props, "lease_ref", "const", effective_lease_ref)
    _apply_grant_schema_constraints(props, matched_grant)
    return _finalize_narrowed_schema(cleaned, props, raw_schema)


def _sanitize_output_schema(raw_schema: Any) -> dict[str, Any]:
    cleaned = _strip_forbidden_refs(raw_schema) if isinstance(raw_schema, Mapping) else {}
    if not isinstance(cleaned, dict):
        cleaned = {}
    cleaned["type"] = "object"
    return cleaned


def _index_backing_services(
    registry: UnifiedRegistry,
    ctx: AccessContext,
    *,
    ts_us: int,
) -> tuple[dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
    url_rows = registry.search(ctx, kind="url", only_available=False, limit=200)
    url_by_address: dict[str, dict[str, Any]] = {}
    url_by_system: dict[str, list[dict[str, Any]]] = {}
    active_services: list[dict[str, Any]] = []
    for row in url_rows:
        is_active = bool(row.get("available")) and not _is_expired(row.get("expires_at"), ts_us)
        url_entry = {**row, "active": is_active}
        url_by_address[str(row["address"])] = url_entry
        url_by_system.setdefault(str(row.get("system") or ""), []).append(url_entry)
        if is_active:
            active_services.append(
                {
                    "entry_id": row["entry_id"],
                    "address": row["address"],
                    "system": row.get("system"),
                    "revision": row.get("revision"),
                    "expires_at": row.get("expires_at"),
                }
            )
    return url_by_address, url_by_system, active_services


def _resolve_binding_sensitivity(rb: ResourceBinding, reg_urn: dict[str, Any] | None) -> str:
    effective_sens = rb.sensitivity
    if reg_urn is not None and reg_urn.get("sensitivity") in VALID_SENSITIVITIES:
        reg_sens = str(reg_urn["sensitivity"])
        if SENSITIVITY_RANK[reg_sens] > SENSITIVITY_RANK[effective_sens]:
            return reg_sens
    return effective_sens


def _enrich_single_resource_binding(
    rb: ResourceBinding,
    reg_urn: dict[str, Any] | None,
    breakers: Mapping[str, Mapping[str, Any]],
) -> tuple[dict[str, Any], bool, str]:
    reg_available = bool(reg_urn.get("available", True)) if reg_urn is not None else True
    effective_online = bool(rb.online) and reg_available
    effective_sens = _resolve_binding_sensitivity(rb, reg_urn)
    enriched = {
        **rb.to_dict(),
        "effective_online": effective_online,
        "registry_found": reg_urn is not None,
        "effective_sensitivity": effective_sens,
        "circuit_breaker_tripped": bool(breakers.get(rb.urn, {}).get("tripped")),
    }
    return enriched, effective_online, effective_sens


def _first_tripped_breaker_reason(breakers: Mapping[str, Mapping[str, Any]]) -> str | None:
    for cb in breakers.values():
        if cb.get("tripped"):
            return str(cb["reason"])
    return None


def _select_effective_lease_ref(task: DelegationTask, ctx: AccessContext) -> str | None:
    if task.lease_ref:
        return task.lease_ref
    for rb in task.resources:
        if rb.lease_ref and (not rb.lease_owner or rb.lease_owner == ctx.principal):
            return rb.lease_ref
    return None


def _enrich_resource_bindings(
    registry: UnifiedRegistry,
    ctx: AccessContext,
    task: DelegationTask,
    breakers: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    urn_rows = {row["address"]: row for row in registry.search(ctx, kind="urn", only_available=False, limit=200)}
    enriched_bindings: list[dict[str, Any]] = []
    device_states: list[bool] = []
    any_non_device_offline = False
    any_foreign_lease = False
    online_device_ids: set[str] = set()
    all_paths: set[str] = set()
    all_cred_refs: set[str] = set()
    resource_sensitivities: list[str] = [task.sensitivity]

    for rb in task.resources:
        enriched, effective_online, effective_sens = _enrich_single_resource_binding(
            rb, urn_rows.get(rb.urn), breakers
        )
        resource_sensitivities.append(effective_sens)
        if rb.kind == "device":
            device_states.append(effective_online)
            if effective_online and rb.device_id:
                online_device_ids.add(rb.device_id)
        elif not effective_online:
            any_non_device_offline = True
        if rb.lease_owner and rb.lease_owner != ctx.principal:
            any_foreign_lease = True
        all_paths.update(rb.paths)
        all_cred_refs.update(rb.credential_refs)
        enriched_bindings.append(enriched)

    return {
        "enriched_bindings": enriched_bindings,
        "device_states": device_states,
        "any_non_device_offline": any_non_device_offline,
        "any_foreign_lease": any_foreign_lease,
        "tripped_breaker_reason": _first_tripped_breaker_reason(breakers),
        "online_device_ids": tuple(sorted(online_device_ids)),
        "all_paths": tuple(sorted(all_paths)),
        "all_cred_refs": tuple(sorted(all_cred_refs)),
        "effective_lease_ref": _select_effective_lease_ref(task, ctx),
        "highest_resource_sens": max(resource_sensitivities, key=lambda s: SENSITIVITY_RANK[s]),
    }


def _collect_raw_uri_entries(
    registry: UnifiedRegistry,
    ctx: AccessContext,
    task: DelegationTask,
) -> dict[str, dict[str, Any]]:
    raw_uri_entries: dict[str, dict[str, Any]] = {}
    if task.op_prefixes:
        for prefix in task.op_prefixes:
            for item in registry.search(ctx, kind="uri", prefix=prefix, only_available=False, limit=200):
                raw_uri_entries.setdefault(str(item["address"]), item)
        return raw_uri_entries
    for item in registry.search(ctx, kind="uri", only_available=False, limit=200):
        raw_uri_entries.setdefault(str(item["address"]), item)
    return raw_uri_entries


def _resolve_entry_sensitivity(entry: Mapping[str, Any], highest_resource_sens: str) -> str:
    entry_sens = str(entry.get("sensitivity") or "internal")
    if entry_sens not in VALID_SENSITIVITIES:
        entry_sens = "internal"
    if SENSITIVITY_RANK[entry_sens] >= SENSITIVITY_RANK[highest_resource_sens]:
        return entry_sens
    return highest_resource_sens


def _check_backing_service_gate(
    meta: Mapping[str, Any],
    system: str,
    url_by_address: Mapping[str, Mapping[str, Any]],
    url_by_system: Mapping[str, list[dict[str, Any]]],
) -> str | None:
    backing_url = str(meta.get("service_url") or meta.get("backing_url") or "").strip()
    if backing_url and backing_url in url_by_address:
        if not url_by_address[backing_url]["active"]:
            return "backing_service_unavailable"
        return None
    if system in url_by_system and not any(s["active"] for s in url_by_system[system]):
        return "backing_service_unavailable"
    return None


def _check_resource_and_history_gates(
    subject_kind: str,
    is_mutating: bool,
    resource_ctx: Mapping[str, Any],
    conflicting_plans: list[dict[str, Any]],
) -> str | None:
    device_states = resource_ctx["device_states"]
    if subject_kind == "device" and device_states and not any(device_states):
        return "device_offline"
    if not is_mutating:
        return None
    if resource_ctx["any_non_device_offline"]:
        return "resource_offline"
    if resource_ctx["any_foreign_lease"]:
        return "foreign_active_lease"
    tripped_reason = resource_ctx["tripped_breaker_reason"]
    if tripped_reason is not None:
        return f"circuit_breaker_open:{tripped_reason}"
    if conflicting_plans:
        return "conflicting_active_plan"
    return None


def _evaluate_permission_gate(
    permission_engine: ServicePermissionEngine,
    ctx: AccessContext,
    task: DelegationTask,
    *,
    norm_uri: str,
    subject_kind: str,
    perm_effect: str,
    eff_sens: str,
    effective_lease_ref: str | None,
    grants_by_id: Mapping[str, Any],
) -> tuple[str | None, Any | None]:
    probe_payload = _probe_payload_for_eval(
        permission_engine,
        base_payload=task.payload_preview,
        uri=norm_uri,
        subject_kind=subject_kind,
        perm_effect=perm_effect,
    )
    decision = permission_engine.evaluate(
        ctx,
        PermissionRequest(
            uri=norm_uri,
            subject_kind=subject_kind,
            effect=perm_effect,
            payload=probe_payload,
            placement=task.placement,
            approved=task.approved,
            approval_receipt=task.approval_receipt,
            lease_ref=effective_lease_ref,
            trusted_node=task.trusted_node,
            tenant=task.tenant,
            sensitivity=eff_sens,
            run_id=task.task_id,
            commissioned_by=task.commissioned_by or ctx.principal,
            verify_payload_hash=bool(task.payload_preview),
        ),
    )
    if not decision.allowed:
        return decision.reason_code, None
    matched_grant = grants_by_id.get(decision.matched_grant) if decision.matched_grant else None
    return None, matched_grant


def _evaluate_operation_gates(
    permission_engine: ServicePermissionEngine,
    ctx: AccessContext,
    task: DelegationTask,
    *,
    norm_uri: str,
    entry_id: str,
    meta: Mapping[str, Any],
    system: str,
    subject_kind: str,
    is_mutating: bool,
    perm_effect: str,
    eff_sens: str,
    url_by_address: Mapping[str, Mapping[str, Any]],
    url_by_system: Mapping[str, list[dict[str, Any]]],
    resource_ctx: Mapping[str, Any],
    conflicting_plans: list[dict[str, Any]],
    grants_by_id: Mapping[str, Any],
) -> tuple[str | None, Any | None]:
    if _is_protected_merge_operation(norm_uri, entry_id, meta) and "validator" not in ctx.roles:
        return "protected_merge_boundary", None
    if is_mutating and task.phase in READ_ONLY_PHASES:
        return f"phase_read_only:{task.phase}", None
    reason = _check_backing_service_gate(meta, system, url_by_address, url_by_system)
    if reason is not None:
        return reason, None
    reason = _check_resource_and_history_gates(
        subject_kind, is_mutating, resource_ctx, conflicting_plans
    )
    if reason is not None:
        return reason, None
    return _evaluate_permission_gate(
        permission_engine,
        ctx,
        task,
        norm_uri=norm_uri,
        subject_kind=subject_kind,
        perm_effect=perm_effect,
        eff_sens=eff_sens,
        effective_lease_ref=resource_ctx["effective_lease_ref"],
        grants_by_id=grants_by_id,
    )


def _format_operation_metadata(
    entry: Mapping[str, Any],
    *,
    system: str,
    norm_uri: str,
) -> tuple[str, str, str]:
    raw_desc = entry.get("description") or f"{system or 'urtlog'} operation {norm_uri}"
    desc = (str(raw_desc).strip() or norm_uri)[:2000]
    raw_owner = entry.get("owner") or system or "unknown"
    owner = str(raw_owner).strip() or "unknown"
    dep_rev = str(entry.get("revision") or "local").strip() or "local"
    return desc, owner, dep_rev


def _resolve_entry_subject_kind(norm_uri: str, meta: Mapping[str, Any]) -> str:
    subj_override = str(meta.get("subject_kind") or "").strip()
    if subj_override in {"service", "code_service", "device"}:
        return subj_override
    return infer_subject_kind(norm_uri)


def _build_mcp_operation_object(
    entry: Mapping[str, Any],
    *,
    entry_id: str,
    norm_uri: str,
    system: str,
    mcp_effect: str,
    unavailable_reason: str | None,
    meta: Mapping[str, Any],
    task: DelegationTask,
    resource_ctx: Mapping[str, Any],
    matched_grant_obj: Any | None,
) -> dict[str, Any]:
    desc, owner, dep_rev = _format_operation_metadata(entry, system=system, norm_uri=norm_uri)
    input_schema = _narrow_input_schema(
        meta.get("inputSchema"),
        task=task,
        effective_lease_ref=resource_ctx["effective_lease_ref"],
        online_device_ids=resource_ctx["online_device_ids"],
        all_paths=resource_ctx["all_paths"],
        all_cred_refs=resource_ctx["all_cred_refs"],
        matched_grant=matched_grant_obj,
    )
    op_obj: dict[str, Any] = {
        "id": entry_id or norm_uri,
        "uri": norm_uri,
        "description": desc,
        "owner": owner,
        "effect": mcp_effect,
        "available": unavailable_reason is None,
        "deploymentRevision": dep_rev,
        "inputSchema": input_schema,
        "outputSchema": _sanitize_output_schema(meta.get("outputSchema")),
    }
    if unavailable_reason:
        op_obj["unavailableReason"] = unavailable_reason
    return op_obj


def _evaluate_single_uri_entry(
    raw_addr: str,
    entry: Mapping[str, Any],
    *,
    ts_us: int,
    task: DelegationTask,
    ctx: AccessContext,
    permission_engine: ServicePermissionEngine,
    url_by_address: Mapping[str, Mapping[str, Any]],
    url_by_system: Mapping[str, list[dict[str, Any]]],
    resource_ctx: Mapping[str, Any],
    conflicting_plans: list[dict[str, Any]],
    grants_by_id: Mapping[str, Any],
    denied_operations: list[dict[str, Any]],
) -> tuple[bool, str, dict[str, Any]] | None:
    entry_id = str(entry.get("entry_id") or "")
    if entry_id.startswith("observed:") or _is_expired(entry.get("expires_at"), ts_us):
        return None
    system = str(entry.get("system") or "")
    if task.systems and system not in task.systems:
        return None
    norm_uri = _normalize_mcp_uri(raw_addr)
    if norm_uri is None:
        denied_operations.append({"entry_id": entry_id, "uri": raw_addr, "reason_code": "non_mcp_uri_scheme"})
        return None

    meta = entry.get("metadata") if isinstance(entry.get("metadata"), Mapping) else {}
    subject_kind = _resolve_entry_subject_kind(norm_uri, meta)
    mcp_effect, perm_effect = _resolve_effects(entry.get("effects"), subject_kind)
    unavailable_reason, matched_grant_obj = _evaluate_operation_gates(
        permission_engine,
        ctx,
        task,
        norm_uri=norm_uri,
        entry_id=entry_id,
        meta=meta,
        system=system,
        subject_kind=subject_kind,
        is_mutating=mcp_effect == "mutating",
        perm_effect=perm_effect,
        eff_sens=_resolve_entry_sensitivity(entry, resource_ctx["highest_resource_sens"]),
        url_by_address=url_by_address,
        url_by_system=url_by_system,
        resource_ctx=resource_ctx,
        conflicting_plans=conflicting_plans,
        grants_by_id=grants_by_id,
    )
    if unavailable_reason is not None:
        denied_operations.append(
            {"entry_id": entry_id, "uri": norm_uri, "effect": mcp_effect, "reason_code": unavailable_reason}
        )
    op_obj = _build_mcp_operation_object(
        entry,
        entry_id=entry_id,
        norm_uri=norm_uri,
        system=system,
        mcp_effect=mcp_effect,
        unavailable_reason=unavailable_reason,
        meta=meta,
        task=task,
        resource_ctx=resource_ctx,
        matched_grant_obj=matched_grant_obj,
    )
    return unavailable_reason is None, norm_uri, op_obj


def _evaluate_candidate_operations(
    raw_uri_entries: Mapping[str, Mapping[str, Any]],
    *,
    ts_us: int,
    task: DelegationTask,
    ctx: AccessContext,
    permission_engine: ServicePermissionEngine,
    url_by_address: Mapping[str, Mapping[str, Any]],
    url_by_system: Mapping[str, list[dict[str, Any]]],
    resource_ctx: Mapping[str, Any],
    conflicting_plans: list[dict[str, Any]],
) -> tuple[list[tuple[bool, str, dict[str, Any]]], list[dict[str, Any]]]:
    grants_by_id = {g.grant_id: g for g in permission_engine.grants}
    denied_operations: list[dict[str, Any]] = []
    candidate_records: list[tuple[bool, str, dict[str, Any]]] = []
    for raw_addr in sorted(raw_uri_entries):
        record = _evaluate_single_uri_entry(
            raw_addr,
            raw_uri_entries[raw_addr],
            ts_us=ts_us,
            task=task,
            ctx=ctx,
            permission_engine=permission_engine,
            url_by_address=url_by_address,
            url_by_system=url_by_system,
            resource_ctx=resource_ctx,
            conflicting_plans=conflicting_plans,
            grants_by_id=grants_by_id,
            denied_operations=denied_operations,
        )
        if record is not None:
            candidate_records.append(record)
    return candidate_records, denied_operations


def _build_mcp_registry_envelope(
    operations: list[dict[str, Any]],
    *,
    expires_iso: str,
) -> tuple[dict[str, Any], str, str, str, int, int]:
    allowed_count = sum(1 for op in operations if op["available"])
    unavailable_count = len(operations) - allowed_count
    rev_basis = _canonical_json({"schema": MCP_REGISTRY_SCHEMA, "expiresAt": expires_iso, "operations": operations})
    revision = f"sha256:{hashlib.sha256(rev_basis.encode('utf-8')).hexdigest()[:16]}"
    mcp_registry: dict[str, Any] = {
        "schema": MCP_REGISTRY_SCHEMA,
        "revision": revision,
        "expiresAt": expires_iso,
        "operations": operations,
    }
    registry_digest = hashlib.sha256(_canonical_json(mcp_registry).encode("utf-8")).hexdigest()
    registry_urn = f"ni:///sha-256;{registry_digest}"
    return mcp_registry, revision, registry_digest, registry_urn, allowed_count, unavailable_count


def _build_custody_and_input_refs(
    ctx: AccessContext,
    task: DelegationTask,
) -> tuple[Custody, tuple[DataRef, ...]]:
    custody = Custody(
        commissioned_by=task.commissioned_by or ctx.principal,
        delegation_chain=task.delegation_chain,
        executed_by=ctx.principal,
        recipients=tuple(sorted({ctx.principal, *task.recipients})),
    )
    input_refs = tuple(
        DataRef(urn=rb.urn, role=f"resource:{rb.kind}", sensitivity=rb.sensitivity)
        for rb in task.resources
    )
    return custody, input_refs


def _select_mcp_operations(
    candidate_records: list[tuple[bool, str, dict[str, Any]]],
    *,
    max_operations: int,
) -> list[dict[str, Any]]:
    # Deterministic order: available first, then URI ascending; dedupe URI and cap at max_operations.
    candidate_records.sort(key=lambda item: (not item[0], item[1]))
    used_ids: set[str] = set()
    used_uris: set[str] = set()
    operations: list[dict[str, Any]] = []
    for _, norm_uri, op_obj in candidate_records:
        if norm_uri in used_uris:
            continue
        used_uris.add(norm_uri)
        op_obj["id"] = _sanitize_mcp_id(str(op_obj["id"]), norm_uri, used_ids)
        operations.append(op_obj)
        if len(operations) >= max_operations:
            break
    if operations:
        return operations
    return [
        {
            "id": "urtlog_no_eligible_operations",
            "uri": "proc://uritime/urtlog/delegation/none",
            "description": "Fail-closed sentinel: no eligible MCP operations for current task context.",
            "owner": "uritime/urtlog",
            "effect": "pure",
            "available": False,
            "unavailableReason": "no_eligible_operations",
            "deploymentRevision": "local",
            "inputSchema": {"type": "object", "additionalProperties": False},
            "outputSchema": {"type": "object"},
        }
    ]


def _append_delegation_audit_log(
    store: UrtLogStore,
    ctx: AccessContext,
    task: DelegationTask,
    *,
    ts_us: int,
    registry_digest: str,
    registry_urn: str,
    revision: str,
    expires_iso: str,
    allowed_count: int,
    unavailable_count: int,
    effective_lease_ref: str | None,
    highest_resource_sens: str,
    input_refs: tuple[DataRef, ...],
    custody: Custody,
) -> str | None:
    if not task.record_audit_log:
        return None
    audit_event_id = f"delreg-{registry_digest[:20]}"
    store.append(
        UrtEventRecord(
            event_id=audit_event_id,
            kind="log",
            source="delegation-compiler",
            urt=UrtTime(at_us=ts_us),
            uri=OperationUri.parse(DELEGATION_COMPILE_URI),
            inputs=input_refs,
            outputs=(
                DataRef(
                    urn=registry_urn,
                    role="mcp_registry",
                    digest=f"sha256:{registry_digest}",
                    sensitivity=highest_resource_sens,
                ),
            ),
            status="succeeded",
            repository=task.repository,
            actor=ctx.principal,
            owner_principal=ctx.principal,
            run_id=task.task_id,
            stage="completed",
            log_type="audit",
            sensitivity=highest_resource_sens,
            custody=custody,
            summary=f"compiled mcp registry rev={revision} allowed={allowed_count} unavailable={unavailable_count}",
            metadata={
                "schema": DELEGATION_SURFACE_SCHEMA,
                "task_id": task.task_id,
                "phase": task.phase,
                "revision": revision,
                "expires_at": expires_iso,
                "allowed_count": allowed_count,
                "unavailable_count": unavailable_count,
                "registry_urn": registry_urn,
                "lease_ref": effective_lease_ref,
            },
        )
    )
    return audit_event_id


def _append_delegation_plan_intent(
    store: UrtLogStore,
    ctx: AccessContext,
    task: DelegationTask,
    *,
    ts_us: int,
    expires_us: int,
    expires_iso: str,
    registry_digest: str,
    registry_urn: str,
    revision: str,
    audit_event_id: str | None,
    effective_lease_ref: str | None,
    highest_resource_sens: str,
    input_refs: tuple[DataRef, ...],
    custody: Custody,
) -> str | None:
    if not task.emit_plan_intent:
        return None
    plan_event_id = f"delplan-{registry_digest[:20]}"
    store.append(
        UrtEventRecord(
            event_id=plan_event_id,
            kind="intent",
            source="delegation-compiler",
            urt=UrtTime(at_us=ts_us, start_us=ts_us, end_us=expires_us),
            uri=OperationUri.parse(DELEGATION_COMPILE_URI),
            inputs=input_refs,
            outputs=(
                DataRef(
                    urn=registry_urn,
                    role="mcp_registry",
                    digest=f"sha256:{registry_digest}",
                    planned=True,
                    sensitivity=highest_resource_sens,
                ),
            ),
            status="planned",
            repository=task.repository,
            actor=ctx.principal,
            owner_principal=ctx.principal,
            causation_id=audit_event_id,
            run_id=task.task_id,
            stage="commissioned",
            log_type="lifecycle",
            sensitivity=highest_resource_sens,
            custody=custody,
            summary=f"delegated task {task.task_id} phase={task.phase} goal={task.goal[:120]}".strip(),
            metadata={
                "schema": DELEGATION_SURFACE_SCHEMA,
                "task_id": task.task_id,
                "phase": task.phase,
                "lease_ref": effective_lease_ref,
                "revision": revision,
                "expires_at": expires_iso,
            },
        )
    )
    return plan_event_id


def compile_task_mcp_registry(
    store: UrtLogStore,
    registry: UnifiedRegistry,
    permission_engine: ServicePermissionEngine,
    ctx: AccessContext,
    task: DelegationTask,
    *,
    now_us: int | None = None,
) -> CompiledDelegationBundle:
    """Compile a short-lived, fail-closed `wellmanifest.mcp/registry/v1` for a delegated task."""
    ts_us = _now_us() if now_us is None else int(now_us)
    expires_us = ts_us + task.ttl_seconds * 1_000_000
    expires_iso = format_utc_us(expires_us)

    history_signals, breakers, conflicting_plans, scorecard = _collect_history_signals(
        store, ctx, task, ts_us=ts_us
    )
    url_by_address, url_by_system, active_services = _index_backing_services(registry, ctx, ts_us=ts_us)
    resource_ctx = _enrich_resource_bindings(registry, ctx, task, breakers)
    raw_uri_entries = _collect_raw_uri_entries(registry, ctx, task)
    candidate_records, denied_operations = _evaluate_candidate_operations(
        raw_uri_entries,
        ts_us=ts_us,
        task=task,
        ctx=ctx,
        permission_engine=permission_engine,
        url_by_address=url_by_address,
        url_by_system=url_by_system,
        resource_ctx=resource_ctx,
        conflicting_plans=conflicting_plans,
    )

    operations = _select_mcp_operations(candidate_records, max_operations=task.max_operations)
    mcp_registry, revision, registry_digest, registry_urn, allowed_count, unavailable_count = (
        _build_mcp_registry_envelope(operations, expires_iso=expires_iso)
    )
    custody, input_refs = _build_custody_and_input_refs(ctx, task)
    audit_event_id = _append_delegation_audit_log(
        store,
        ctx,
        task,
        ts_us=ts_us,
        registry_digest=registry_digest,
        registry_urn=registry_urn,
        revision=revision,
        expires_iso=expires_iso,
        allowed_count=allowed_count,
        unavailable_count=unavailable_count,
        effective_lease_ref=resource_ctx["effective_lease_ref"],
        highest_resource_sens=resource_ctx["highest_resource_sens"],
        input_refs=input_refs,
        custody=custody,
    )
    plan_event_id = _append_delegation_plan_intent(
        store,
        ctx,
        task,
        ts_us=ts_us,
        expires_us=expires_us,
        expires_iso=expires_iso,
        registry_digest=registry_digest,
        registry_urn=registry_urn,
        revision=revision,
        audit_event_id=audit_event_id,
        effective_lease_ref=resource_ctx["effective_lease_ref"],
        highest_resource_sens=resource_ctx["highest_resource_sens"],
        input_refs=input_refs,
        custody=custody,
    )

    return CompiledDelegationBundle(
        task_id=task.task_id,
        phase=task.phase,
        principal=ctx.principal,
        revision=revision,
        expires_at=expires_iso,
        ttl_seconds=task.ttl_seconds,
        mcp_registry=mcp_registry,
        registry_digest=registry_digest,
        registry_urn=registry_urn,
        audit_event_id=audit_event_id,
        plan_event_id=plan_event_id,
        allowed_count=allowed_count,
        unavailable_count=unavailable_count,
        denied_operations=tuple(denied_operations),
        history_signals=history_signals,
        resource_bindings=tuple(resource_ctx["enriched_bindings"]),
        active_services=tuple(active_services),
        executor_scorecard=scorecard,
    )


__all__ = [
    "CompiledDelegationBundle",
    "DELEGATION_COMPILE_URI",
    "DELEGATION_SURFACE_SCHEMA",
    "DelegationTask",
    "MAX_REGISTRY_OPERATIONS",
    "MAX_REGISTRY_TTL_SECONDS",
    "MCP_REGISTRY_SCHEMA",
    "READ_ONLY_PHASES",
    "ResourceBinding",
    "VALID_RESOURCE_KINDS",
    "VALID_TASK_PHASES",
    "compile_task_mcp_registry",
]
