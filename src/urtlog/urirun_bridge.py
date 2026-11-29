"""Bridge `urirun` / `urirun-contract` declarations onto `UriBus`, `UnifiedRegistry`, and permission grants."""
from __future__ import annotations

import inspect
import re
from typing import Any, Callable, Iterable, Mapping

from .registry import RegistryEntry, UnifiedRegistry
from .security_acl import AccessContext
from .uribus import UriBusAuthError

URIRUN_BRIDGE_SCHEMA = "uritime.urtlog.urirun-bridge/v1"
DEFAULT_DEVICE_SCHEMES = frozenset(
    {"device", "stepper", "kvm", "rdp", "him", "cam", "gpio", "serial", "usb", "tellmesh"}
)
DEFAULT_CODE_SERVICE_SCHEMES = frozenset({"code", "pack", "sandbox", "worker", "fn"})
_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slug(value: str) -> str:
    return _SLUG_RE.sub("-", value.strip().lower()).strip("-") or "route"


def normalize_urirun_uri(route: str, *, scheme: str = "proc", target: str = "local") -> str:
    """Normalize a connector-local route or full URI into a canonical operation URI."""
    text = route.strip()
    if not text:
        raise ValueError("route must be a non-empty string")
    if "://" in text or text.startswith("urn:"):
        return text
    sch = (scheme or "proc").strip().lower()
    tgt = (target or "local").strip().strip("/")
    path = text.lstrip("/")
    return f"{sch}://{tgt}/{path}" if path else f"{sch}://{tgt}/run"


def infer_urirun_subject_kind(uri: str) -> str:
    """Classify a normalized URI by scheme into `device`, `code_service`, or `service`."""
    scheme = uri.split("://", 1)[0].strip().lower() if "://" in uri else "proc"
    if scheme in DEFAULT_DEVICE_SCHEMES:
        return "device"
    if scheme in DEFAULT_CODE_SERVICE_SCHEMES:
        return "code_service"
    return "service"


def _as_float(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _normalize_contract_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, Mapping):
        inv = raw.get("inverse_route") if raw.get("inverse_route") is not None else raw.get("inverseRoute")
        return {
            "version": str(raw.get("version") or "v1"),
            "effect": str(raw.get("effect") or "query").strip().lower(),
            "reversible": bool(raw.get("reversible", False)),
            "inverse_route": str(inv or "").strip(),
            "inp": dict(raw.get("inp") or {}) if isinstance(raw.get("inp"), Mapping) else {},
            "out": dict(raw.get("out") or {}) if isinstance(raw.get("out"), Mapping) else {},
            "domains": dict(raw.get("domains") or {}) if isinstance(raw.get("domains"), Mapping) else {},
            "errors": [str(e) for e in (raw.get("errors") or ())],
        }
    return {
        "version": str(getattr(raw, "version", "v1") or "v1"),
        "effect": str(getattr(raw, "effect", "query") or "query").strip().lower(),
        "reversible": bool(getattr(raw, "reversible", False)),
        "inverse_route": str(getattr(raw, "inverse_route", "") or getattr(raw, "inverseRoute", "") or "").strip(),
        "inp": dict(getattr(raw, "inp", {}) or {}),
        "out": dict(getattr(raw, "out", {}) or {}),
        "domains": dict(getattr(raw, "domains", {}) or {}),
        "errors": [str(e) for e in (getattr(raw, "errors", ()) or ())],
    }


def extract_urirun_contracts(source: Any) -> dict[str, dict[str, Any]]:
    """Extract normalized `{route: contract_dict}` from CONTRACTS, contracts.json, or compiled bindings."""
    if not isinstance(source, Mapping):
        raise TypeError("source must be a mapping of contracts, neutral document, or bindings")
    if isinstance(source.get("contracts"), Mapping):
        raw_map: Mapping[str, Any] = source["contracts"]
        return {str(route): _normalize_contract_dict(c) for route, c in sorted(raw_map.items())}

    out: dict[str, dict[str, Any]] = {}
    for route, entry in sorted(source.items()):
        if isinstance(entry, Mapping) and isinstance(entry.get("meta"), Mapping) and "contract" in entry["meta"]:
            contract_obj = entry["meta"].get("contract")
            if contract_obj is not None:
                out[str(route)] = _normalize_contract_dict(contract_obj)
        else:
            out[str(route)] = _normalize_contract_dict(entry)
    return out


def extract_domain_numeric_limits(domains: Mapping[str, Any] | None) -> dict[str, dict[str, float]]:
    """Convert `Contract.domains` bounds (`{min, max}` or `{range: [lo, hi]}`) into uriguard-compatible dicts."""
    if not isinstance(domains, Mapping):
        return {}
    limits: dict[str, dict[str, float]] = {}
    for param, spec in sorted(domains.items()):
        if not isinstance(spec, Mapping):
            continue
        pair: dict[str, float] = {}
        if isinstance(spec.get("range"), (list, tuple)) and len(spec["range"]) == 2:
            lo = _as_float(spec["range"][0])
            hi = _as_float(spec["range"][1])
            if lo is not None:
                pair["min"] = lo
            if hi is not None:
                pair["max"] = hi
        if "min" in spec and (lo := _as_float(spec.get("min"))) is not None:
            pair["min"] = lo
        if "max" in spec and (hi := _as_float(spec.get("max"))) is not None:
            pair["max"] = hi
        if pair:
            limits[str(param)] = pair
    return limits


def urirun_contract_to_grant_spec(
    route: str,
    contract: Any,
    *,
    scheme: str = "proc",
    target: str = "local",
    subject_kind: str | None = None,
    allowed_roles: Iterable[str] = ("assistant", "ops"),
    allowed_principals: Iterable[str] = (),
    allowed_groups: Iterable[str] = (),
    sensitivity: str = "internal",
    tenant: str | None = None,
    require_trusted_node: bool = False,
) -> dict[str, Any]:
    """Map one `urirun` `Contract` (effect/reversibility/domains) to a unified permission grant spec."""
    norm = _normalize_contract_dict(contract)
    uri = normalize_urirun_uri(route, scheme=scheme, target=target)
    kind = subject_kind or infer_urirun_subject_kind(uri)
    effect = norm["effect"]
    reversible = norm["reversible"]
    if effect not in {"query", "command"}:
        raise ValueError(f"unsupported urirun contract effect {effect!r} for {route!r}")

    if effect == "query":
        allowed_effects = ["read"]
        side_effects = False
        placement_mode = "local-only" if kind == "device" else "any"
        require_approval = False
        require_lease = False
        approval = "optional"
    elif kind == "device":
        allowed_effects = ["actuate"]
        side_effects = True
        placement_mode = "local-only"
        require_approval = True
        require_lease = False
        approval = "required"
    elif kind == "code_service":
        allowed_effects = ["exec"]
        side_effects = True
        placement_mode = "any"
        require_approval = True
        require_lease = not reversible
        approval = "required" if not reversible else "optional"
    else:
        allowed_effects = ["write"]
        side_effects = True
        placement_mode = "any"
        require_approval = not reversible
        require_lease = False
        approval = "required" if not reversible else "optional"

    return {
        "schema": URIRUN_BRIDGE_SCHEMA,
        "grant_id": f"grant-urirun-{_slug(uri)}",
        "route": route,
        "subject_kind": kind,
        "uri_pattern": uri,
        "allowed_effects": allowed_effects,
        "allowed_principals": sorted({str(p) for p in allowed_principals if str(p).strip()}),
        "allowed_roles": sorted({str(r) for r in allowed_roles if str(r).strip()}),
        "allowed_groups": sorted({str(g) for g in allowed_groups if str(g).strip()}),
        "sensitivity": sensitivity,
        "placement_mode": placement_mode,
        "allow_cloud": False,
        "require_approval_for_mutating": require_approval,
        "require_lease_for_mutating": require_lease,
        "require_trusted_node": bool(require_trusted_node),
        "numeric_limits": extract_domain_numeric_limits(norm["domains"]),
        "tenant": tenant,
        "approval": approval,
        "side_effects": side_effects,
        "contract": norm,
    }


def urirun_contracts_to_grant_specs(source: Any, **kwargs: Any) -> list[dict[str, Any]]:
    """Convert all extracted `urirun` contracts from *source* into sorted permission grant specs."""
    contracts = extract_urirun_contracts(source)
    return [urirun_contract_to_grant_spec(route, contract, **kwargs) for route, contract in contracts.items()]


def build_capability_grants_from_urirun(source: Any, **kwargs: Any) -> tuple[Any, ...]:
    """Materialize `CapabilityGrant` objects (from `urtlog.service_permissions`) for all contracts."""
    from .service_permissions import CapabilityGrant, parse_uriguard_limits

    grants = []
    for spec in urirun_contracts_to_grant_specs(source, **kwargs):
        grants.append(
            CapabilityGrant(
                grant_id=spec["grant_id"],
                subject_kind=spec["subject_kind"],
                uri_pattern=spec["uri_pattern"],
                allowed_effects=frozenset(spec["allowed_effects"]),
                allowed_principals=frozenset(spec["allowed_principals"]),
                allowed_roles=frozenset(spec["allowed_roles"]),
                allowed_groups=frozenset(spec["allowed_groups"]),
                sensitivity=spec["sensitivity"],
                placement_mode=spec["placement_mode"],
                allow_cloud=spec["allow_cloud"],
                require_approval_for_mutating=spec["require_approval_for_mutating"],
                require_lease_for_mutating=spec["require_lease_for_mutating"],
                require_trusted_node=spec["require_trusted_node"],
                numeric_limits=parse_uriguard_limits(spec["numeric_limits"]),
                tenant=spec["tenant"],
                approval=spec["approval"],
            )
        )
    return tuple(grants)


def urirun_contracts_to_registry_entries(
    source: Any,
    *,
    scheme: str = "proc",
    target: str = "local",
    owner: str = "urirun",
    system: str = "urirun",
    sensitivity: str = "internal",
    revision: str = "v1",
) -> list[RegistryEntry]:
    """Convert `urirun` contracts into `UnifiedRegistry` entries enriched with `grant_spec` metadata."""
    entries: list[RegistryEntry] = []
    for spec in urirun_contracts_to_grant_specs(source, scheme=scheme, target=target, sensitivity=sensitivity):
        contract = spec["contract"]
        uri = spec["uri_pattern"]
        eff = ("pure",) if contract["effect"] == "query" else ("mutating",)
        desc = f"urirun {contract['effect']} ({spec['subject_kind']}, reversible={contract['reversible']})"
        entries.append(
            RegistryEntry(
                entry_id=f"urirun:{uri}",
                kind="uri",
                address=uri,
                owner=owner,
                system=system,
                description=desc,
                effects=eff,
                sensitivity=sensitivity,
                revision=str(contract.get("version") or revision),
                metadata={
                    "source": "urirun-contract",
                    "grant_spec": spec,
                    "contract": contract,
                },
            )
        )
    return entries


def import_urirun_contracts_into_registry(registry: UnifiedRegistry, source: Any, **kwargs: Any) -> int:
    """Upsert `urirun` contract entries into `UnifiedRegistry` and return count imported."""
    entries = urirun_contracts_to_registry_entries(source, **kwargs)
    for entry in entries:
        registry.upsert(entry)
    return len(entries)


def _invoke_handler(fn: Callable[..., Any], args: dict[str, Any], env: Any) -> Any:
    try:
        sig = inspect.signature(fn)
        pos = [
            p
            for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
        if len(pos) == 1 and not has_varargs:
            return fn(args)
    except (TypeError, ValueError):
        pass
    return fn(args, env)


def register_urirun_connector_on_bus(
    bus: Any,
    source: Any,
    handlers: Mapping[str, Callable[..., Any]],
    *,
    scheme: str = "proc",
    target: str = "local",
    subject_kind: str | None = None,
    allowed_roles: Iterable[str] = ("assistant", "ops"),
    sensitivity: str = "internal",
    store_result_in_vault: bool = False,
    permission_engine: Any | None = None,
    ctx_resolver: Callable[[Any], AccessContext] | None = None,
) -> list[str]:
    """Register contracted `urirun` handlers on `UriBus` with placement and optional permission-engine gating."""
    roles_tuple = tuple(allowed_roles)

    def _default_ctx(env: Any) -> AccessContext:
        return AccessContext(
            principal=str(getattr(env, "actor", "assistant")),
            roles=frozenset({"assistant"}),
            groups=frozenset(),
            max_sensitivity="internal",
        )

    resolver = ctx_resolver or _default_ctx
    registered: list[str] = []

    for spec in urirun_contracts_to_grant_specs(
        source, scheme=scheme, target=target, subject_kind=subject_kind, allowed_roles=roles_tuple, sensitivity=sensitivity
    ):
        route = spec["route"]
        uri = spec["uri_pattern"]
        fn = handlers.get(route) or handlers.get(uri)
        if fn is None:
            continue

        def _make_wrapped(target_fn: Callable[..., Any], target_spec: dict[str, Any], target_uri: str) -> Callable[[dict[str, Any], Any], Any]:
            def _wrapped(args: dict[str, Any], env: Any) -> Any:
                if permission_engine is not None:
                    ctx = resolver(env)
                    dec = permission_engine.evaluate_tellmesh_envelope(
                        ctx,
                        uri=target_uri,
                        payload=args,
                        context={
                            "placement": getattr(bus, "site", "local"),
                            "tenant": getattr(env, "tenant", "default"),
                            "run_id": getattr(env, "correlation_id", None) or getattr(env, "command_id", None),
                            "commissioned_by": getattr(env, "actor", None),
                            "approved": bool(args.get("approved", False)),
                            "approval_receipt": args.get("approval_receipt"),
                            "lease_ref": args.get("lease_ref"),
                            "trusted_node": bool(args.get("trusted_node", False)),
                        },
                        side_effects=target_spec["side_effects"],
                        approval=target_spec["approval"],
                        subject_kind=target_spec["subject_kind"],
                    )
                    if not dec.allowed:
                        raise UriBusAuthError("PERMISSION_DENIED", dec.reason, status_http=403)
                return _invoke_handler(target_fn, args, env)

            return _wrapped

        bus.register_handler(
            uri,
            _make_wrapped(fn, spec, uri),
            allowed_roles=roles_tuple,
            sensitivity=sensitivity,
            placement_mode=spec["placement_mode"],
            store_result_in_vault=store_result_in_vault,
        )
        registered.append(uri)
    return registered


__all__ = [
    "DEFAULT_CODE_SERVICE_SCHEMES",
    "DEFAULT_DEVICE_SCHEMES",
    "URIRUN_BRIDGE_SCHEMA",
    "build_capability_grants_from_urirun",
    "extract_domain_numeric_limits",
    "extract_urirun_contracts",
    "import_urirun_contracts_into_registry",
    "infer_urirun_subject_kind",
    "normalize_urirun_uri",
    "register_urirun_connector_on_bus",
    "urirun_contract_to_grant_spec",
    "urirun_contracts_to_grant_specs",
    "urirun_contracts_to_registry_entries",
]
