"""UriBus domain route families (device, app, code) and autonomy profile conformance check."""
from __future__ import annotations

from typing import Any

from .dsl import parse_dsl_line
from .security import AccessContext

URIBUS_AUTONOMY_PROFILE_ID = "wellmanifest.logs/uribus-autonomy-profile/v1"

REQUIRED_ROUTE_FAMILIES: tuple[str, ...] = (
    "system",
    "permissions",
    "delegation",
    "registry",
    "task",
    "decision",
    "eval",
    "telemetry",
    "sandbox",
    "device",
    "app",
    "code",
)

REQUIRED_CORE_ROUTES: tuple[str, ...] = (
    "proc://uribus/system/ping",
    "proc://uribus/permissions/check",
    "proc://uribus/delegation/compile",
    "proc://uribus/delegation/authorize",
    "proc://uribus/task/plan",
    "proc://uribus/task/execute",
    "proc://uribus/task/status",
    "proc://uribus/decision/d1",
    "proc://uribus/eval/record",
    "proc://uribus/eval/circuit-breaker",
    "proc://uribus/telemetry/reuse-summary",
    "proc://uribus/metrics/plan-to-log",
)

FORBIDDEN_BUS_ROUTES: tuple[str, ...] = ("proc://uribus/brief/get",)

DOMAIN_URIBUS_HANDLERS: tuple[str, ...] = (
    "proc://uribus/device/discover",
    "proc://uribus/device/invoke",
    "proc://uribus/app/discover",
    "proc://uribus/app/invoke",
    "proc://uribus/code/discover",
    "proc://uribus/code/invoke",
    "proc://uribus/profile/conformance",
)

# Peripheral schemes the device mesh (heyasa-mesh) registers: LAN hosts, audio sinks and
# sources, GPUs and IPP printers. They are devices, so device discovery and invocation see them.
_DEVICE_PERIPHERAL_SCHEMES: tuple[str, ...] = ("lan", "audio", "gpu", "ipp")
# HeyAsa GUI/VUI/TUI runtime surface schemes (app portal, multiplexer, GUI shell, TwinPilot, terminal mux).
_APP_SURFACE_SCHEMES: tuple[str, ...] = ("heyasa", "willmux", "willgui", "twinpilot", "shellmux")

_DOMAIN_PREFIXES: dict[str, tuple[str, ...]] = {
    "device": ("dev://", "proc://device/", *(f"{s}://" for s in _DEVICE_PERIPHERAL_SCHEMES)),
    "app": ("app://", "proc://app/", *(f"{s}://" for s in _APP_SURFACE_SCHEMES)),
    "code": ("repo://", "proc://code/"),
}

_DOMAIN_BTREE_PREFIXES: dict[str, tuple[str, ...]] = {
    "device": ("op/dev/", "op/proc/device/", "url/dev/",
               *(p for s in _DEVICE_PERIPHERAL_SCHEMES for p in (f"op/{s}/", f"url/{s}/"))),
    "app": ("op/app/", "op/proc/app/", "url/app/",
            *(p for s in _APP_SURFACE_SCHEMES for p in (f"op/{s}/", f"url/{s}/"))),
    "code": ("op/repo/", "op/proc/code/", "url/repo/"),
}

_SAFE_DISCOVER_KEYS: tuple[str, ...] = (
    "kind",
    "system",
    "effect",
    "only_available",
    "only_canonical",
    "query",
    "text",
    "limit",
)


def evaluate_uribus_autonomy_conformance(bus: Any) -> dict[str, Any]:
    """Evaluate live UriBus handlers against wellmanifest.logs/uribus-autonomy-profile/v1."""
    handlers = sorted(str(h) for h in bus.status().get("handlers", ()))
    families = {
        h.removeprefix("proc://uribus/").split("/", 1)[0]
        for h in handlers
        if h.startswith("proc://uribus/")
    }
    handler_set = set(handlers)
    missing_families = [f for f in REQUIRED_ROUTE_FAMILIES if f not in families]
    missing_core_routes = [r for r in REQUIRED_CORE_ROUTES if r not in handler_set]
    forbidden_present = [r for r in FORBIDDEN_BUS_ROUTES if r in handler_set]
    return {
        "schema": "uritime.uribus.autonomy-conformance/v1",
        "profile": URIBUS_AUTONOMY_PROFILE_ID,
        "compliant": not (missing_families or missing_core_routes or forbidden_present),
        "handler_count": len(handlers),
        "families_present": sorted(families),
        "missing_families": missing_families,
        "missing_core_routes": missing_core_routes,
        "forbidden_routes_present": forbidden_present,
    }


def _resolve_domain_btree_prefixes(domain: str, raw_prefix: Any) -> tuple[str, ...]:
    uri_prefixes = _DOMAIN_PREFIXES[domain]
    btree_prefixes = _DOMAIN_BTREE_PREFIXES[domain]
    if raw_prefix is None or not str(raw_prefix).strip():
        return btree_prefixes
    text = str(raw_prefix).strip()
    if text.startswith(("op/", "url/")):
        if any(text.startswith(p) or p.startswith(text) for p in btree_prefixes):
            return (text,)
        raise ValueError(f"{domain} discover prefix {text!r} does not match {btree_prefixes}")
    if not text.startswith(uri_prefixes):
        raise ValueError(f"{domain} discover requires prefix in {uri_prefixes}, got {text!r}")
    scheme, _, rest = text.partition("://")
    cleaned = rest.strip("/")
    trailing = "/" if text.endswith("/") or not cleaned else ""
    if scheme == "proc":
        return (f"op/proc/{cleaned}{trailing}",)
    sub = f"/{cleaned}" if cleaned else ""
    return (f"op/{scheme}{sub}{trailing}", f"url/{scheme}{sub}{trailing}")


def _domain_discover(facade: Any, ctx: AccessContext, domain: str, args: dict[str, Any]) -> dict[str, Any]:
    prefixes = _resolve_domain_btree_prefixes(domain, args.get("prefix"))
    base_params = {k: args[k] for k in _SAFE_DISCOVER_KEYS if k in args}
    limit = max(1, min(128, int(base_params.get("limit", 32))))
    uri_prefixes = _DOMAIN_PREFIXES[domain]
    seen: dict[str, dict[str, Any]] = {}
    for btree_prefix in prefixes:
        res = facade.registry_search(ctx, {**base_params, "prefix": btree_prefix, "limit": limit})
        for item in res.get("items", ()):
            addr = str(item.get("address") or "")
            if not addr.startswith(uri_prefixes):
                continue
            eid = str(item.get("entry_id") or addr)
            seen.setdefault(eid, item)
    items = sorted(seen.values(), key=lambda x: (str(x.get("kind", "")), str(x.get("path_key", ""))))[:limit]
    return {
        "schema": "uritime.uribus.domain-discover/v1",
        "domain": domain,
        "count": len(items),
        "items": items,
    }


def _domain_invoke(facade: Any, ctx: AccessContext, domain: str, args: dict[str, Any]) -> dict[str, Any]:
    uri_prefixes = _DOMAIN_PREFIXES[domain]
    operation_ref = str(
        args.get("operation_ref") or args.get("operation_id") or args.get("uri") or ""
    ).strip()
    if not operation_ref.startswith(uri_prefixes):
        raise ValueError(f"{domain} invoke requires operation_ref prefixed with {uri_prefixes}")
    auth_params: dict[str, Any] = {
        "task_id": args.get("task_id"),
        "registry_digest": args.get("registry_digest"),
        "operation_ref": operation_ref,
    }
    if args.get("registry_urn"):
        auth_params["registry_urn"] = args["registry_urn"]
    if "arguments" in args:
        auth_params["arguments"] = args["arguments"]
    for key in ("approval_receipt", "receipt", "grant"):
        if key in args:
            auth_params[key] = args[key]
    if bool(args.get("execute", False)) and any(k in args for k in ("approval_receipt", "receipt", "grant")):
        auth_params["consume"] = False
    authorization = facade.authorize_task_call(ctx, auth_params)
    planned = None
    executed = None
    dsl = str(args.get("dsl") or "").strip()
    if dsl:
        parsed_rec = parse_dsl_line(
            dsl,
            source="mcp",
            actor=ctx.principal,
            owner_principal=ctx.principal,
            commissioned_by=ctx.principal,
        )
        if parsed_rec.uri.raw != operation_ref:
            raise PermissionError(
                f"dsl URI '{parsed_rec.uri.raw}' does not match authorized operation_ref '{operation_ref}'"
            )
        planned = facade.task_plan(ctx, {"dsl": dsl})
        if bool(args.get("execute", False)):
            exec_params = {
                k: args[k]
                for k in ("now", "repository", "max_steps", "plan_hash", "approval_receipt", "receipt", "grant")
                if k in args
            }
            exec_params["plan_event_id"] = planned["event_id"]
            exec_params["uri"] = operation_ref
            executed = facade.task_execute(ctx, exec_params)
    return {
        "schema": "uritime.uribus.domain-invoke/v1",
        "domain": domain,
        "operation_ref": operation_ref,
        "authorization": authorization,
        "planned": planned,
        "executed": executed,
    }


def register_domain_uribus_handlers(facade: Any, ctx_resolver: Any) -> None:
    """Register device, app, code, and profile conformance handlers onto UriBus."""
    bus = facade.uribus
    discover_roles = ("ops", "admin", "system", "assistant", "node")
    invoke_roles = ("ops", "admin", "system")
    for domain in ("device", "app", "code"):
        bus.register_handler(
            f"proc://uribus/{domain}/discover",
            lambda a, e, d=domain: _domain_discover(facade, ctx_resolver(e), d, dict(a)),
            allowed_roles=discover_roles,
            sensitivity="internal",
            store_result_in_vault=False,
        )
        bus.register_handler(
            f"proc://uribus/{domain}/invoke",
            lambda a, e, d=domain: _domain_invoke(facade, ctx_resolver(e), d, dict(a)),
            allowed_roles=invoke_roles,
            sensitivity="internal",
            store_result_in_vault=False,
        )
    bus.register_handler(
        "proc://uribus/profile/conformance",
        lambda _a, _e: evaluate_uribus_autonomy_conformance(bus),
        allowed_roles=("ops", "admin", "system", "assistant"),
        sensitivity="internal",
        store_result_in_vault=False,
    )
