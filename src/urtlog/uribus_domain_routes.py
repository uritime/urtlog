"""UriBus domain route families (device, app, code) and autonomy profile conformance check."""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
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

# Mirror of `routeFamilies.canonicalCoreRoutes` in
# wellmanifest/logs/contracts/uribus-autonomy.profile.v1.json (18 routes, profile order).
# The profile stays the SSOT; this runtime keeps a literal mirror because it must not import
# a sibling repository at runtime. Keep the mirror complete: an earlier 12-route subset let
# `compliant: true` survive the loss of registry/search, registry/poa,
# delegation/approval/{register,revoke}, eval/scorecard and sandbox/last-check.
REQUIRED_CORE_ROUTES: tuple[str, ...] = (
    "proc://uribus/system/ping",
    "proc://uribus/permissions/check",
    "proc://uribus/delegation/compile",
    "proc://uribus/delegation/authorize",
    "proc://uribus/delegation/approval/register",
    "proc://uribus/delegation/approval/revoke",
    "proc://uribus/registry/search",
    "proc://uribus/registry/poa",
    "proc://uribus/task/plan",
    "proc://uribus/task/execute",
    "proc://uribus/task/status",
    "proc://uribus/decision/d1",
    "proc://uribus/eval/record",
    "proc://uribus/eval/circuit-breaker",
    "proc://uribus/eval/scorecard",
    "proc://uribus/telemetry/reuse-summary",
    "proc://uribus/metrics/plan-to-log",
    "proc://uribus/sandbox/last-check",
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
_PROC_SEGMENT = r"[a-z0-9][a-z0-9_-]{0,39}(?:\.[a-z0-9_-]{1,39}){0,5}"
_PROC_DEVICE_URI_RE = re.compile(
    rf"\Aproc://device/([A-Za-z0-9_-]{{1,64}})/({_PROC_SEGMENT})/({_PROC_SEGMENT})/v[1-9][0-9]?\Z"
)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def proc_device_call_plan(
    uri: str,
    arguments: Mapping[str, Any] | None = None,
) -> tuple[str, dict[str, Any], str]:
    """Return `(device_id, tellmesh_payload, tellmesh_proc_plan_hash)` for `proc://device/<id>/...`."""
    match = _PROC_DEVICE_URI_RE.fullmatch(str(uri or "").strip())
    if match is None:
        raise ValueError(f"Expected proc://device/<device>/<group>/<action>/vN URI, got {uri!r}")
    device_id = match.group(1)
    clean_args = dict(arguments or {})
    payload = {"device": device_id, "uri": match.group(0), "arguments": clean_args}
    plan_obj = {"schema": "tellmesh.proc-plan/v1", **payload}
    plan_hash = hashlib.sha256(
        json.dumps(plan_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return device_id, payload, plan_hash


def _extract_grant_token(raw_receipt: Any) -> str:
    if isinstance(raw_receipt, str) and raw_receipt.strip():
        return raw_receipt.strip()
    if isinstance(raw_receipt, Mapping):
        for key in ("token", "approval_receipt", "grant"):
            candidate = raw_receipt.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return candidate.strip()
    return ""


def verify_proc_device_receipt(
    verifier: Any,
    raw_receipt: Any,
    *,
    principal: str,
    uri: str,
    effect: str,
    arguments: Mapping[str, Any] | None = None,
    tenant: str | None = None,
    subject_kind: str | None = None,
    grant_id: str | None = None,
    plan_hash: str | None = None,
    consume: bool = False,
) -> Any:
    """Verify (and optionally consume) a receipt, supporting `tellmesh-permissions` `proc://device/` payloads."""
    clean_args = dict(arguments) if arguments is not None else None
    kw: dict[str, Any] = {"principal": principal, "uri": uri, "effect": effect, "payload": clean_args}
    if tenant is not None:
        kw["tenant"] = tenant
    if subject_kind is not None:
        kw["subject_kind"] = subject_kind
    if grant_id is not None:
        kw["grant_id"] = grant_id
    if plan_hash is not None:
        kw["plan_hash"] = plan_hash
    fn = verifier.verify_and_consume_for_request if consume else verifier.verify_for_request
    if not consume:
        kw["consume"] = False
    res = fn(raw_receipt, **kw)
    if (
        not res.valid
        and res.reason_code == "approval_receipt_payload_mismatch"
        and res.receipt is not None
        and res.receipt.issuer == "tellmesh-permissions"
        and uri.startswith("proc://device/")
        and clean_args is not None
    ):
        try:
            _, tm_payload, tm_plan_hash = proc_device_call_plan(uri, clean_args)
        except ValueError:
            return res
        res = fn(
            raw_receipt,
            **{
                **kw,
                "payload": tm_payload,
                "plan_hash": plan_hash if plan_hash is not None else tm_plan_hash,
            },
        )
    return res


def evaluate_uribus_autonomy_conformance(bus: Any) -> dict[str, Any]:
    """Evaluate live UriBus handlers against wellmanifest.logs/uribus-autonomy-profile/v1.

    Every profile route is checked, not the subset owned by one registration module:
    ``REQUIRED_CORE_ROUTES`` mirrors all 18 ``canonicalCoreRoutes`` and the report states
    how many were checked. Presence is exact-registration based, so a route served only by a
    broad pattern is reported missing rather than credited.

    Handler shadowing is evaluated with the dispatcher's own predicate
    (``_match_handler`` returns the first matching pattern and ``status()`` keeps repeated
    patterns), so a canonical route reachable through more than one registered pattern is
    reported as ambiguous instead of resolving silently by registration order.
    """
    from .uribus import uri_matches  # sibling module, imported lazily to keep module import order free

    handlers = sorted(str(h) for h in bus.status().get("handlers", ()))
    families = {
        h.removeprefix("proc://uribus/").split("/", 1)[0]
        for h in handlers
        if h.startswith("proc://uribus/")
    }
    handler_set = set(handlers)
    matching = {route: [p for p in handlers if uri_matches(route, (p,))] for route in REQUIRED_CORE_ROUTES}
    missing_families = [f for f in REQUIRED_ROUTE_FAMILIES if f not in families]
    missing_core_routes = [r for r in REQUIRED_CORE_ROUTES if r not in handler_set]
    forbidden_present = [r for r in FORBIDDEN_BUS_ROUTES if r in handler_set]
    shadowed_routes = {route: patterns for route, patterns in matching.items() if len(patterns) > 1}
    return {
        "schema": "uritime.uribus.autonomy-conformance/v1",
        "profile": URIBUS_AUTONOMY_PROFILE_ID,
        "compliant": not (missing_families or missing_core_routes or forbidden_present or shadowed_routes),
        "handler_count": len(handlers),
        "routes_checked": len(REQUIRED_CORE_ROUTES),
        "families_present": sorted(families),
        "missing_families": missing_families,
        "missing_core_routes": missing_core_routes,
        "forbidden_routes_present": forbidden_present,
        "shadowed_routes": shadowed_routes,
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


def _round_robin_merge(buckets: list[list[dict[str, Any]]], limit: int) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    idx = 0
    while len(selected) < limit:
        progressed = False
        for bucket in buckets:
            if idx < len(bucket):
                selected.append(bucket[idx])
                progressed = True
                if len(selected) >= limit:
                    break
        if not progressed:
            break
        idx += 1
    return selected


def _domain_discover(facade: Any, ctx: AccessContext, domain: str, args: dict[str, Any]) -> dict[str, Any]:
    prefixes = _resolve_domain_btree_prefixes(domain, args.get("prefix"))
    base_params = {k: args[k] for k in _SAFE_DISCOVER_KEYS if k in args}
    limit = max(1, min(128, int(base_params.get("limit", 32))))
    uri_prefixes = _DOMAIN_PREFIXES[domain]
    seen: dict[str, dict[str, Any]] = {}
    buckets: list[list[dict[str, Any]]] = []
    for btree_prefix in prefixes:
        res = facade.registry_search(ctx, {**base_params, "prefix": btree_prefix, "limit": limit})
        bucket: list[dict[str, Any]] = []
        for item in res.get("items", ()):
            addr = str(item.get("address") or "")
            if not addr.startswith(uri_prefixes):
                continue
            eid = str(item.get("entry_id") or addr)
            if eid not in seen:
                seen[eid] = item
                bucket.append(item)
        if bucket:
            buckets.append(bucket)
    selected = list(seen.values()) if len(seen) <= limit else _round_robin_merge(buckets, limit)
    items = sorted(selected, key=lambda x: (str(x.get("kind", "")), str(x.get("path_key", ""))))
    return {
        "schema": "uritime.uribus.domain-discover/v1",
        "domain": domain,
        "count": len(items),
        "items": items,
    }


def _enqueue_device_proc_call(
    facade: Any,
    ctx: AccessContext,
    canonical_uri: str,
    authorization: Mapping[str, Any],
    args: Mapping[str, Any],
) -> dict[str, Any]:
    validated_args = dict(authorization.get("arguments") or args.get("arguments") or {})
    device_id, _, derived_plan_hash = proc_device_call_plan(canonical_uri, validated_args)
    explicit_hash = str(args.get("plan_hash") or "").strip().lower()
    if explicit_hash and (not _HEX64_RE.fullmatch(explicit_hash) or explicit_hash != derived_plan_hash):
        raise PermissionError("proc_call_plan_hash_mismatch")

    cache_key = (str(args.get("task_id") or "").strip(), str(args.get("registry_digest") or "").strip().lower())
    raw_receipt = (
        args.get("approval_receipt")
        or args.get("receipt")
        or args.get("grant")
        or (getattr(facade, "_task_receipts", {}) or {}).get(cache_key)
    )
    grant_token = _extract_grant_token(raw_receipt)
    if not grant_token:
        raise PermissionError("approval_receipt_required: signed approval grant is required for proc://device/ execution")

    tenant = str(args.get("tenant") or "default").strip() or "default"
    op_effect = str(authorization.get("effect") or "mutating").strip().lower() or "mutating"
    verifier = getattr(facade, "receipt_verifier", None)
    if verifier is not None:
        ver = verify_proc_device_receipt(
            verifier,
            raw_receipt,
            principal=ctx.principal,
            uri=canonical_uri,
            effect=op_effect,
            arguments=validated_args,
            tenant=tenant,
            plan_hash=derived_plan_hash,
            consume=True,
        )
        if not ver.valid:
            raise PermissionError(f"{ver.reason_code}: {ver.reason}")

    enqueue_args: dict[str, Any] = {
        "device": device_id,
        "command": {
            "type": "proc_call",
            "uri": canonical_uri,
            "arguments": validated_args,
            "plan_hash": derived_plan_hash,
            "grant": grant_token,
        },
    }
    for opt in ("lane", "ttl_s", "idempotency_key"):
        if args.get(opt) is not None:
            enqueue_args[opt] = args[opt]
    enqueue_reply = facade.uribus.call(
        "proc://uribus/device/queue/enqueue",
        enqueue_args,
        actor=ctx.principal,
        roles=ctx.roles,
        tenant=tenant,
    )
    queue_res = enqueue_reply.get("result") if isinstance(enqueue_reply, Mapping) else enqueue_reply
    return {
        "schema": "uritime.uribus.device-queue/v1",
        "enqueued": True,
        "device": device_id,
        "uri": canonical_uri,
        "plan_hash": derived_plan_hash,
        "command_id": queue_res.get("id") if isinstance(queue_res, Mapping) else None,
        "status": queue_res.get("status") if isinstance(queue_res, Mapping) else None,
        "queue_result": dict(queue_res) if isinstance(queue_res, Mapping) else queue_res,
        "uribus_log_event_id": enqueue_reply.get("log_event_id") if isinstance(enqueue_reply, Mapping) else None,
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
    dsl = str(args.get("dsl") or "").strip()
    execute_requested = bool(args.get("execute", False))
    if execute_requested and (dsl or (domain == "device" and operation_ref.startswith("proc://device/"))):
        auth_params["consume"] = False
    authorization = facade.authorize_task_call(ctx, auth_params)
    canonical_uri = str(authorization.get("uri") or operation_ref)
    planned = None
    executed = None
    if dsl:
        parsed_rec = parse_dsl_line(
            dsl,
            source="mcp",
            actor=ctx.principal,
            owner_principal=ctx.principal,
            commissioned_by=ctx.principal,
        )
        if parsed_rec.uri.raw != canonical_uri:
            raise PermissionError(
                f"dsl URI '{parsed_rec.uri.raw}' does not match authorized operation_ref '{canonical_uri}'"
            )
        planned = facade.task_plan(ctx, {"dsl": dsl})
        if execute_requested:
            exec_params = {
                k: args[k]
                for k in ("now", "repository", "max_steps", "plan_hash", "approval_receipt", "receipt", "grant")
                if k in args
            }
            exec_params["plan_event_id"] = planned["event_id"]
            exec_params["uri"] = canonical_uri
            executed = facade.task_execute(ctx, exec_params)
    elif execute_requested and domain == "device" and canonical_uri.startswith("proc://device/"):
        executed = _enqueue_device_proc_call(facade, ctx, canonical_uri, authorization, args)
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
