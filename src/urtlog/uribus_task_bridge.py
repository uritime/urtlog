"""Bridge UrtServiceFacade permissions, registry, tasks, decisions, and evals onto UriBus."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Iterator

from .security import AccessContext
from .contracts import CONTRACT_URIBUS_HANDLERS, register_contract_handlers
from .service_permissions import register_service_permission_handler
from .uribus_domain_routes import register_domain_uribus_handlers
from .uribus_device_queue import register_device_queue_handlers
from .uribus_autonomy_diagnostics import register_autonomy_diagnostics_handlers
from .uribus_autonomy_status import register_autonomy_status_handlers
from .uribus_delivery import register_delivery_handlers
from .uribus_vocabulary import register_vocabulary_handlers
from .uribus_fleet_observability import register_fleet_observability_handlers
from .uribus_observability import register_observability_handlers
from .uribus_ticket_preprocess import register_scope_preprocessing_handlers

_ACTIVE_URIBUS_CALLER: ContextVar[AccessContext | None] = ContextVar("urtlog_uribus_caller", default=None)

FACADE_URIBUS_HANDLERS: tuple[str, ...] = (
    "proc://uribus/permissions/check",
    "proc://uribus/delegation/compile",
    "proc://uribus/delegation/authorize",
    "proc://uribus/delegation/approval/register",
    "proc://uribus/delegation/approval/revoke",
    "proc://uribus/registry/search",
    "proc://uribus/registry/poa",
    "proc://uribus/task/plan",
    "proc://uribus/task/execute",
    "proc://uribus/task/execute-exact",
    "proc://uribus/task/status",
    "proc://uribus/decision/d1",
    "proc://uribus/eval/record",
    "proc://uribus/eval/circuit-breaker",
    "proc://uribus/eval/scorecard",
)


@contextmanager
def active_caller_context(ctx: AccessContext) -> Iterator[None]:
    """Bind the authenticated facade caller AccessContext for nested UriBus handler dispatch."""
    token = _ACTIVE_URIBUS_CALLER.set(ctx)
    try:
        yield
    finally:
        _ACTIVE_URIBUS_CALLER.reset(token)


def _resolve_caller_ctx(env: Any) -> AccessContext:
    """Return the active caller context only if its principal matches `env.actor`; never escalate."""
    actor = str(getattr(env, "actor", "") or "system")
    current = _ACTIVE_URIBUS_CALLER.get()
    if current is not None and current.principal == actor:
        return current
    return AccessContext(principal=actor, roles=frozenset(), groups=frozenset(), max_sensitivity="internal")


def _dispatch_uribus_decide_d1(facade: Any, ctx: AccessContext, params: dict[str, Any]) -> dict[str, Any]:
    """Dispatch `proc://uribus/decision/d1` for either goal ranking or bounded choice payloads."""
    if "questions" in params and not str(params.get("goal") or "").strip():
        from .decision import UrtDecisionAdvisor

        advisor = UrtDecisionAdvisor(
            facade.store,
            facade.registry,
            catalog=facade.catalog,
            allowed_effects=facade.advisory_effects,
            include_mutating_proposals=facade.include_mutating_proposals,
            model=str(params.get("model") or facade.decision_model),
            transport=str(params.get("transport") or facade.decision_transport),
            base_url=params.get("base_url") or facade.decision_url,
        )
        return advisor.decide_choice_questions(ctx, params)
    return facade.decide_d1(ctx, params)


def _dispatch_poa_registry(facade: Any, args: dict[str, Any], envelope: Any) -> dict[str, Any]:
    view = args.get("view", "poa")
    if view == "apifit" and envelope.idempotency_key:
        raise ValueError("ApiFit discovery requires a fresh read without an idempotency key")
    return facade.poa_registry(_resolve_caller_ctx(envelope), limit=int(args.get("limit", 64)), view=view)


def _execute_exact_task(facade: Any, arguments: dict[str, Any], envelope: Any) -> dict[str, Any]:
    permitted = {"plan_event_id", "plan_hash", "uri"}
    if set(arguments) - permitted:
        raise ValueError("invalid exact task execution arguments")
    return facade.task_execute(
        _resolve_caller_ctx(envelope), {**arguments, "tenant": envelope.tenant}, require_approval=True,
    )


def register_facade_uribus_handlers(facade: Any) -> None:
    """Expose unified service/device/app/code operations on UriBus with PLAN->LOG auditing."""
    bus = facade.uribus
    register_service_permission_handler(
        bus,
        facade.permission_engine,
        uri="proc://uribus/permissions/check",
        allowed_roles=("ops", "admin", "system", "assistant", "node"),
        ctx_resolver=_resolve_caller_ctx,
    )
    ops_roles = ("ops", "admin", "system")
    read_roles = ("ops", "admin", "system", "assistant")
    discover_roles = ("ops", "admin", "system", "assistant", "node")
    specs: tuple[tuple[str, tuple[str, ...], Any], ...] = (
        ("proc://uribus/delegation/compile", ops_roles, lambda a, e: facade.compile_task_registry(_resolve_caller_ctx(e), dict(a))),
        ("proc://uribus/delegation/authorize", read_roles, lambda a, e: facade.authorize_task_call(_resolve_caller_ctx(e), dict(a))),
        ("proc://uribus/delegation/approval/register", ops_roles, lambda a, e: facade.register_approval_receipt(_resolve_caller_ctx(e), dict(a))),
        ("proc://uribus/delegation/approval/revoke", ops_roles, lambda a, e: facade.revoke_approval_receipt(_resolve_caller_ctx(e), dict(a))),
        ("proc://uribus/registry/search", discover_roles, lambda a, e: facade.registry_search(_resolve_caller_ctx(e), dict(a))),
        ("proc://uribus/registry/poa", discover_roles, lambda a, e: _dispatch_poa_registry(facade, a, e)),
        ("proc://uribus/task/plan", read_roles, lambda a, e: facade.task_plan(_resolve_caller_ctx(e), dict(a))),
        ("proc://uribus/task/execute", ops_roles, lambda a, e: facade.task_execute(_resolve_caller_ctx(e), dict(a))),
        ("proc://uribus/task/execute-exact", ops_roles, lambda a, e: _execute_exact_task(facade, a, e)),
        ("proc://uribus/task/status", read_roles, lambda a, e: facade.task_status(_resolve_caller_ctx(e), dict(a))),
        ("proc://uribus/decision/d1", read_roles, lambda a, e: _dispatch_uribus_decide_d1(facade, _resolve_caller_ctx(e), dict(a))),
        ("proc://uribus/eval/record", ("ops", "admin", "system", "node"), lambda a, e: facade.eval_record(_resolve_caller_ctx(e), dict(a))),
        ("proc://uribus/eval/circuit-breaker", discover_roles, lambda a, e: facade.eval_circuit_breaker(_resolve_caller_ctx(e), dict(a))),
        ("proc://uribus/eval/scorecard", read_roles, lambda a, e: facade.eval_scorecard(_resolve_caller_ctx(e), dict(a))),
    )
    for uri, roles, handler in specs:
        bus.register_handler(uri, handler, allowed_roles=roles, sensitivity="internal", store_result_in_vault=False)
    register_domain_uribus_handlers(facade, _resolve_caller_ctx)
    register_device_queue_handlers(facade, _resolve_caller_ctx)
    register_observability_handlers(facade, _resolve_caller_ctx)
    register_autonomy_status_handlers(facade)
    register_autonomy_diagnostics_handlers(facade)
    register_delivery_handlers(facade)
    register_vocabulary_handlers(facade)
    register_fleet_observability_handlers(facade)
    register_contract_handlers(facade, _resolve_caller_ctx)
    register_scope_preprocessing_handlers(facade, _resolve_caller_ctx)
