"""Bridge UrtServiceFacade task planning/execution and delegation/permission checks onto UriBus."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Iterator

from .security import AccessContext

_ACTIVE_URIBUS_CALLER: ContextVar[AccessContext | None] = ContextVar("urtlog_uribus_caller", default=None)

FACADE_URIBUS_HANDLERS: tuple[str, ...] = (
    "proc://uribus/delegation/compile",
    "proc://uribus/delegation/authorize",
    "proc://uribus/task/plan",
    "proc://uribus/task/execute",
    "proc://uribus/task/status",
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


def register_facade_uribus_handlers(facade: Any) -> None:
    """Expose facade task and delegation/permission operations over UriBus with PLAN->LOG auditing."""
    bus = facade.uribus
    bus.register_handler(
        "proc://uribus/delegation/compile",
        lambda args, env: facade.compile_task_registry(_resolve_caller_ctx(env), dict(args)),
        allowed_roles=("ops", "admin", "system"),
        sensitivity="internal",
        store_result_in_vault=False,
    )
    bus.register_handler(
        "proc://uribus/delegation/authorize",
        lambda args, env: facade.authorize_task_call(_resolve_caller_ctx(env), dict(args)),
        allowed_roles=("ops", "admin", "system", "assistant"),
        sensitivity="internal",
        store_result_in_vault=False,
    )
    bus.register_handler(
        "proc://uribus/task/plan",
        lambda args, env: facade.task_plan(_resolve_caller_ctx(env), dict(args)),
        allowed_roles=("ops", "admin", "system", "assistant"),
        sensitivity="internal",
        store_result_in_vault=False,
    )
    bus.register_handler(
        "proc://uribus/task/execute",
        lambda args, env: facade.task_execute(_resolve_caller_ctx(env), dict(args)),
        allowed_roles=("ops", "admin", "system"),
        sensitivity="internal",
        store_result_in_vault=False,
    )
    bus.register_handler(
        "proc://uribus/task/status",
        lambda args, env: facade.task_status(_resolve_caller_ctx(env), dict(args)),
        allowed_roles=("ops", "admin", "system", "assistant"),
        sensitivity="internal",
        store_result_in_vault=False,
    )
