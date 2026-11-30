# Ticket 106: Wire facade task and delegation/permission operations onto UriBus with PLAN->LOG

- **ID**: ticket-106
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-30

## Goal and scope

Unify all 14 `UrtServiceFacade` control-plane operations (permissions, approvals,
service/device/app/code discovery, task planning/execution, D1 decisions, and
closed-loop evaluations/circuit-breaker) onto `UriBus` (`PLAN -> LOG` with idempotency
and ACL enforcement) via `src/urtlog/uribus_task_bridge.py`:
- Context-safe `active_caller_context(ctx)` + fail-closed `_resolve_caller_ctx(env)`
  (never escalates privileges when no active context matches `env.actor`).
- Register all 14 unified `FACADE_URIBUS_HANDLERS` (`permissions/check`,
  `delegation/compile`, `delegation/authorize`, `delegation/approval/register`,
  `delegation/approval/revoke`, `registry/search`, `registry/poa`, `task/plan`,
  `task/execute`, `task/status`, `decision/d1`, `eval/record`, `eval/circuit-breaker`,
  `eval/scorecard`) on `facade.uribus`, preserving `proc://uribus/brief/get` as `NO_HANDLER`.
- Wire `register_facade_uribus_handlers(self)` and `active_caller_context(ctx)` into
  `src/urtlog/server.py`, with end-to-end tests in `tests/test_uribus_task_bridge.py`.

## Acceptance criteria

- [x] AC-01: All 14 unified control-plane routes (`permissions`, `delegation`, `registry`, `task`, `decision`, `eval`) run via `UriBus` with `PLAN -> LOG` audit records, idempotency replay, and fail-closed principal/role enforcement.
- [x] AC-02: `proc://uribus/brief/get` remains unregistered (`NO_HANDLER`), `src/urtlog/uribus_task_bridge.py` (`<= 165`L) and `tests/test_uribus_task_bridge.py` (`<= 290`L) stay strictly under 500 lines.
- [x] AC-03: `tests/test_uribus_task_bridge.py`, `tests/test_uribus.py`, `tests/test_uribus_pilot.py`, `tests/test_delegation_runtime.py`, `tests/test_delegation_end_to_end.py`, `tests/test_service_permissions.py`, `tests/test_evaluation.py`, `./project/governance-check.sh`, and `wellman check` pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 52/100 |
| Complexity | M |
| Estimated effort | 54 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
