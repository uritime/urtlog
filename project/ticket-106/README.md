# Ticket 106: Wire facade task and delegation/permission operations onto UriBus with PLAN->LOG

- **ID**: ticket-106
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-30

## Goal and scope

Wire real task planning/execution and delegation/permission operations on `UrtServiceFacade`
onto `UriBus` (`PLAN -> LOG` with idempotency and ACL enforcement) via a new modular helper
`src/urtlog/uribus_task_bridge.py`:
- Context-safe `active_caller_context(ctx)` + fail-closed `_resolve_caller_ctx(env)`
  (never escalates privileges when no active context matches `env.actor`).
- Register `proc://uribus/delegation/compile`, `proc://uribus/delegation/authorize`,
  `proc://uribus/task/plan`, `proc://uribus/task/execute`, and `proc://uribus/task/status`
  on `facade.uribus`, preserving `proc://uribus/brief/get` as `NO_HANDLER`.
- Wire `register_facade_uribus_handlers(self)` and `active_caller_context(ctx)` into
  `src/urtlog/server.py`, with end-to-end tests in `tests/test_uribus_task_bridge.py`.

## Acceptance criteria

- [x] AC-01: All 5 task & delegation procedures execute via `UriBus` with `PLAN -> LOG` audit records, idempotency replay, and fail-closed principal/role enforcement.
- [x] AC-02: `proc://uribus/brief/get` remains unregistered (`NO_HANDLER`), and new Python files stay `<= 500` lines.
- [x] AC-03: `tests/test_uribus_task_bridge.py`, `tests/test_uribus.py`, `tests/test_uribus_pilot.py`, `tests/test_delegation_runtime.py`, `./project/governance-check.sh`, and `wellman check` pass.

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
