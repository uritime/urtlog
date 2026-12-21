# Ticket 314: Bind receipt-authorized task execution to one plan event

- **ID**: ticket-314
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-21
- **Issue**: uritime/urtlog#282

## Goal and scope

Bind granted task execution (`task_execute` and `proc://uribus/task/execute-exact`) strictly to a single persisted `plan_event_id`, canonical `execution_binding` payload digest, single-use TellMesh approval receipt consumption, and atomic `claim_once` execution-start reservation across facades sharing a store.

Changed files:
- `src/urtlog/executor.py`: added `plan_event_id` selector, `before_execute` pre-effect callback, `claim_once` deterministic start-log reservation (`approval_plan_execution_already_claimed`), and exclusion of `requires_explicit_execution` plans.
- `src/urtlog/server.py`: added `_plan_execution_binding` on `task_plan` responses, hardened `task_execute` and `_find_registered_plan_receipt` to require exact single-use payload-bound grants (`approval_receipt_plan_required`, `task_plan_scope_mismatch`, `task_plan_uses_uribus_execution`, `approval_receipt_exact_binding_required`), and mapped `PermissionError` on `POST /v1/plans/run-due` via `_post_plans_run_due` to HTTP `403`.
- `src/urtlog/uribus_task_bridge.py`: registered `proc://uribus/task/execute-exact` delegating to `task_execute(..., require_approval=True)` with bounded arguments.
- `tests/test_uribus_tellmesh_execution.py` and `tests/test_uribus_domain_routes.py`: added exact-plan binding, negative mismatch/legacy-grant/replay, cross-facade claim-once concurrency, and conformance count coverage.

## Acceptance criteria

- [x] AC-01: Treat `plan_event_id` as an exact execution selector before work starts and bind single-use grants to plan identity, tenant, principal, URI, immutable inputs, and `execution_binding` digest.
- [x] AC-02: Enforce mismatch, missing/redacted/stale/already-settled plan checks and cross-facade `claim_once` reservation before effects run, leaving sibling plans untouched.
- [x] AC-03: Expose `proc://uribus/task/execute-exact` requiring approval without bulk fallback and reject `requires_explicit_execution` plans in bulk execution.
- [x] AC-04: Verified focused suite (`43 passed`), full test suite (`965 passed, 2 skipped`), `./project/governance-check.sh --no-cache --actor ci` (`GOV-PASS`), and `wellman check` (`0 error(s)`).

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 56/100 |
| Complexity | M |
| Estimated effort | 60 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
