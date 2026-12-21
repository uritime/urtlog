# Ticket 313: Define distinct UriBus plan acknowledgement and explicit execution policy

- **ID**: ticket-313
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-21
- **Issue**: uritime/urtlog#281

## Goal and scope

Define a closed, separately versioned `uritime.uribus.plan-ack/v1` acknowledgement for persisted `plan_only=true` UriBus plans and enforce an explicit execution policy so staged plans are never auto-executed by bulk recovery (`recover_unsettled_plans(reexecute=True)`).

Changed files:
- `src/urtlog/uribus_plan_ack.py`: added `PLAN_ACK_MEDIA_TYPE` (`application/vnd.wellmanifest.uribus.plan-ack.v1+json`), `PLAN_ACK_SCHEMA` (`uritime.uribus.plan-ack/v1`), `wants_plan_ack`, `require_plan_ack_request`, `plan_ack`, and `normalize_legacy_plan_response`.
- `src/urtlog/uribus.py`: added `requires_explicit_execution` policy flag on `UriBus.call` / `_dispatch_call`, persisted `metadata.requires_explicit_execution`, policy-mismatch conflict guard (`EXPLICIT_EXECUTION_POLICY_MISMATCH`), and bulk-recovery exclusion in `recover_unsettled_plans`.
- `src/urtlog/server.py`: added `POST /v1/uribus/plans` and opt-in `Accept` negotiation on `POST /v1/uribus/call` returning HTTP 202 with `Cache-Control: no-store` and `Vary: Accept`.
- `src/urtlog/uribus_pilot.py`: added `awaiting_explicit_execution`, `explicit_execution_in_flight`, and `explicit_execution_unknown` supervision counters in `compute_plan_to_log_metrics`.
- `tests/test_uribus_plan_ack_http.py` and `tests/test_uribus_explicit_execution.py`: HTTP negotiation, legacy normalization, conflict guards, explicit execution promotion, recovery skip, and supervision metrics tests.

## Acceptance criteria

- [x] AC-01: Return closed `uritime.uribus.plan-ack/v1` (`grants_authority: false`) on `POST /v1/uribus/plans` and negotiated `Accept` on `POST /v1/uribus/call`, preserving operation URI, tenant, command ID, plan event ID, node, and replay flag while leaving `uritime.uribus/v1` terminal receipts intact.
- [x] AC-02: Preserve pending-plan replay (`replayed: true`), reject already-settled keys with HTTP 409 `PLAN_ALREADY_SETTLED`, and normalize legacy `uritime.uribus/v1` planned payloads via `normalize_legacy_plan_response`.
- [x] AC-03: Exclude `requires_explicit_execution` plans from `recover_unsettled_plans(reexecute=True)` and report `awaiting_explicit_execution` / `explicit_execution_in_flight` in `compute_plan_to_log_metrics`.
- [x] AC-04: Verified focused suite (`32 passed`), full test suite (`963 passed, 2 skipped`), `./project/governance-check.sh --no-cache --actor ci` (`GOV-PASS`), and `wellman check` (`0 error(s)`).

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 60/100 |
| Complexity | L |
| Estimated effort | 63 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
