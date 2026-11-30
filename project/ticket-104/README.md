# Ticket 104: Register proc://uribus/brief/get handler to reuse UrtLogStore briefs over UriBus

- **ID**: ticket-104
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-30

## Goal and scope

Add an ACL-gated `proc://uribus/telemetry/reuse-summary` handler and an empty-plans fast
path in `src/urtlog/uribus_pilot.py`, while explicitly preserving the negative security
contract that keeps `proc://uribus/brief/get` unregistered (`NO_HANDLER`):
- Short-circuit `compute_plan_to_log_metrics()` immediately when `plans` is empty to
  skip unnecessary `settled_plan_statuses()` and `kind="log"` scans.
- Add `compute_uribus_reuse_summary()` summarizing ACL-visible `UriBus` share, top sources,
  `shs`/`twinpilot`/`sandbox` coverage, `uribus_idempotency` key count, and `plan_to_log`
  metrics.
- Register `proc://uribus/telemetry/reuse-summary` inside `register_uribus_pilot_handlers()`
  with `allowed_roles=("ops", "admin", "system")` and `store_result_in_vault=False`.
- Add regression tests in `tests/test_uribus_pilot.py`.

## Acceptance criteria

- [x] AC-01: `compute_uribus_reuse_summary()` and `proc://uribus/telemetry/reuse-summary` measure ACL-visible `URTLog`/`UriBus` data reuse while keeping `proc://uribus/brief/get` unregistered.
- [x] AC-02: `compute_plan_to_log_metrics()` short-circuits on empty plans, and `proc://uribus/telemetry/reuse-summary` enforces `ops`/`admin`/`system` roles (`403`) plus `idempotency_key` replay without duplicate events.
- [x] AC-03: `tests/test_uribus_pilot.py`, `tests/test_uribus.py`, `tests/test_uribus_idempotency.py`, `./project/governance-check.sh` (`GOV-PASS`), and `wellman check` pass.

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
| Estimated effort | 51 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
