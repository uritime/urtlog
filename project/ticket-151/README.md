# Ticket 151: Prevent peripheral starvation in device discover and bridge proc device invoke to queue

- **ID**: ticket-151
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-03

## Goal and scope

`SESSION_EXECUTION_AUTHORIZATION`: prevent peripheral scheme entries (`lan://`, `audio://`, `gpu://`, `ipp://`) from starving TellMesh `proc://device/...` operations under default `proc://uribus/device/discover` limits in `src/urtlog/uribus_domain_routes.py`, align `authorize_task_call` (`src/urtlog/server.py`), `ServicePermissionEngine` (`src/urtlog/service_permissions.py`), `compile_task_mcp_registry` / `_narrow_input_schema` (`src/urtlog/delegation.py`), and `proc://uribus/device/invoke` with `tellmesh-permissions` `proc_call` payloads/plan hashes, and bridge authorized `proc://uribus/device/invoke` (`execute=true`) calls for `proc://device/<id>/...` onto `proc://uribus/device/queue/enqueue` with fail-closed receipt verification and single-use replay consumption. Cover with isolated tests in `tests/test_uribus_domain_routes.py`.

## Acceptance criteria

- [x] AC-01: `_domain_discover` in `src/urtlog/uribus_domain_routes.py` allocates capacity round-robin across non-empty prefix buckets when candidates exceed `limit` so `proc://device/` operations remain discoverable behind large `heyasa-mesh` peripheral sets while preserving sorted order and existing prefix filters.
- [x] AC-02: `proc_device_call_plan`, `verify_proc_device_receipt`, and `_domain_invoke` in `src/urtlog/uribus_domain_routes.py`, `authorize_task_call` in `src/urtlog/server.py`, `PermissionRequest`/`ServicePermissionEngine._check_approval` in `src/urtlog/service_permissions.py`, and `compile_task_mcp_registry`/`_narrow_input_schema` in `src/urtlog/delegation.py` verify TellMesh `proc_call` payloads/plan hashes, consume single-use receipts fail-closed, and enqueue authorized `proc://device/` executions onto `proc://uribus/device/queue/enqueue`.
- [x] AC-03: Targeted domain, delegation, permission, receipt, and execution test suites (`pytest`), `./project/governance-check.sh --base origin/main`, and `wellman check` pass cleanly on the ticket branch for Validator PR merge.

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
