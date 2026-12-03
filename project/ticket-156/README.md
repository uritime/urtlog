# Ticket 156: Add UriBus autonomy diagnostics handlers and taskand healthz path

- **ID**: ticket-156
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-03

## Goal and scope

Authorized via `SESSION_EXECUTION_AUTHORIZATION` from the repository owner on 2026-12-03.
1. Fix `proc://taskand/status` in `src/urtlog/uribus_autonomy_status.py` to probe `/healthz` (`ok` field supported) instead of `/health`.
2. Add read-only UriBus autonomy diagnostics handlers in `src/urtlog/uribus_autonomy_diagnostics.py`:
   - `proc://willman/blockers/summary`
   - `proc://uribus/eval/blockers`
   - `proc://subactor/repo/audit`
3. Wire handlers into `uribus_task_bridge.py`, `server.py` (`concurrent_io=True`), and `resource_access.py` (`observe`), with unit tests and domain route count update.

## Acceptance criteria

- [x] AC-01: `proc://taskand/status` probes `/healthz` and treats `{"ok": true}` as healthy (`{"ok": false}` as unhealthy).
- [x] AC-02: `proc://willman/blockers/summary`, `proc://uribus/eval/blockers`, and `proc://subactor/repo/audit` work read-only with bounded queries, loop/path guards, TTL caching, `concurrent_io=True`, and `observe` export.
- [x] AC-03: Unit tests + conformance tests + `./project/governance-check.sh` pass cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 64/100 |
| Complexity | L |
| Estimated effort | 69 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
