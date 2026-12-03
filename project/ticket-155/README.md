# Ticket 155: Add Phase 1 read-only autonomy component status handlers on UriBus

- **ID**: ticket-155
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-03

## Goal and scope

Authorized via `SESSION_EXECUTION_AUTHORIZATION` from the repository owner on 2026-12-03.
Implement UriBus Phase 1 read-only status handlers for the autonomy pipeline components (`heyasa`, `willman`, `planfile`, `onedev`, `taskand`) plus aggregate `proc://autonomy/status`, marked `concurrent_io=True` and exported with `observe` effect in `resource_access`.

## Acceptance criteria

- [x] AC-01: Register `proc://{heyasa,willman,planfile,onedev,taskand,autonomy}/status` on UriBus (`concurrent_io=True`).
- [x] AC-02: Enforce loopback-only URL validation, `_NoRedirect`, `ProxyHandler({})`, bounded read & timeout, and 5s TTL cache (`bypass_cache` supported).
- [x] AC-03: Export all 6 handlers with `observe` effect in `resource_access.py` and pass conformance + unit tests + `./project/governance-check.sh`.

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
