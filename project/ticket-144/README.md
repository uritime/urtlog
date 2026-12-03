# Ticket 144: fix(security): suppress redirects, isolate loopback proxies, and cap HTTP reads in tellmesh_decisions, registry, and delegation_runtime

- **ID**: ticket-144
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-02

## Goal and scope

Harden HTTP clients in `urtlog.tellmesh_decisions.TellMeshDecisionClient`, `urtlog.registry.UnifiedRegistry.import_poa_registry_url`, and `urtlog.delegation_runtime.fetch_task_registry` by suppressing redirects (`_NoRedirect`), isolating loopback fetches from `HTTP_PROXY` (`ProxyHandler({})`), tightening URL validation (credentials/query/fragment), and capping response/error reads at `1 MiB` / `64 KiB`.

## Acceptance criteria

- [x] AC-01: `TellMeshDecisionClient` suppresses HTTP redirects (`_NoRedirect`), bypasses `HTTP_PROXY` on loopback origins, and rejects responses over `_MAX_TELLMESH_RESPONSE_BYTES` (`TELLMESH_RESPONSE_TOO_LARGE`, `502`).
- [x] AC-02: `UnifiedRegistry.import_poa_registry_url` rejects credentials/fragments, suppresses redirects, bypasses `HTTP_PROXY`, and rejects responses over `1 MiB`.
- [x] AC-03: `fetch_task_registry` rejects credentials/query/fragment, suppresses redirects, bypasses `HTTP_PROXY`, and rejects responses over `1 MiB`.
- [x] AC-04: Targeted `pytest` tests (`tests/test_tellmesh_decisions.py`, `tests/test_delegation_runtime.py`, and companion suites), `./project/governance-check.sh`, and `wellman check` pass.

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
