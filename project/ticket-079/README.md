# Ticket 079: Add UriBus sandbox pilot, plan-to-log metrics, vault outputs, and safe recovery

- **ID**: ticket-079
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Execute the pending Heyasa & URI Bus architectural follow-ups in `src/urtlog/uribus.py`, `src/urtlog/uribus_pilot.py`, and `tests/test_uribus_pilot.py`:
- Separate sensitive or vault-backed `UriBus` outputs into `UrnVault` (`result_urn`, `result_digest`, and redaction of inline `restricted`/`secret` results from stored metadata).
- Serialize concurrent calls sharing an `idempotency_key` per `idem_id` lock and harden `recover_unsettled_plans` with caller-grant verification against current roles and read-only `reconcile_fn` source settlement before re-execution.
- Register the end-to-end sandbox pilot (`proc://uribus/sandbox/last-check`, vault-backed) and `PLAN -> LOG` telemetry (`proc://uribus/metrics/plan-to-log`) on `UriBus`.

## Acceptance criteria

- [x] AC-01: `UriBus` stores vault-backed/`restricted`/`secret` outputs in `UrnVault`, enforces single execution under concurrent identical `idempotency_key` calls, and enforces current grants plus `reconcile_fn` before re-executing unsettled plans.
- [x] AC-02: `proc://uribus/sandbox/last-check` and `proc://uribus/metrics/plan-to-log` pass unit, 2-node signed Mesh, REST, MCP, and CLI tests alongside full `pytest`, `./project/governance-check.sh --actor agent`, and `wellman check`.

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
