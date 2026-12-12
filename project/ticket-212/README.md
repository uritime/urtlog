# Ticket 212: Canonicalize known producer state aliases in the delivery classifier

- **ID**: ticket-212
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-12

## Goal and scope

Planfile stores `done`, `blocked` and `waiting_input` execution states and producers historically wrote `in_progress`, `active`, `assigned`, `queued`, `completed`, `succeeded`, `cancelled`, `error` and hyphenated forms. After unknown states became quarantined (ticket-208), a legitimate Planfile state was reported as `delivery_state_unrecognized` instead of its real blocker.

Canonicalize known aliases at the observation boundary and add the missing canonical Planfile states (`pending`, `waiting_input`, `blocked`, `done`, `skipped`). Expose the alias map in the catalog and include it in the digest.

`SESSION_EXECUTION_AUTHORIZATION` — the owner asked to make current projects resilient to naming and schema changes and to continue the repair.

## Acceptance criteria

- [x] AC-01: Planfile aliases (`in-progress`, `in_progress`, `active`, `assigned`, `queued`, `completed`, `succeeded`, `cancelled`, `error`, hyphenated waiting forms) resolve to canonical states before classification.
- [x] AC-02: `done`, `succeeded` and `finished` are terminal-positive; `pending`, `waiting_input`, `blocked` and `canceled` route to their coding-agent/owner findings; no legitimate state is quarantined.
- [x] AC-03: Onedev/checks/github aliases (`in-progress`, `merged`, `error`) resolve; catalog exposes aliases and the digest covers them; delivery tests pass.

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
