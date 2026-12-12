# Ticket 207: Prepare exact URTLog production deployment plans

- **ID**: ticket-207
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-12

## Goal and scope

Prepare an exact deployment plan for one enrolled URTLog node. Resolve the fleet binding from the deployment controller's independently pinned inventory and verify the candidate and rollback releases against published Git.

## Acceptance criteria

- [x] Require the independently pinned binding digest and match the selected node to the local machine identity.
- [x] Bind the checked release contents, rollback, rollout policy and the selected service to a deterministic plan hash.
- [x] Exercise the ready and blocked cases using fixture inventory and staged releases.

`SESSION_EXECUTION_AUTHORIZATION` records the request to repair the missing URTLog deployment preflight.

## Planner interface

Run `python -m urtlog.deployment_plan --help` for the controller inputs. The inventory JSON contains the fleet `bindingRef` and `nodes`. Each node contains the declared `nodeRef`, `bindingRef` and `runtime`, plus `unit` and a service-specific `machineDigest`. The executor supplies the canonical inventory digest from its trusted inventory.

Use two clean staged releases and take the expected active revision from runtime read-back. The planner verifies both against Git. The resulting plan identifies the candidate and the rollback release by their manifest digests and binds exactly one node and unit. Runtime admission must recheck the active state and obtain an independent single-use grant for the emitted `planHash`.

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
| Estimated effort | 62 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
