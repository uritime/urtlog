# Ticket 007: Separate advisory and execution permissions for trusted Dockuri bindings

- **ID**: ticket-007
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-11-21

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION from the request to continue, merge and test PLF-29700. Let a trusted local Dockuri descriptor opt into the advisory menu for named memberships. An explicit nonempty `advisory_permissions` list identifies a local advisory-only descriptor. Catalog admission still requires a fresh matching OQLLM declaration and the URI ACL. These descriptors are unavailable for execution resolution.

## Acceptance criteria

- [x] AC-01: Fresh matching catalog entries appear only for callers with the configured advisory memberships.
- [x] AC-02: Advisory-only entries cannot be resolved by the executor. Legacy descriptors retain their current behavior.
- [x] AC-03: Malformed advisory permission lists are rejected.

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
