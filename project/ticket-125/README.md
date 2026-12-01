# Ticket 125: TellMesh resource sync: dedicated per-device read tokens via TELLMESH_RESOURCES_TOKEN

- **ID**: ticket-125
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-01

## Goal and scope

Follow-up of ticket-124: TellMesh refuses a wildcard CLI token for `/login/resources-api.php`.
Resource reads may use dedicated per-device read tokens from `TELLMESH_RESOURCES_TOKEN` (comma
separated), leaving the decision token unchanged.

## Acceptance criteria

- [x] AC-01: Without the variable the decision token is used as before.
- [x] AC-02: Manifests of all tokens are merged; a rejected token is reported by position, never by value.
- [x] AC-03: If every token is rejected the operation fails.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 60/100 |
| Complexity | M |
| Estimated effort | 54 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
