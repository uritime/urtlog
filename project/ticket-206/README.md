# Ticket 206: Align POA diagnostics with D1 candidate selection

- **ID**: ticket-206
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-12

## Goal and scope

Use the same POA declaration, local binding and access checks for D1 selection and candidate diagnostics. Keep the existing advisory and proposal admission rules.

## Acceptance criteria

- [x] Count an operation as admissible only when it passes the D1 candidate checks.
- [x] Report effect mismatches, unavailable bindings and URI visibility restrictions. Omit URI samples that the caller cannot view.
- [x] Exercise the reported mismatch and accepted bindings in the registry tests.

`SESSION_EXECUTION_AUTHORIZATION` records the user's request to continue after the POA diagnostics discrepancy was reproduced.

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
