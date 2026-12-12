# Ticket 201: Include delivery procedures in UriBus conformance inventory

- **ID**: ticket-201
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-12

## Goal and scope

Include the delivery catalog, classifier and batch triage procedures from PR #203 in the UriBus conformance test inventory. OneDev found the registration complete and reported the inventory count assertion as the sole failure in its full suite.

## Acceptance criteria

- [x] Assert that the three delivery procedures are registered and include the declared handler family in the expected count.
- [x] Pass the governance gate and the UriBus conformance test with the merged implementation.

`SESSION_EXECUTION_AUTHORIZATION` — this bounded test correction completes the UriBus delivery procedures requested on 2026-12-12.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 48/100 |
| Complexity | M |
| Estimated effort | 44 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
