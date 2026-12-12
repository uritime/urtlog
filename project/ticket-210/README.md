# Ticket 210: Describe the actual URTLog mesh deployment target

- **ID**: ticket-210
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-12

## Goal and scope

Declare the observed production topology. The API runs on nvidia-212. The willmos and Orin loopback endpoints are SSH relays to that API and have no local URTLog unit. An update of the sole origin may briefly interrupt both relay endpoints, so the declared rolling budget accounts for that single origin and requires both relay checks after activation.

Pin the verified active release from PR #213, which includes the POA repair from PR #211. Host enrollment remains a controller action. Its binding digest is populated in the deployment plan when the controller supplies and independently pins that inventory.

## Acceptance criteria

- [x] Record one production origin and two required relay read-backs.
- [x] Pin the staged source artifact and retain the independent exact-plan grant.

`SESSION_EXECUTION_AUTHORIZATION` records the request to repair the URTLog deployment binding.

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
| Estimated effort | 48 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
