# Ticket 256: Route URTLog and UriBus D1 decisions through OQLLM with D1 2B defaults

- **ID**: ticket-256
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-16

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION under the user request to retire d1:3b across the ecosystem and use OQLLM. Route advisory D1 decisions through OQLLM by default. Keep the existing pinned native System One option for loopback OQLLM gateways and preserve receipt history.

## Acceptance criteria

- [ ] AC-01: The client and server default to D1 2B. Stale 3B callers cannot select the retired model. Private backends cannot be used as native gateways. Advisory output never authorizes execution.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 64/100 |
| Complexity | L |
| Estimated effort | 93 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
