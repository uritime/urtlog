# Ticket 259: Stop retrying retired fact-advice models until the decision profile changes

- **ID**: ticket-259
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-16

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION under CoTutorial PLF-021 / GitHub #181. Report the HTTP status and requested decision model without exposing provider response bodies. Suspend retries on 410 while the decision profile is unchanged. Preserve current transient backoff.

## Acceptance criteria

- [x] AC-01: One HTTP 410 per active fact episode and decision profile. A profile change can resume advice. Transient errors retain backoff.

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
