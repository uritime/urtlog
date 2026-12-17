# Ticket 265: Attach the shared incident record to permanent advice-profile failures

- **ID**: ticket-265
- **Owner**: agent:claude
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-17

## Goal and scope

PLF-056 (cotutorial/cotutorial#243), part of PLF-055 (#241). An
oqllm-fact-attempt failure with HTTP 410 (retired advice profile) carried no
subactor.diagnostic-finding/v1 record, so Reflex incident_recurrence gave it no
shared fingerprint, and nothing recorded the recovery Reflex looks for.

## Acceptance criteria

- [x] AC-01: A 410 failure carries a D03 record when URTLOG_INCIDENT_OWNER and URTLOG_INCIDENT_ENVIRONMENT are valid; otherwise there is none.
- [x] AC-02: Its identity equals Observability's incident-evidence.mjs on a fixed vector; failures of one profile share a fingerprint.
- [x] AC-03: Advice through a new profile records one succeeded oqllm-fact-attempt with resolved_cause and the same fingerprint, and Reflex recognises both.
- [x] AC-04: Other failures carry no record.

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
