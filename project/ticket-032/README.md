# Ticket 032: Log the timed outcome of OQLLM fact advice (PLF-29786)

- **ID**: ticket-032
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-24

## Goal and scope

Record the observed outcome of local OQLLM fact advisories in URTLog. A timeout in the PLF-29784 replay produced a caller error and left only a start in the journal. Bind the actual failed request or successful receipt to its attempt and first fact, with measured time and a bounded diagnostic. Source ticket PLF-29786 continues workspace PLF-25979.

## Acceptance criteria

- [x] AC-01: A failed request survives reopening the store with its measured interval, error category, deadline and episode. At the original retry deadline a second attempt can succeed. Replay and backoff produce no additional model call.

For records ingested as `ops`, inspect failed requests with `urtlog --state "$URTLOG_STATE_DIR" --principal ops query --source oqllm-fact-attempt --status failed`. The field `run_id` identifies the opening fact. Match `metadata.attempt_id` to the start record and compare `urt.start`, `urt.end` and `metadata.timeout_seconds`. A successful retry keeps the existing episode receipt ID in the `oqllm-fact-advice` stream.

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
