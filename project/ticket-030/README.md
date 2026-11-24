# Ticket 030: Preserve the first Reflex category in the OQLLM advisory (PLF-29784)

- **ID**: ticket-030
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-24

## Goal and scope

For workspace PLF-25979 and URTLog PLF-29784, persist the bounded Reflex category on the first failed check and include it in the local OQLLM advisory. Keep producer evidence and episode identity stable across replay.

## Acceptance criteria

- [x] AC-01: The original DNS fact gives OQLLM the producer cause and the Reflex category. Replaying it returns the original receipt. Legacy facts and verified recoveries retain their behavior.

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
