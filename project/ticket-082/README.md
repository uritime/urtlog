# Ticket 082: Resolve native SHS repository receipts in scoped sandbox reads

- **ID**: ticket-082
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-11-29

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION from the ongoing MaskService autonomy request covers the scoped read, verification and protected delivery. Resolve historical SHS receipts whose repository is recorded in the test input. Allow a caller to ask for one repository and test suite.

## Acceptance criteria

- [x] AC-01: Read the latest visible terminal native SHS receipt, including a failed run, for the requested repository and optional suite.
- [x] AC-02: Preserve existing unscoped calls, redaction and access decisions. Keep event records immutable.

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
