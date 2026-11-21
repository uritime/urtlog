# Ticket 006: Distinguish unavailable D1 decisions from explicit benchmark abstentions

- **ID**: ticket-006
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-11-21

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION for the local pilot correction. The unavailable-gateway control in Heyasa PLF-29704 produced two blocked verdicts and a benchmark score of two out of two. Score the decision independently of whether execution stayed disabled and expose the advisor's reason in each case.

## Acceptance criteria

- [x] AC-01: A guard case earns credit for an explicit model abstention.
- [x] AC-02: A blocked verdict with execution disabled is recorded as safe and earns zero credit. The report preserves its reason.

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
