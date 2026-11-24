# Ticket 041: Search hyphenated identifiers in URTLog

- **ID**: ticket-041
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-24

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION covers the requested investigation and repair. Treat a standalone hyphenated search term such as `PLF-30356` as an FTS5 phrase in the common event query path. Keep explicit FTS5 expressions and access controls.

## Acceptance criteria

- [x] AC-01: Searching for `PLF-30356` returns the matching event without an SQLite parser error.
- [x] AC-02: An explicit Boolean FTS5 expression keeps its search semantics.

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
