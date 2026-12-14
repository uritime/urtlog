# Ticket 234: Document FTS text query semantics and URI prefix filtering in README (PLF-29796)

- **ID**: ticket-234
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-14

## Goal and scope

Document FTS5 `--text` query semantics (preserving valid FTS5 boolean expressions, quoting hyphenated identifiers, and falling back to literal phrase quoting for URI-shaped strings such as `--text proc://uribus/fleet`) vs structural `O(log N)` B-tree prefix-family filtering (`--op-prefix op/proc/uribus/`) in `README.md` (`PLF-29796`).

## Acceptance criteria

- [x] AC-01: `README.md` explains `--text` FTS5 fallback vs `O(log N)` prefix-family filtering and includes examples `--text proc://uribus/fleet` and `--op-prefix op/proc/uribus/`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 40/100 |
| Complexity | M |
| Estimated effort | 40 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
