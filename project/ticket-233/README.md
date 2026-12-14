# Ticket 233: Document FTS text query and prefix filters in CLI query --help (PLF-29796)

- **ID**: ticket-233
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-14

## Goal and scope

Document FTS5 `--text` query fallback semantics (preserving valid FTS boolean expressions, quoting hyphenated identifiers, and quoting URI-shaped strings as literal phrases) and `O(log N)` B-tree prefix-family filters (`--op-prefix`, `--res-prefix`, `--time-prefix`, `--call-prefix`) in `urtlog query --help` (`src/urtlog/cli.py`), with focused regression coverage in `tests/test_cli_state.py` (`PLF-29796`).

## Acceptance criteria

- [x] AC-01: `urtlog query --help` documents FTS5 boolean, hyphenated-identifier, and URI-literal fallback semantics plus `O(log N)` prefix-family filtering.
- [x] AC-02: Examples cover `--text proc://uribus/fleet` and `--op-prefix op/proc/uribus/` without changing runtime behavior or security policy; verified in `tests/test_cli_state.py`.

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
