# Ticket 217: Remove the redundant subparser wrappers

- **ID**: ticket-217
- **Owner**: agent:opencode
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-12

## Goal and scope

Remove the `add_shell_subparser` / `add_table_subparser` wrappers and call
`add_configured_subparser` directly from the CLI. The wrappers added no
behaviour and were the last reDUP group.

## Acceptance criteria

- [x] AC-01: `cli.py` registers both subcommands through the shared helper with the same help text.
- [x] AC-02: The redundant wrappers are removed from `shell.py` and `table_view.py`.
- [x] AC-03: The full URTLog suite passes (684 tests).
- [x] AC-04: reDUP reports 0 duplicate groups for uritime/urtlog.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
