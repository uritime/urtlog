# Ticket 214: Extract the configured subparser helper

- **ID**: ticket-214
- **Owner**: agent:opencode
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-12

## Goal and scope

Share the subparser registration/configuration pattern used by the `shell`
and `table` commands while keeping their distinct help text and config
functions.

## Acceptance criteria

- [x] AC-01: `urtlog.cli_utils.add_configured_subparser` owns the registration pattern.
- [x] AC-02: `add_shell_subparser` and `add_table_subparser` delegate to it.
- [x] AC-03: The full URTLog suite passes (679 tests).
- [x] AC-04: The CLI and table/shell wiring tests pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
