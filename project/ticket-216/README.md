# Ticket 216: Share the remaining test fixtures

- **ID**: ticket-216
- **Owner**: agent:opencode
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-12

## Goal and scope

Extract the remaining duplicated test fixtures: access contexts, UriBus test
facades, advisory descriptors, log records, the slow decision POST handler and
the two equivalent terminal-status assertions.

## Acceptance criteria

- [x] AC-01: `tests/support.py` owns `access_context`, `uribus_access_context`, `uribus_facade`, `log_record`, `write_advisory_descriptor` and `slow_post_handler`.
- [x] AC-02: The affected test modules use the shared fixtures without changing defaults or permissions.
- [x] AC-03: The terminal-status contract is one parametrized test.
- [x] AC-04: The full URTLog suite passes (684 tests); reDUP drops from 9 groups to 1 (the 8-line CLI wrapper pair).

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
