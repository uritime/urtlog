# Ticket 189: Never reuse a persistent SQLite reader inherited across fork

- **ID**: ticket-189
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-10

## Goal and scope

RC5.54 recommendation (fork safety). RC5.52 ran the gateway with four fork workers.
The thread-local reader pool from ticket-187 is inherited by a child forked from a
thread that already leased a reader, and the child then reused it — and
`close_persistent_readers()` in the child closed it. SQLite connections must not be
used across fork; RC5.54 refused an inherited pool for this reason.

Scope: `src/urtlog/sqlite_lifecycle.py` records the owning PID with the cache; a child
parks the inherited cache (referenced, never used, never closed) and opens its own.
Test: `tests/test_sqlite_reader_fork_safety.py`.

## Acceptance criteria

- [x] AC-01: A forked child leases a different reader that works; the parent keeps its own.
  On `main` the child reuses the parent's connection.
- [x] AC-02: `close_persistent_readers()` in the child returns 0 and the parent's reader
  still works. On `main` the child closes it.
- [x] AC-03: Full suite and governance pass.

Left as a recommendation, not done: RC5.54's bound on readers across threads
(`capacity=32`); the thread-local design keeps one reader per thread.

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
