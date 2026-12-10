# Ticket 186: Share one SQLite reader lifecycle across evidence stores

- **ID**: ticket-186
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-10

## Goal and scope

EVD-095. Ticket-185 gave the evidence store and the registry each a private reader:
same shape, two copies. Two copies drift — that is exactly how the shared-connection
read survived to RC5.49. This ticket moves the shape into one module and makes both
stores delegate to it.

Scope:
- `src/urtlog/sqlite_lifecycle.py` — `reader_connection()` (independent connection, `sqlite3.Row`, busy timeout, `PRAGMA query_only=ON`)
- `src/urtlog/store.py`, `src/urtlog/registry.py` — delegate instead of duplicating
- `tests/test_sqlite_lifecycle.py` — lifecycle contract and delegation proof

Writers keep their own long-lived connections; this module is read-only.

## Acceptance criteria

- [x] AC-01: `reader_connection()` yields a connection with `sqlite3.Row`, the requested `busy_timeout`, and `query_only` enforced (an `INSERT` raises `sqlite3.OperationalError`).
- [x] AC-02: Invalid bounds fail closed with stable codes (`sqlite_lifecycle_timeout_invalid`, `sqlite_lifecycle_busy_timeout_invalid`); booleans are rejected as integers.
- [x] AC-03: `UrtLogStore._evidence_reader()` and `UnifiedRegistry._reader_connection()` **delegate** to the shared helper (proved by monkeypatching the module and observing both database paths).
- [x] AC-04: `sync_from_store_and_vault()` uses the shared helper instead of an inline `sqlite3.connect`.
- [x] AC-05: The ticket-184 audit gate still reports exactly two shared reads, both `store.__init__` probes.

## Verification evidence

- `python3 -m pytest tests/test_sqlite_lifecycle.py tests/test_sqlite_reader_isolation.py -q` — **9 passed**
- `python3 -m pytest tests/test_registry_acl_fail_closed.py tests/test_registry_import.py tests/test_server_registry_query.py tests/test_uribus_plan_log_parity.py tests/test_uribus_replay_and_fsync.py -q` — **33 passed**
- audit on `src/urtlog` — `sharedReads 2` (`store.py`, `__init__`)
- `./project/governance-check.sh` — `GOV-PASS: passed (0 errors, 0 warnings)`

## Not claimed

No persistent reader pool (EVD-089) yet: the lifecycle is shared, but each read
still opens a short-lived connection. Writer connections, pragma tuning (`WAL`,
`synchronous`, `journal_size_limit`) and the RC5.50 performance numbers are outside
this ticket.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 56/100 |
| Complexity | M |
| Estimated effort | 57 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
