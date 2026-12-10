# Ticket 187: Reuse persistent query-only readers per thread

- **ID**: ticket-187
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-10

## Goal and scope

EVD-089. After ticket-186 the read lifecycle is shared but every read still opens a
connection — the RC5.33 registry mechanism (persistent readers) was never carried
over to the evidence store. This ticket adds the pool and points both stores at it.

Scope:
- `src/urtlog/sqlite_lifecycle.py` — `persistent_reader()` and `close_persistent_readers()`
- `src/urtlog/store.py`, `src/urtlog/registry.py` — lease from the pool
- `tests/test_sqlite_persistent_readers.py`, `tests/test_sqlite_lifecycle.py`

## Acceptance criteria

- [x] AC-01: Two leases in one thread return the **same** connection; after `close_persistent_readers()` a new lease opens a fresh one.
- [x] AC-02: Pooled readers are query-only (`INSERT` raises `sqlite3.OperationalError`) and `sqlite3.Row`-based.
- [x] AC-03: Every lease ends with a rollback, so no read transaction is left open to pin the WAL; the next lease reports `in_transaction is False`.
- [x] AC-04: The pool is thread-local: a worker thread gets its own connection and closing it does not disturb the main thread.
- [x] AC-05: Invalid bounds fail closed with the same stable codes as the one-shot reader.
- [x] AC-06: `UrtLogStore._evidence_reader()` and `UnifiedRegistry._reader_connection()` lease from the pool (proved by monkeypatching `persistent_reader` and observing both database paths).

## Verification evidence

- `python3 -m pytest tests/test_sqlite_persistent_readers.py tests/test_sqlite_lifecycle.py tests/test_sqlite_reader_isolation.py -q` — **14 passed**
- registry + uribus suites — see the pull request checklist
- audit on `src/urtlog` — still `sharedReads 2` (`store.__init__` probes)
- `./project/governance-check.sh` — `GOV-PASS: passed (0 errors, 0 warnings)`

## Not claimed

No throughput claim: the pool removes a `connect()` per read but this ticket does
not re-run the gateway benchmark, so the RC5.50 numbers are not reproduced here.
Writer connections, WAL/`synchronous` tuning and cross-process pooling are out of
scope.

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
