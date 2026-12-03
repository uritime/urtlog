# Ticket 147: Avoid holding _store_lock across isolated UriBus store and vault I/O

- **ID**: ticket-147
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-03

## Goal and scope

Decouple isolated SQLite/journal appends, `UriBusIdempotency.claim`/`finish`, and atomic `UrnVault` writes in `src/urtlog/uribus.py` and `src/urtlog/vault.py` from `facade._store_lock` (`_db_lock()` / `req_lock`) so `concurrent_io=True` UriBus calls (`proc://uribus/device/queue/*`, `decision/d1`, etc.) never stall behind slow `req_lock` holders.

## Acceptance criteria

- [x] AC-01: `_dispatch_call` and `_finish_execution` in `src/urtlog/uribus.py` do not hold `_db_lock()` across `store.append`, `UriBusIdempotency.claim`/`finish`, or `UrnVault.put`.
- [x] AC-02: `recover_unsettled_plans` releases `_db_lock()` after querying unsettled plans before invoking `reconcile_fn` / `_finish_execution`.
- [x] AC-03: `UrnVault.put` writes blobs and metadata atomically under its own `_write_lock`.
- [x] AC-04: Concurrency test verifies `proc://uribus/device/queue/*` calls complete in `< 1.5s` even while a `concurrent_io=False` handler holds `_store_lock`.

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
| Estimated effort | 54 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
