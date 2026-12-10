# Ticket 185: Isolate durable evidence reads behind query-only connections

- **ID**: ticket-185
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-10

## Goal and scope

EVD-093 / EVD-087. RC5.50 isolated `get_record()` **in an external patch**; the
repository still read durable evidence through the shared writer connection, which
is the RC5.49 failure (17 of 192 gateway runs). The audit from ticket-184 measured
five such reads; this ticket removes three of them with the smallest change that
keeps behaviour.

Scope:
- `src/urtlog/store.py` — `get_record()` uses a dedicated query-only reader
- `src/urtlog/registry.py` — `decision_candidates()` and `sync_from_store_and_vault()` read through isolated readers
- `tests/test_sqlite_reader_isolation.py` — behavioural proof

The two remaining shared reads are the `__init__` schema/index probes: they run
before any writer thread exists and are part of building the writer.

## Acceptance criteria

- [x] AC-01: `UrtLogStore.get_record()` returns committed events while the shared connection is replaced by an object that raises on any use.
- [x] AC-02: `UrtLogStore._evidence_reader()` and `UnifiedRegistry._reader_connection()` are query-only: an `INSERT` through them raises `sqlite3.OperationalError`.
- [x] AC-03: `sync_from_store_and_vault()` reads events through its own query-only connection instead of `store.conn`, and checks known addresses once per run instead of per row.
- [x] AC-04: `decision_candidates()` reads the POA snapshot through a query-only connection.
- [x] AC-05: No behaviour change beyond read isolation: existing store/registry/uribus suites still pass.

## Measurement (audit from ticket-184, same tree)

```
before: sites 76  shared 24  sharedReads 5
after:  sites 76  shared 21  sharedReads 2   (only store.__init__ probes)
```

## Verification evidence

- `python3 -m pytest tests/test_sqlite_reader_isolation.py -q` — **4 passed**
- `python3 -m pytest tests/test_uribus_plan_log_parity.py tests/test_uribus_replay_and_fsync.py -q` — **7 passed**
- `python3 -m pytest tests/test_registry_acl_fail_closed.py tests/test_registry_import.py tests/test_server_registry_query.py tests/test_d1_registry_benchmark.py -q` — **31 passed**
- `./project/governance-check.sh` — `GOV-PASS: passed (0 errors, 0 warnings)`

## Not claimed

The RC5.50 performance figures (throughput/P95) were measured on the external
package, not here; this ticket restores the **correctness isolation** in the
repository. Persistent readers (EVD-089) and the shared connection lifecycle
(EVD-095) remain open.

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
