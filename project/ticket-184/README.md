# Ticket 184: Audit SQLite connection usage across the evidence store

- **ID**: ticket-184
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-10

## Goal and scope

EVD-090 (P0). RC5.49 lost 17 of 192 gateway runs because durable evidence reads
went through a shared connection while an independent writer thread committed.
RC5.50 fixed `get_record()` **in an external patch**; the upstream repository still
runs the shared read, so the fix cannot be verified from a report.

This ticket delivers the measurement: a static audit of every connection site so
the remaining surface is known instead of assumed.

Scope: `src/urtlog/sqlite_audit.py` (AST-only, never opens a database) and its
contract tests. No runtime behaviour changes.

## Acceptance criteria

- [x] AC-01: `audit_source`/`audit_tree` classify each site as `independent` (`sqlite3.connect`) or `shared` (`.execute` on a connection held as an attribute), and each statement as `read`, `write`, `pragma` or `unknown`.
- [x] AC-02: The audit is deterministic and handles deeply nested real modules without recursion limits, plus empty/whitespace SQL without raising.
- [x] AC-03: Locally opened connections are recognised regardless of traversal order (`reader = sqlite3.connect(...)` then `reader.execute(...)`).
- [x] AC-04: `--fail-on-shared-reads` exits 1 when any read uses a shared connection; missing root and unparsable source fail closed with exit 2 / `audit_source_unreadable`.
- [x] AC-05: JSON to stdout, `--format text` for humans, optional `-o` output.

## Audit result on this tree (`main` + ticket-184)

```
files 62   sites 76
independent 52   shared 24   sharedReads 5   sharedWrites 2   sharedPragmas 6
```

The five shared reads:

| File | Line | Function | Statement |
|---|---|---|---|
| `registry.py` | 343 | `decision_candidates` | `SELECT * FROM poa_current …` |
| `registry.py` | 540 | `sync_from_store_and_vault` | `SELECT 1 FROM registry_entries …` |
| `store.py` | 333 | `__init__` | `SELECT name FROM sqlite_master …` (schema probe) |
| `store.py` | 340 | `__init__` | `SELECT name FROM sqlite_master …` (index probe) |
| `store.py` | **795** | **`get_record`** | **`SELECT record_json FROM events …`** |

The last row is EVD-093: the RC5.50 isolation exists only in the external patch,
not in this repository. The registry rows are the same failure class EVD-087
describes; the `__init__` rows are setup probes that run before any writer thread
exists.

## Verification evidence

- `python3 -m pytest tests/test_sqlite_audit.py -q` — **6 passed**
- `PYTHONPATH=src python3 -m urtlog.sqlite_audit --root src/urtlog` — the report above
- `./project/governance-check.sh` — `GOV-PASS: passed (0 errors, 0 warnings)`

## Not claimed

This ticket does not change connection behaviour and does not mark EVD-093 done.
It produces the evidence needed to prioritise the remaining reads (EVD-089/EVD-090)
and can gate future PRs with `--fail-on-shared-reads`.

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
