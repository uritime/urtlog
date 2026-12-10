# Ticket 188: Read idempotent replays through isolated query-only readers

- **ID**: ticket-188
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-10

## Goal and scope

RC5.53 recommendation, implemented natively. RC5.52 (1000 requests, 32 clients, four
fork workers) failed once with `sqlite3.InterfaceError`: the idempotent replay lookup
read through the shared writer connection while the writer thread used it. Tickets
185–187 isolated evidence reads in `store.py` and `registry.py`, but the UriBus replay
paths were outside that audit and still read `store.conn` under `_read_lock`.

Scope:
- `src/urtlog/uribus_idempotency.py` — `_fast_settled_replay()` without a connection
  leases `store._evidence_reader()` and reads in one `BEGIN` snapshot; `_read_lock` is gone
- `src/urtlog/uribus.py` — `_existing_settled_receipt()` legacy lookup does the same
- `tests/test_uribus_replay_reader_isolation.py` — replay with a guarded writer connection

Calls that pass a connection inside a writer transaction (`claim()`) are unchanged.

## Acceptance criteria

- [x] AC-01: A settled idempotent replay succeeds while any use of `store.conn` raises;
  on `main` the same replay reads through `store.conn` (`execute`).
- [x] AC-02: After a replay the writer connection holds no transaction and a new key commits.
- [x] AC-03: Full suite and governance pass.

Not claimed: the RC5.52/53 stress figures were measured on the external patch and are
not reproduced here; the RC5.54 bounded exclusive pool is not adopted.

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
