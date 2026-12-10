# Ticket 183: Bind execution evidence to the ticket that produced it

- **ID**: ticket-183
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-10

## Goal and scope

REF-087-11. UrtLog stores the execution facts — events carry `event_id`, `task_id`
and a `status` (`src/urtlog/facts.py`), approvals are receipts
(`src/urtlog/approval_receipts.py`) — but no record knows *which* Planfile ticket
the work belonged to. A successful run could therefore be read as delivered work
when nothing was delivered.

Scope: a read-only projection, `src/urtlog/ticket_evidence.py`, plus its contract
tests. No existing module changes.

## Acceptance criteria

- [x] AC-01: `evidence_reference(event)` returns the minimal identity of a stored record and fails closed on missing/foreign fields (`evidence_not_mapping`, `evidence_event_id_invalid`, `evidence_task_id_invalid`, `evidence_status_invalid`, `evidence_timestamp_invalid`).
- [x] AC-02: `classify_evidence(...)` reports `attributed`, `terminal` and `counts_as_success` separately, with a stable `reason` (`success_with_ticket`, `success_without_ticket`, `terminal_not_success`, `not_terminal`).
- [x] AC-03: A success without a ticket is **never** counted (`counts_as_success: false`), which is the rule this ticket exists for.
- [x] AC-04: The status vocabulary stays owned by UrtLog: documented defaults via `SUCCESS_STATUSES` / `TERMINAL_STATUSES`, overridable per call.
- [x] AC-05: `summarise_evidence(...)` never hides unattributed successes — they are listed in `unattributed_success` and excluded from `counted_as_success`.
- [x] AC-06: The module is read-only: no `open(`, `subprocess`, `sqlite3`, `requests`, `shutil` (asserted by a test).

## Verification evidence

- `python3 -m pytest tests/test_ticket_evidence.py -q` — **9 passed**
- `./project/governance-check.sh` — `GOV-PASS: passed (0 errors, 0 warnings)`

## Not claimed

The durable carrier of the reference (event record vs `approval_receipts` vs
`custody-chain`) is **not** decided here, and no existing record, index or
runtime path is modified. That decision stays open; this ticket delivers the
attribution rule so whichever carrier wins can apply it unchanged.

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
