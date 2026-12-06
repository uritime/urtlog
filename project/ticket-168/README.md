# Ticket 168: Avoid persisting PLAN arguments on UriBus NO_HANDLER and role refusal

- **ID**: ticket-168
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-06

## Goal and scope

Fix `uritime/urtlog#164` (`CONF-11`) in `UriBus._dispatch_call`:
1. Check existing settled idempotency receipts (read-only) and perform handler existence (`NO_HANDLER`) + role authorization (`FORBIDDEN`) checks before persisting any `PLAN` record or claiming an idempotency key.
2. Persist only a lightweight refusal log event carrying `input_digest` and the refusal error code — never persisting `arguments` — on `NO_HANDLER` and `FORBIDDEN` paths (including handlers with `sensitivity="secret"` and `ephemeral_if`).
3. Add deterministic regression tests in `tests/test_uribus.py` proving zero `PLAN` rows and zero leaked argument secrets in `events.jsonl` / SQLite / WAL, while keeping legacy idempotent error replay intact.

## Acceptance criteria

- [x] AC-01: Refused `UriBus.call()` (`NO_HANDLER` and `FORBIDDEN`, including `sensitivity="secret"` and `ephemeral_if`) does not persist a `PLAN` record or `arguments` to `events.jsonl` / `urilog.sqlite3`.
- [x] AC-02: Refusal log event records `input_digest` and error metadata without `arguments`, and does not reserve idempotency keys on refusal.
- [x] AC-03: Regression test passes along with full test suite, `wellman check`, and `./project/governance-check.sh`.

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
