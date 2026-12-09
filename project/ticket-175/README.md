# Ticket 175: Pin PLAN:LOG one-to-one parity for commissioned UriBus calls

- **ID**: ticket-175
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-09

## Goal and scope

R02's last open acceptance criterion is "PLAN:LOG 1:1 for completed calls". The runtime
writes a PLAN (`kind='intent'`, `status='planned'`) and a LOG (`kind='log'`,
`causation_id=<plan id>`) and exposes `settled_plan_statuses`, but nothing pinned the
one-to-one relationship: that projection keeps only the **latest** status per causation
id, so a duplicated settlement would be invisible to it and to the `plan-to-log` metrics
built on top.

Scope: `tests/test_uribus_plan_log_parity.py` only — a new test module, no runtime
change.

Five invariants are pinned by counting event rows directly:

1. A successful call has exactly one intent and one `succeeded` log whose
   `causation_id` is the plan and whose `run_id` equals the plan's.
2. A failed call keeps the same pair, with the plan still `planned` (a plan is a
   commission, never an outcome) and the log `failed` / `log_type='error'`.
3. An idempotent replay reuses the same plan and log ids and appends neither a second
   plan nor a second settlement.
4. `plan_only` leaves one pending plan, no log, no settlement, and the plan is reported
   by `recover_unsettled_plans`.
5. No commissioned log (`event_id` prefix `uribus-log-`) exists without a plan named as
   its causation, including the `causation_id IS NULL` case that a naive
   `NOT IN` predicate would silently skip.

The orphan predicate is demonstrated to have teeth: an injected `uribus-log-*` row with
`causation_id IS NULL` is detected by the same SQL the test uses.

## Recorded defect (needs scope over `src/urtlog/uribus.py`)

`_record_preflight_refusal` (`src/urtlog/uribus.py:390-430`) writes its audit row with
the **caller's** `causation_id`. In a chained call that value is another plan's
`event_id`, and settlements are keyed by `causation_id`, so the refusal settles that
plan. Reproduction (`PYTHONPATH=src python3 .subactor/recovery/probe-plan-log/probe.py`
on the primary checkout):

```
plan_only receipt: planned uribus-plan-5be789f180bb42d5
settled before refusal: {}
refused with: FORBIDDEN
settled after refusal: {'uribus-plan-5be789f180bb42d5': 'failed'}
recovery unsettled: []
```

Consequences: a commissioned plan is marked `failed` although it never ran, and
`recover_unsettled_plans` skips it forever, so it can never be recovered or reconciled.
The refusal row is also a log without a plan, which the profile's
`forbidLogOnlyAdoption` / `requirePlanBeforeEffect` does not sanction.

New allocation over `src/urtlog/uribus.py` is refused while ticket-173 holds the scope
reservation (`GOV-WORK-START-001`, route `ASSIST_READ_ONLY`), and a bounded intent
amendment would turn this ticket's test-only objective into a runtime change. The fix
therefore needs its own ticket once ticket-173 lands, and is recorded here plus in the
PR body instead of being folded into this scope.

## Acceptance criteria

- [ ] AC-01: Scope is approved by a human owner.
- [x] AC-02: The five invariants above are asserted by counting rows, not by reading the
      deduplicating projection.
- [x] AC-03: Replay and `plan_only` are covered explicitly, as is the failed call.
- [x] AC-04: The orphan check is shown to detect a NULL-causation commissioned log.
- [x] AC-05: No runtime behaviour changes.

## Validation evidence

- `python3 -m pytest tests/test_uribus_plan_log_parity.py -q` → `5 passed`.
- `python3 -m pytest -q` (full repository suite) → recorded in
  `.subactor/recovery/ticket-175-full-suite.log`.
- `ruff check tests/test_uribus_plan_log_parity.py` → `All checks passed`.

Not claimed: that refusals currently satisfy the pair requirement (they do not), nor any
execution, lease, review or merge authority.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 48/100 |
| Complexity | M |
| Estimated effort | 44 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
