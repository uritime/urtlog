# Ticket 176: Stop preflight refusals from settling another plan

- **ID**: ticket-176
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-09

## Goal and scope

`_record_preflight_refusal` (`src/urtlog/uribus.py`) wrote its audit row with the caller's
`causation_id`. Settlements are keyed by `causation_id` (`settlements.latest_statuses*`),
so in a chained call — where the caller passes another plan's `event_id` as causation —
the refusal settled **that** plan:

```
plan_only receipt: planned uribus-plan-5be789f180bb42d5
settled before refusal: {}
refused with: FORBIDDEN
settled after refusal: {uribus-plan-5be789f180bb42d5: failed}
recovery unsettled: []
```

A commissioned plan was marked `failed` although it never ran, and
`recover_unsettled_plans` skipped it forever, so it could never be recovered or
reconciled.

Scope: `src/urtlog/uribus.py` (one field plus a comment) and a new test module. No
change to settlement projection, recovery, metrics, dispatch or authorisation.

Out of scope, deliberately: the profile's `blockedStateMapping` pair (PLAN plus blocked
audit LOG with `eventStatus: unknown`). It was implemented and measured
(`.subactor/recovery/refusal-blocked-pair-fix.patch`, 80 lines): full suite
**2 failed, 506 passed**, because `tests/test_uribus.py::test_refused_calls_do_not_persist_plan_or_arguments`
requires that a refused caller leaves `plans == 0`, exactly five audit logs with
`input_digest` and no `arguments`, and no secret material in JSONL, SQLite or WAL.
Persisting a plan for a refused caller reverses that protection, so the audit-only
refusal stands as a documented deviation owned by that test.

## Acceptance criteria

- [ ] AC-01: Scope is approved by a human owner.
- [x] AC-02: A refusal no longer settles any other plan, including a pending one passed
      as `causation_id`.
- [x] AC-03: The pending plan stays listed by `recover_unsettled_plans`.
- [x] AC-04: Audit lineage survives as `metadata.requested_causation_id`, outside the
      settlement key space.
- [x] AC-05: `test_refused_calls_do_not_persist_plan_or_arguments` still passes: no plan,
      no arguments, five audit rows, digest only.

## Validation evidence

Commands run in this worktree with `PYTHONPATH=src`:

- `python3 -m pytest tests/test_uribus_refusal_settlement.py 'tests/test_uribus.py::test_refused_calls_do_not_persist_plan_or_arguments' -q`
  → `4 passed`.
- `python3 -m pytest -q` (full repository suite) → recorded in
  `.subactor/recovery/ticket-176-full-suite.log`.
- Red/green on the pre-merge base: the new module fails **2 of 3** without the change
  (`.subactor/recovery/staged-baseline`) and passes **3 of 3** with it
  (`.subactor/recovery/staged-refusal-fix`, full suite `509 passed` there).

Not claimed: that refusals satisfy the profile's blocked PLAN+LOG pair (they do not, by
the documented decision above), and no execution, lease, review or merge authority.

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
