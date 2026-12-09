# Ticket 173: Reject an exact duplicate UriBus handler pattern at registration

- **ID**: ticket-173
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-09

## Goal and scope

`UriBus.register_handler` appended every registration to `self._handlers`, and
`_match_handler` resolves a call to the first matching pattern. A second registration
under an identical pattern therefore never ran: it was unreachable dead code that hid
which implementation served the route. The autonomy profile requires
`forbidHandlerShadowing`, and ticket-172 made shadowing visible in the conformance
report, but nothing prevented a bus from being constructed into that state.

Scope: `src/urtlog/uribus.py` (`register_handler` guard) and
`tests/test_uribus_pilot.py` (one caller that registered the pilot handlers twice, plus
boundary tests).

Out of scope: rejecting distinct but overlapping patterns (for example `…/demo/*` next
to `…/demo/echo`). That overlap stays legal, keeps first-match dispatch, and is
reported per route by `evaluate_uribus_autonomy_conformance` as `shadowed_routes`
(landed in ticket-172). Dispatch, PLAN/LOG persistence, authorisation and the conformance
report are unchanged.

## Acceptance criteria

- [ ] AC-01: Scope is approved by a human owner.
- [x] AC-02: Re-registering an identical pattern raises `UriBusConflictError` with
      code `HANDLER_EXISTS` and HTTP status 409.
- [x] AC-03: The first registration still serves the route; the refused one never ran.
- [x] AC-04: Distinct overlapping patterns remain accepted and keep first-match
      dispatch.
- [x] AC-05: No caller in the repository relied on double registration after the
      `tests/test_uribus_pilot.py` caller was corrected.

## Validation evidence

Commands run in this worktree with `PYTHONPATH=src`:

- `python3 -m pytest tests/test_uribus_pilot.py -q` → `15 passed` (2 new tests).
- `python3 -m pytest -q` (full repository suite) → `506 passed`, exit 0.
- `ruff check` on both changed files → the two files carry the same pre-existing lint
  debt as before the change (`uribus.py`: 71 findings versus 72 on the base revision,
  none new); `tests/test_uribus_pilot.py` unchanged in count.
- Call-site audit: `register_facade_uribus_handlers` (`server.py:180`) and the
  `uribus_task_bridge.py` fan-out each run once per bus, so the only double
  registration in the repository was the corrected pilot test.

Not claimed by this ticket: any execution, lease, review or merge authority, and no
claim that route ambiguity is impossible — only that an identical pattern cannot be
registered twice.

## Ticket Radar note

`RADAR-ACCEPTANCE-MISSING` and `RADAR-BUDGET-EXCEEDED` were raised by the allocator
before this section existed. Acceptance criteria are now recorded above; the budget
diagnostic is an advisory planning signal, not a delivery gate.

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
