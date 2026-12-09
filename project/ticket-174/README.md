# Ticket 174: Use distinct overlapping patterns for the UriBus shadowing test

- **ID**: ticket-174
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-09

## Goal and scope

Integrating ticket-172 (conformance covers 18 routes and reports `shadowed_routes`)
with ticket-173 (`register_handler` refuses an identical pattern with
`HANDLER_EXISTS`) leaves `main` red: ticket-172's shadowing test constructs two
registrations under the *same* pattern, which ticket-173 now refuses. Each ticket is
green alone; the pair is red. This ticket adapts the test to the state that remains
reachable — two **distinct** patterns that both match one canonical route.

Scope: `tests/test_uribus_domain_routes.py` only. No runtime behaviour change.

Merge ordering: this ticket is green **with and without** ticket-173's guard, because
distinct patterns were always legal. Ticket-173 is red on its own until this lands, so
this must merge before or together with #171.

## Acceptance criteria

- [ ] AC-01: Scope is approved by a human owner.
- [x] AC-02: The shadowing test uses `proc://uribus/system/*` plus
      `proc://uribus/system/ping`, not two identical patterns.
- [x] AC-03: The test asserts the ambiguity is reported
      (`shadowed_routes` names both patterns, in `status()` sorted order) and that
      `compliant` is false.
- [x] AC-04: The test asserts dispatch is still first-match, so the assertion documents
      behaviour rather than a preference.
- [x] AC-05: The file passes both on this base (no registration guard) and on the
      integrated tree with ticket-173's guard.

## Validation evidence

- `python3 -m pytest tests/test_uribus_domain_routes.py -q` → `9 passed` on this base.
- `ruff check tests/test_uribus_domain_routes.py` → `All checks passed`.
- Integrated check (this branch merged with ticket-173's head, materialised under
  `.subactor/recovery/`) → `tests/test_uribus_domain_routes.py` and
  `tests/test_uribus_pilot.py` pass with both changes present.

Not claimed by this ticket: any runtime behaviour change, conformance claim, or
execution, lease, review and merge authority.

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
