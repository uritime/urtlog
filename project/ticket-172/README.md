# Ticket 172: Compare UriBus autonomy conformance against all 18 profile routes and reject handler collisions

- **ID**: ticket-172
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-09

## Goal and scope

`evaluate_uribus_autonomy_conformance` advertises
`wellmanifest.logs/uribus-autonomy-profile/v1` while checking a hardcoded 12-route
subset of that profile's 18 `canonicalCoreRoutes`. Six profile routes were never
verified: `delegation/approval/{register,revoke}`, `registry/search`,
`registry/poa`, `eval/scorecard`, `sandbox/last-check`. The handler pattern that
serves a canonical route was also never inspected, so two registered patterns for
one route resolved silently in FIFO registration order (`_match_handler` returns
the first match) without appearing in the report.

Scope: `src/urtlog/uribus_domain_routes.py` (route mirror, conformance report) and
`tests/test_uribus_domain_routes.py`. No change to `UriBus.register_handler`,
dispatch, PLAN/LOG persistence, or any handler's authorisation.

Out of scope (follow-up, needs scope over `src/urtlog/uribus.py`): rejecting an
exact duplicate pattern at registration time. `tests/test_uribus_pilot.py`
currently registers the pilot handlers twice (default `register_builtins=True`
plus an explicit `register_uribus_pilot_handlers(bus)` call), so a registration
guard must land together with that caller.

## Acceptance criteria

- [ ] AC-01: Scope is approved by a human owner.
- [x] AC-02: The runtime mirror equals the profile's `canonicalCoreRoutes` array,
      including order (18 routes).
- [x] AC-03: The report states `routes_checked` and fails `compliant` when any of
      the 18 canonical routes is unregistered.
- [x] AC-04: A canonical route reachable through more than one registered pattern
      is reported in `shadowed_routes` and fails `compliant`; dispatch behaviour is
      unchanged and still first-match.
- [x] AC-05: Existing report keys keep their shape and `handler_count` value.

## Validation evidence

Commands run in this worktree with `PYTHONPATH=src`:

- `python3 -m pytest tests/test_uribus_domain_routes.py -q` → `9 passed`
  (2 new tests, 1 extended).
- `python3 -m pytest tests/test_uribus.py tests/test_uribus_pilot.py
  tests/test_uribus_task_bridge.py tests/test_uribus_autonomy_diagnostics.py
  tests/test_uribus_autonomy_status.py tests/test_uribus_domain_routes.py -q`
  → `56 passed`.
- Cross-repository parity: the 18-entry mirror equals
  `wellmanifest/logs/contracts/uribus-autonomy.profile.v1.json`
  `routeFamilies.canonicalCoreRoutes` element by element, in order.
- Regression demonstration (stub bus, no source edit): with the previous 12-route
  list a bus missing six canonical routes reported `missing_core_routes: []`;
  with the mirror it reports the six URIs and `routes_checked: 18`.
- `./project/governance-check.sh` → `GOV-PASS`.

Not claimed by this ticket: runtime conformance of the whole autonomy profile
(only route/family/shadowing coverage), and any execution, lease, review or merge
authority.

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
