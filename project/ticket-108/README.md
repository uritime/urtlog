# Ticket 108: Add UriBus device, app, code domain routes and profile conformance check

- **ID**: ticket-108
- **Owner**: agent:antigravity (`SESSION_EXECUTION_AUTHORIZATION`)
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-30

## Goal and scope

Implement the remaining `device`, `app`, and `code` canonical route families plus
a live `proc://uribus/profile/conformance` self-check handler on `UriBus` in
alignment with `wellmanifest.logs/uribus-autonomy-profile/v1`, bringing live
`UrtServiceFacade` coverage from 9/12 to **12/12 families** (**25 handlers**)
while preserving negative security boundaries (`proc://uribus/brief/get` kept
unregistered) and fail-closed delegation / ACL enforcement.

## Acceptance criteria

- [ ] AC-01: `src/urtlog/uribus_domain_routes.py` exposes `device/discover`,
      `device/invoke`, `app/discover`, `app/invoke`, `code/discover`,
      `code/invoke`, and `profile/conformance` on `UriBus` (`PLAN -> LOG`),
      and `proc://uribus/profile/conformance` reports `compliant: True`,
      `missing_families: []`, `missing_core_routes: []`,
      `forbidden_routes_present: []`, `handler_count: 25`.
- [ ] AC-02: Domain `discover`/`invoke` routes fail closed on cross-domain
      prefixes, missing/foreign delegations, and unauthorized roles, while
      `proc://uribus/brief/get` remains `NO_HANDLER`.
- [ ] AC-03: `tests/test_uribus_domain_routes.py` and existing `UriBus` /
      service permission suites pass with 0 failures and 0 skips, alongside
      `./project/governance-check.sh --base origin/main` (`GOV-PASS`) and
      `wellman check`.
