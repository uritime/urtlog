# Ticket 166: Register lockerless proc://lockerless/* handlers on UriBus when a lockerless service token is configured

- **ID**: ticket-166
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-05

## Goal and scope

Owner request 2026-12-05: deploy lockerless on the URI Bus so oqllm, tellmesh and agents lease
secrets with one `proc://lockerless/*` call instead of keeping their own vault. The handlers
live in `lockerless/lockerless-py` (generated from the lockerless.com contract); this node
only registers them when an `lk_svc_` service token is configured, mirroring the gated
`proc://oqllm/shares/sync` registration.

## Acceptance criteria

- [x] AC-01: Scope approved by the human owner in the session request of 2026-12-05.
- [x] AC-02: Without `LOCKERLESS_TOKEN` nothing is registered and the server starts unchanged.
- [x] AC-03: With the token but without the `lockerless` package the server starts, logs one line and registers nothing.
- [x] AC-04: With both, the contract handlers are registered with the configured `LOCKERLESS_URL` and token.
- [x] AC-05: `python -m pytest tests/test_lockerless_bus.py` passes (3 tests); lockerless-py's RealUriBusTest proves no secret reaches URTLog files through this UriBus.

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
