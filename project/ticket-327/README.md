# Ticket 327: Preserve step and anchor in UrtTime URT URI round-trip (UL-04)

- **ID**: ticket-327
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-23

## Goal and scope

Scope-Ecosystem task `uritime/urtlog/ul-04` (P0, K0, seq 013; URG
`urn:uritime:gap:97b58129a254e6670ccb652b`). Preserve `step_seconds` (`rate`)
and `anchor` (`relative`), optional `range`/`at`/`tzid`, and lossless
`UrtTime.from_urt_uri()` round-trip across all four URT kinds (`instant`,
`interval`, `rate`, `relative`). Add `UrtTime.to_portable_dict()` carrying
stringified microsecond epochs and explicit clock/source/precision/observed-time
metadata without altering `UrtTime.to_dict()` keys.

Note: `urt:` is a project-local scheme, not an IANA-registered URI scheme.
`SESSION_EXECUTION_AUTHORIZATION`: user requested executing the planned
Scope-Ecosystem r5.0 items on 2026-12-23.

## Acceptance criteria

- [x] AC-01: `instant` and `interval` keep their exact existing `urt:v1:...` URI strings and round-trip via `UrtTime.from_urt_uri()`.
- [x] AC-02: `rate` preserves `step_seconds` (with and without range, positive or negative step, optional `at`/`tzid`) and `relative` preserves URL-encoded `anchor`, `at_us`, optional `range`, `step_seconds`, and `tzid`.
- [x] AC-03: Malformed, unknown-kind, duplicate-param, zero-step `rate`, inverted-range, half-interval, or missing-anchor URIs fail closed with `ValueError`.
- [x] AC-04: `UrtTime.to_portable_dict()` emits stringified epoch integers (`at_us_str`, `start_us_str`, `end_us_str`, `observed_at_us_str`) plus documented clock source, clock quality, precision, observed time, and monotonic sequence fields while keeping `to_dict()` compatible.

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
