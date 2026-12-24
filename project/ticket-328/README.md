# Ticket 328: Enforce immutable revision URNs and tombstones in UrnVault (UL-02)

- **ID**: ticket-328
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-23

## Goal and scope

Scope-Ecosystem task `uritime/urtlog/ul-02` (P0, K0, seq 021; URG
`urn:uritime:gap:d1e2a8934cdd6c1ce7eeaa94`). Enforce immutability for revision
URNs (`@<rev>`) and explicit `immutable=True` entries in `UrnVault.put()`,
verify caller-supplied `expected_digest` on `UrnVault.get()`, and add
ACL-checked `UrnVault.delete()` creating durable tombstones without leaking
existence to unauthorized callers or deleting blobs still referenced by other
live entries. Unversioned URNs remain mutable by default for compatibility with
existing plan-input tests.

`SESSION_EXECUTION_AUTHORIZATION`: user requested executing the planned
Scope-Ecosystem r5.0 items on 2026-12-23.

## Acceptance criteria

- [x] AC-01: Re-putting a revision URN (`@<rev>`) or `immutable=True` entry with a different digest raises `ImmutableRevisionError` (`ValueError`); idempotent re-put with the same digest returns the existing `DataRef` without altering metadata/ACL.
- [x] AC-02: Revision URNs reject `immutable=False`; unversioned URNs without `immutable=True` remain mutable.
- [x] AC-03: `UrnVault.get(..., expected_digest=...)` verifies the caller-pinned digest in addition to blob integrity, and raises `TombstoneError` (`KeyError`) for authorized reads of tombstoned URNs while unauthorized reads still raise `AccessDeniedError`.
- [x] AC-04: `UrnVault.delete()` enforces fail-closed ACL + owner check, emits a `delete` audit event, writes a tombstone rejecting future rewrites of immutable/revision URNs, and removes the underlying blob only when no live metadata record still references it.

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
