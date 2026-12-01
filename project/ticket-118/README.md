# Ticket 118: Export UnifiedRegistry as wellmanifest resource-access-catalog v1

- **ID**: ticket-118
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-01

## Goal and scope

Owner request (2026-12-01): export `UnifiedRegistry` as
`wellmanifest.resource-access-catalog/v1`, the registry family added to
`wellmanifest/account-runtime` in its ticket-013. New module
`src/urtlog/resource_access.py` and CLI `urtlog registry-export`.

The export keeps the existing fail-closed availability rule of
`UnifiedRegistry.search()`: only fresh POA declarations with an exact local
binding (`decision_candidates`, advisory reads) become invocable operations;
other `uri` entries stay non-invocable and log-observed URIs are exported as
expiring `discovered` observations. Secret URNs become `vault://`
`credential-ref` entries. Mutating entries are skipped and counted because they
cannot be expressed without a grant and a readback operation. REST/MCP wiring is
deferred because `src/urtlog/server.py` is reserved by ticket-117.

Correction to ticket-116 analysis: `search()` forcing `available=False` for
`uri` entries is intentional (ticket-002, asserted in `tests/test_urtlog.py`),
not a defect.

## Acceptance criteria

- [x] AC-01: The exported document satisfies the account-runtime
      `resource_access_conformance` validator (run with
      `WELLMANIFEST_ACCOUNT_RUNTIME_STANDARD`) and hermetic invariant tests.
- [x] AC-02: Unbound or expired operations never become invocable; secret
      credentials are ACL-filtered; an empty registry still yields a valid catalog.
- [x] AC-03: Full test suite and governance check pass.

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
| Estimated effort | 54 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
