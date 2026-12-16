# Ticket 260: Expose authorized operation metadata for ApiFit discovery

- **ID**: ticket-260
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-16

## Goal and scope

PLF-029 / cotutorial/cotutorial#189 requests the catalog used by ApiFit for
CoTutorial operation discovery. Use the existing UriBus operation
`proc://uribus/registry/poa` with `arguments: {"view": "apifit"}`.
Discovery requires a fresh read without an idempotency key. Consumers check
`expiresAt` before using a cached result and bind the chosen operation to
`catalogDigest`. The catalog expires when its trusted publisher snapshot does.

Rows require a current declaration, a matching local read binding and two
explicit schemas. Schemas from the pinned publisher must match the installed
binding version, and any schemas declared by both sources must agree. The
result carries no execution grants. Source-only delivery can be reverted
without changing the persisted registry or the default POA response.

## Acceptance criteria

- [x] AC-01: Project only fresh, permitted operation metadata and preserve the default UriBus registry response.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 56/100 |
| Complexity | M |
| Estimated effort | 57 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
