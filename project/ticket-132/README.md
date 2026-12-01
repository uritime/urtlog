# Ticket 132: Export declared URIbus handlers and prevent url/urn sort starvation in resource catalog

- **ID**: ticket-132
- **Owner**: agent:antigravity
- **Authorization**: SESSION_EXECUTION_AUTHORIZATION (autonomous owner execution across ecosystem fixes & verification)
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-01

## Goal and scope

Pass `uribus=facade.uribus` when exporting `/v1/resource-access/catalog` in `src/urtlog/server.py` so declared read/observe URIbus handlers are exposed as `invocable: true`, and query `url`, `urn`, and `uri` entries per kind in `src/urtlog/resource_access.py` so large `uri` tables never starve `url` and `urn` entries behind alphabetical SQL sorting.

## Acceptance criteria

- [x] `GET /v1/resource-access/catalog` passes `uribus=facade.uribus` to `export_resource_access_catalog`.
- [x] `export_resource_access_catalog` fetches `url`, `urn`, and `uri` entries without `'uri'` starving `'url'` or `'urn'`, preserving `RESACCESS-PROVENANCE-001` (`discovered` -> `invocable: false`).
- [x] Regression tests in `tests/test_resource_access_export.py`, `governance-check.sh --actor ci`, and `wellman check` pass.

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
