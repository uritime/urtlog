# Ticket 124: UriBus proc://tellmesh/resources/sync: register Tellmesh device manifests as URN and URI entries

- **ID**: ticket-124
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-01

## Goal and scope

Authorized by the user ("Synchronizacja w urtlog"): add `proc://tellmesh/resources/sync`, which reads
device manifests from `/login/resources-api.php` (heyasa/mesh-heyasa-com#41) and registers devices
as `urn:tellmesh:device:<id>` and operations as `proc://device/<id>/…` declarations.

## Acceptance criteria

- [x] AC-01: Synced operations appear in `proc://uribus/device/discover` with their device URN and data URNs.
- [x] AC-02: Entries are unavailable declarations with an expiry; `permissions/check` still denies them.
- [x] AC-03: Only ops/admin/system roles may sync; foreign shapes and addresses owned by another system are skipped.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 60/100 |
| Complexity | M |
| Estimated effort | 54 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
