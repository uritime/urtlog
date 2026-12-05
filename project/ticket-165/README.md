# Ticket 165: proc://tellmesh/decisions/request: send requested_by only when given; defaulting it to the UriBus caller makes TellMesh reject every app request (subject_mismatch)

- **ID**: ticket-165
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-05

## Goal and scope

`proc://tellmesh/decisions/request` filled `requested_by` with the UriBus
caller (`env.actor`), for example `willapx:faktury`. TellMesh accepts
`requested_by` only when it equals the subject of the token it authenticated,
so every request from an application failed with `subject_mismatch`.

This was found on 2026-12-05 by a live probe from FakturApp (dockuri/willapx
ticket-109). No decision was created in TellMesh by that probe.

The fix sends `requested_by` only when the caller names it. The caller stays
recorded as the actor of the UriBus call's own log event.

## Acceptance criteria

- [x] AC-01: A UriBus decision request without `requested_by` sends none to
  TellMesh. An explicit value is passed through unchanged.
- [x] AC-02: The full suite passes (473), and `governance-check.sh`: GOV-PASS.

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
