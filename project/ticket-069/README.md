# Ticket 069: Document TellMesh extraction blueprint and runtime error runbooks

- **ID**: ticket-069
- **Owner**: agent:gemini
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Deliver Compact v2 `wellmanifest/docs` refactoring plan at `docs/REFACTORING/TELLMESH_EVOPS_URTLOG_EXTRACTION.md`, register it in `docs/README.md`, and add operational error runbooks in `error/README.md` (`wellmanifest/logs` sections).

## Acceptance criteria

- [x] AC-01: `wellmanifest/docs/docs/standard/check.py --prepare --format v2 --scope repository` and `--complete` pass with `"ok": true` and `"ready": true`.
- [x] AC-02: `error/README.md` documents `URTLOG-*` operational/mesh runbooks with all six `wellmanifest/logs` sections.
- [x] AC-03: `./project/governance-check.sh --base main` and `wellman check --root .` pass cleanly.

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
