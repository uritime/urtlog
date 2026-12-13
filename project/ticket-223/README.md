# Ticket 223: Design UriBus CONTRACT decision layer and delegated cotutorial execution

- **ID**: ticket-223
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-13

## Goal and scope

Deliver an architectural design and gap analysis report
(`docs/analysis/uribus-contract-decision-delegation-cotutorial-2026-12-13.md`)
explaining how to build a decision and time-bounded delegation layer in `UriBus`
backed by `CONTRACT` records (`ticket-221`), human cryptographic attestations
(`PersonAuth`, `TellMesh`, `Lockerless`), and fail-closed delegated execution in
`cotutorial` (`ops_bridge`, `uribus_runtime`, `hil_runtime`).

## Acceptance criteria

- [x] AC-01: Analysis document written at `docs/analysis/uribus-contract-decision-delegation-cotutorial-2026-12-13.md` and indexed in `docs/README.md`.
- [x] AC-02: `./project/governance-check.sh` (`GOV-PASS`) and `wellmanifest/docs` `check.py --complete` pass cleanly on the committed deliverable.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 48/100 |
| Complexity | M |
| Estimated effort | 47 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
