# Ticket 034: Record measured WellManifest baseline levels and missing merge protection (PLF-29785)

- **ID**: ticket-034
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-24

## Goal and scope

Record verified baseline evidence for the URTLog application under PLF-29785. Pinned contracts in the domain repositories identify the source. The installed governance and worktree locks identify the local checks and their immutable artifacts. The docs checker confirmed the repository's existing adoption at its declared revision.

## Acceptance criteria

- [x] Verify immutable source objects and local projection digests for all seven baseline records.
- [x] Re-run the native pack audit. Worktree, documentation and ticket lifecycle evidence meets the baseline minimum.
- [x] Preserve audit mode and expose the four S4 gaps until main requires the exact checks. The GitHub branch readback on 2026-11-24 returned protected=false, no required status contexts, and enforcement off. The Validator approved and merged PR 34 as a separate publication control.

Git lifecycle and new-project have measured CI evidence at S3. The merge-decision and validation-attestation domain contracts are referenced at S0. Their domain conformance commands still need integration with the required gate. Run `python .governance/standard_pack_check.py --root . --strict` to see the outstanding requirements.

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
| Estimated effort | 44 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
