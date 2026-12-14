# Ticket 232: Update deployment.json to 0.4.3 for published release (PLF-29799)

- **ID**: ticket-232
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-14

## Goal and scope

Align `deployment.json` with the published `uritime-urtlog==0.4.3` release (`VERSION` `0.4.3`, commit `c2c214c4abc6383fe061fcb2d9f608c1424fa98c`, and its verified `release.json` manifest `artifactDigest` from `urtlog.release._release_contents`) to resolve `GOV-RUNTIME-DRIFT-002`. Preserve `target.bindingDigest` (`sha256:0000...0000`) and explicitly document the non-content-verified target binding posture (`GOV-RUNTIME-DRIFT-003`) until the owning executor provisions a pinned inventory JSON for `binding:urtlog-nvidia` (`src/urtlog/deployment_plan.py`).

## Acceptance criteria

- [x] AC-01: `deployment.json` declares `version: "0.4.3"`, `source.revision: "c2c214c4abc6383fe061fcb2d9f608c1424fa98c"`, and verified `source.artifactDigest`, eliminating `GOV-RUNTIME-DRIFT-002`.
- [x] AC-02: Non-content-verified `target.bindingDigest` posture is documented without fabricating unverified executor digests (`tests/test_release.py`, `wellman check`, `./project/governance-check.sh`).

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
| Estimated effort | 48 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
