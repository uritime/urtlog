# Ticket 332: Let the cross-repo E2E workflow read private uritime/urt

- **ID**: ticket-332
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-26

## Goal and scope

The cross-repo job fails on every run, because this public repository cannot check out the private
`uritime/urt` (#345). Check it out with a deploy key that can only read that repository. Also add the
`urt` root to `PYTHONPATH`: without it the URT golden test cannot import `wellmanifest_governance`.

SESSION_EXECUTION_AUTHORIZATION: the owner approved the read-only key and this fix on 2026-12-26.
They also approved enabling deploy keys in the `uritime` organization, which the key needs.

## Acceptance criteria

- [ ] AC-01: The cross-repo job is green on the pull request.
- [x] AC-02: The same steps pass locally with the current `main` of the three repositories.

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
