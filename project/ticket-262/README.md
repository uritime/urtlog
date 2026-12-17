# Ticket 262: Activate one URTLog release through a single marker

- **ID**: ticket-262
- **Owner**: agent:claude
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-17

## Goal and scope

First part of CoTutorial PLF-039 / A04 (cotutorial/cotutorial#210). On
2026-12-17 `uritime-urtlog-api.service` had 69 drop-ins that set
`PYTHONPATH`, and the active release was the one whose file name sorted last.

`python -m urtlog.release_activation` adds three commands: `status`,
`activate` and `rollback`. One marker, `~current-release.conf`, selects the
release and overrides the older files without deleting them. `activate` checks
the staged release against Git with the existing `verify_release`. A release
that does not become healthy is rolled back to the exact previous files.

The command issues no deployment grant. The first live activation and removal
of the older drop-ins are separate operator decisions. Other URTLog units keep
their own release settings.

## Acceptance criteria

- [x] AC-01: The marker wins over every older drop-in name; the resolved value is checked before the restart.
- [x] AC-02: Commands only report without `--apply`; apply refuses a stale `--expect-active`.
- [x] AC-03: An unhealthy or overridden release restores the previous state; `rollback` returns to the recorded release.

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
| Estimated effort | 59 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
