# Ticket 073: Verify URTLog releases with an isolated runtime canary

- **ID**: ticket-073
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Automate the isolated SDK and REST checks for a staged URTLog release. The request to continue and automate URTLog delivery authorizes this session.

## Acceptance criteria

- [x] AC-01. `python -m urtlog.release --smoke` starts exactly the verified source with a fresh temporary store and returns the terminal event ID and release revision.
- [x] AC-02. Repeating the command verifies the existing artifact, and a broken release exits with an error before emitting a passing result.

Add `--smoke` to the source staging command in [ticket-070](../ticket-070/README.md). Read `smoke.event_id`, `smoke.revision` and `smoke.version` in the command output. The staging receipt on disk continues to describe the files and their digests.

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
