# Ticket 054: Preserve event identity across retention and retry

- **ID**: ticket-054
- **Owner**: agent:codex (SESSION_EXECUTION_AUTHORIZATION, continue agreed architecture work)
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-11-27

## Goal and scope

Keep stable event IDs reserved across retention, including existing archives. Add opt-in conflict detection for sensors while preserving append compatibility.

## Acceptance criteria

- [x] AC-01: A retry after archive migration or restart adds no chain link. Strict writes reject a different payload under the same ID in either store.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

Assessment unavailable: runtime not installed.
<!-- ticket-radar:end -->
