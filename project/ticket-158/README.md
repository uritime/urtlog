# Ticket 158: Add fleet LLM validator conformance drift and registry-list UriBus handlers

- **ID**: ticket-158
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-03

## Goal and scope

To be completed from human-owned input.

## Acceptance criteria

- [x] AC-01: Register read-only UriBus handlers (`proc://uribus/llm/providers/status`, `proc://uribus/validator/status`, `proc://uribus/wellman/fleet/conformance`, `proc://uribus/deployment/drift`, `proc://uribus/registry/list`), mark concurrent_io and resource_access `observe` effects cleanly, and verify unit + conformance tests pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 60/100 |
| Complexity | L |
| Estimated effort | 63 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
