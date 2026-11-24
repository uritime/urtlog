# Ticket 027: Preserve first-fact identity across relocated Reflex evidence with the same producer digest (PLF-29781)

- **ID**: ticket-027
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-23

## Goal and scope

A native Reflex digest includes the input filename and line number. A verified archive copy of the same completed Monag check therefore produced an identity conflict in URTLog. Bind an explicit producer SHA-256 exemplar independently from that envelope digest. Older records can establish their binding on replay of the original envelope.

## Acceptance criteria

- [x] AC-01: File relocation and line rotation preserve the incident and its verdict. Conflicting producer evidence is rejected. A pre-upgrade record can bind a proof without changing the original.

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
