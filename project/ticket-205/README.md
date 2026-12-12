# Ticket 205: Expose a versioned UriBus vocabulary catalog and classifier for cross-project names and statuses

- **ID**: ticket-205
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-12

## Goal and scope

The fleet spells shared states differently: a control cycle reports `controller_cycle_time_budget_exhausted` where an analytics sink once accepted only `autonomy_cycle_failed`, a provider is `zai` in one place and `z-ai` in another, and Planfile says `in_progress` where a worker says `running`. A closed, versioned vocabulary on UriBus lets a producer or consumer classify a raw value before acting, without hardcoding one producer's spelling.

`SESSION_EXECUTION_AUTHORIZATION` — the owner asked to build a solution resilient to different names, processes and statuses and to investigate remaining schema-change gaps.

## Acceptance criteria

- [x] AC-01: `proc://uribus/vocabulary/catalog` returns a digested, versioned, closed vocabulary for execution state, provider, provider status, harness, process, SODL failure class/reason code and ticket state.
- [x] AC-02: `proc://uribus/vocabulary/classify` resolves exact, case-folded and alias spellings; unknown values return `unknown` with `quarantine: true` and never raise. Results stay evidence-only (`execution_authorized: false`).
- [x] AC-03: Both procedures are read-only UriBus handlers with the standard roles and `observe` effects, covered by the conformance inventory test.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 56/100 |
| Complexity | M |
| Estimated effort | 60 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
