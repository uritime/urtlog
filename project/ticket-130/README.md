# Ticket 130: Optimize uribus_pilot summary SQL queries and eliminate redundant DSL projection work

- **ID**: ticket-130
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-01

## Goal and scope

Optimize `uribus_pilot.py` (`compute_uribus_reuse_summary()` and `compute_plan_to_log_metrics()`) by querying only required event columns and chunked `event_urns` lookups with exact `SecurityPolicy.check_event_row()` ACL/redaction parity, and eliminate duplicate `dsl.py` / `project_record()` serialization overhead across queries.

## Acceptance criteria

- [x] AC-01: `compute_uribus_reuse_summary()` and `compute_plan_to_log_metrics()` use column-projected SQL queries plus `SecurityPolicy.check_event_row()` / `event_urns` evaluation with identical ACL drop, URI redaction, `tenant`, and failure-blocker outputs.
- [x] AC-02: `SecurityPolicy.project_record()` and `dsl.py` normalizers avoid duplicate `DataRef.to_dict()` / path / DSL work, and full `pytest`, `./project/governance-check.sh --base origin/main`, and `wellman check` pass.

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
| Estimated effort | 57 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
