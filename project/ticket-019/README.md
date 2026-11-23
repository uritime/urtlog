# Ticket 019: Record urtlog layer adapter feasibility and heyasa reuse analysis

- **ID**: ticket-019
- **Owner**: agent:claude
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-23

## Goal and scope

Requested by the owner in the session: assess whether the urtlog `LOG` 4-tuple can be
reused for API requests, CLI/shell commands and function/class calls, propose further
uses and adapters, and map reuse across the `heyasa/*` repositories. Code lives in
ticket-018; merge ticket-018 first so the evidence commit is on `main`. This ticket
records the analysis only.

## Acceptance criteria

- [x] AC-01: `docs/ANALYSIS/URTLOG_LAYER_ADAPTERS_HEYASA_REUSE.md` maps each layer to URT/URI/URN_IN/URN_OUT/STATUS with its adapter, lists Heyasa findings (duplicated bridges, non-conforming mesh record, call-site counts) and ordered follow-up uses.
- [x] AC-02: Evidence covers the test run, a read-only `proxy-llm` canary and a pure-bash DSL producer.
- [x] AC-03: `check.py --prepare/--complete`, `./project/governance-check.sh` and `wellman check` pass.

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
| Estimated effort | 47 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
