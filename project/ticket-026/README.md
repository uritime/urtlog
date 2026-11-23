# Ticket 026: Record urtlog 0.4.0 adoption status across heyasa repositories

- **ID**: ticket-026
- **Owner**: agent:claude
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-23

## Goal and scope

Record where `uritime-urtlog` 0.4.0 (`#23`) is adopted across Heyasa repositories:
merged and in-review PRs, the environments upgraded from 0.3.0, the opt-in flags, what
was deliberately deferred, and why the PyPI publication is blocked.

## Acceptance criteria

- [x] AC-01: `docs/ANALYSIS/URTLOG_ADOPTION_STATUS_HEYASA.md` lists each repository with its change, opt-in flag and PR state, plus the verification evidence and deferred items.
- [x] AC-02: The PyPI `invalid-publisher` blocker and the exact owner action needed are recorded; nothing is claimed as published.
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
