# Ticket 196: eval/blockers: honour the recorded failure_class instead of bucketing every pressure failure as other

- **ID**: ticket-196
- **Owner**: agent:opencode
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-11

## Goal and scope

`proc://uribus/eval/blockers` is the bus view of "what needs fixing". It only
recognised four literal markers (`state_corruption`, `env_drift`,
`policy_conflict`, `run_deterministic_repair`) and bucketed everything else as
`other`, ignoring the `failure_class` the evaluation record already carries.

Live evidence before the fix: 397 of 400 recent failures were `other`, while
the hostguard/fixos/monag pressure evaluations were recorded with the valid
class `transient_infra`. The blocker view therefore could not tell an operator
(and oqllm) what to fix.

In scope: `_classify_eval_failure` prefers a valid recorded `failure_class`
(top level or `metadata`) and keeps marker matching as the fallback.

Out of scope: changing `VALID_FAILURE_CLASSES`, the blocker window, or any
write path.

## Acceptance criteria

- [x] AC-01: a record with `failure_class=transient_infra` is reported as
  `transient_infra`, not `other`.
- [x] AC-02: a recorded `unknown` stays `unknown` (the producer said so), `none`
  or an absent class falls back to marker matching, and a non-JSON record still
  yields `other` without raising.
- [x] AC-03: the existing blocker test (marker `state_corruption`) still passes.
- [x] AC-04: `by_unclassified_reason_code` names the `reason_code` of every
  `unknown`/`other` failure (bounded to 120 chars), so an unclassified bucket is
  still actionable.

## Session authorization

TAKEOVER: taken over from the idle `cline` allocation on 2026-12-12 by `agent:opencode`; the four ACs were verified and the full suite passes (682 tests).

SESSION_EXECUTION_AUTHORIZATION: on 2026-12-11 the user asked ("wykonaj i
przetestuj, zbadaj co pokazuje uribus i czy poprawnie i czy z tego wynika co
trzeba naprawić").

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
