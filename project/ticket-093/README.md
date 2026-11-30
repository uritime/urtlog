# Ticket 093: Honor URTLOG_OQLLM_URL and apply bounded exponential backoff in facts retry

- **ID**: ticket-093
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-30

## Goal and scope

Update `src/urtlog/facts.py` so `observe_check` and `retry_facts`:
- Resolve the `/v1/decide` target via `oqllm_origin()` (`URTLOG_OQLLM_URL`, defaulting to `http://127.0.0.1:11437`) instead of a hardcoded loopback URL.
- Apply bounded exponential backoff (`60s` doubling up to `1800s`) across consecutive `oqllm-fact-attempt` failures so persistent offline/unavailable D1 backends do not trigger per-minute error loops, while skipping backed-off episodes cleanly during `retry_facts(..., limit=...)`.

## Acceptance criteria

- [x] AC-01: `facts._advise` resolves the decision endpoint via `oqllm_origin()` (`URTLOG_OQLLM_URL`).
- [x] AC-02: Consecutive failures in `facts._advise` apply bounded exponential backoff (`60s` to `1800s`) and record `consecutive_failures` / `backoff_seconds` / `retry_not_before_us`.
- [x] AC-03: `retry_facts` skips backed-off episodes without counting them toward `limit`, and unit tests in `tests/test_facts.py` pass alongside the full suite.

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
