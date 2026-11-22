# Ticket 017: Add isolated E2E controlled-execution canary tests (PLF-29700)

- **ID**: ticket-017
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-22

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION for completing `PLF-29700` ("Połączyć rejestr URI i doradczą decyzję z kontrolowanym wykonaniem").

Add an isolated end-to-end canary suite in `tests/test_controlled_execution_canary.py` exercising the full controlled execution chain without live network calls or production state mutation:
verified POA catalog snapshot -> `UrtDecisionAdvisor` (`advisory_only=True`, `execution_allowed=False`) -> independent admission & governed `PLAN` -> `UrtExecutor.run_due` single execution & causal `LOG` receipt -> SQLite restart idempotency (zero double effects), alongside fail-closed tests for missing/expired/conflicting catalogs, ACL denial, malformed/tied D1 probabilities, gateway timeouts, and secret redaction.

## Acceptance criteria

- [x] AC-01: Full happy-path canary proves model advisory output causes zero execution until independent admission emits a governed `PLAN`, `UrtExecutor` runs the handler once with verified `URN_OUT`, and SQLite reopen causes zero re-execution.
- [x] AC-02: Missing, expired, and effect-conflicting catalogs, ACL denial (`guest`), malformed/tied D1 replies, gateway timeouts, and `secret`-sensitivity URNs fail closed without secret leakage.
- [x] AC-03: Full `pytest -q`, `./project/governance-check.sh`, and `wellman check` pass cleanly.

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
| Estimated effort | 44 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
