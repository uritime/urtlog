# Ticket 225: Implement UriBus CONTRACT projections, retention pinning, receipt binding, and 8-point fail-closed evaluator

- **ID**: ticket-225
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-13

## Goal and scope

Implement Wave 1 of the `UriBus` `CONTRACT` decision and delegation architecture
in `uritime/urtlog`:
- `contracts_state` and `contract_usage` SQLite projections (`src/urtlog/contracts.py`, `src/urtlog/store.py`)
- Retention pinning for active and 3-day-audit-grace `CONTRACT` records (`src/urtlog/retention.py`)
- `ApprovalReceipt` binding for `contract_id`, `contract_digest`, `scope_uri`, and `max_calls` (`src/urtlog/approval_receipts.py`)
- 8-point fail-closed evaluator, sub-delegation attenuation check, immutable owner-only denylist, and `proc://uribus/contracts/*` handlers (`src/urtlog/contracts.py`, `src/urtlog/uribus_task_bridge.py`, `src/urtlog/__init__.py`)
- Comprehensive unit and `UriBus` integration tests (`tests/test_contracts.py`)

## Acceptance criteria

- [x] AC-01: `contracts_state` and `contract_usage` projections track `CONTRACT` records across lifecycle transitions, backfill existing stores, and mark superseded predecessors.
- [x] AC-02: `compact_store()` pins active contracts and contracts inside the 3-day audit grace period against `keep_days` and `max_events` eviction.
- [x] AC-03: `ApprovalReceipt` validates and enforces `contract_id`, `contract_digest`, `scope_uri`, and `max_calls` while staying backwards-compatible with existing receipts.
- [x] AC-04: `evaluate_contract_step()` and `proc://uribus/contracts/*` enforce the 8-point gate, immutable owner-only denylist, and attenuation rules; full pytest suite and `./project/governance-check.sh` pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 64/100 |
| Complexity | L |
| Estimated effort | 66 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
