# Ticket 122: Persist registered approval receipts and evaluate receipt-backed permissions on UriBus

- **ID**: ticket-122
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-01

## Goal and scope

Persist registered `ApprovalReceiptRegistry` receipts and revocations across restarts (when backed by a `state_dir` or explicit `persistence_path`) and evaluate non-plan-bound registered receipts in `ServicePermissionEngine.evaluate` (`proc://uribus/permissions/check`) without lowering fail-closed `security_policy` or revocation enforcement.

## Acceptance criteria

- [x] AC-01: `ApprovalReceiptRegistry` persists registered non-expired receipts and revocations (`0o600` atomic JSON) when `persistence_path` / `store.state_dir` is configured, and restores them fail-closed on restart.
- [x] AC-02: `ServicePermissionEngine.evaluate` allows matching `proc://uribus/permissions/check` requests backed by a valid non-plan-bound registered receipt (`matched_grant="receipt:<receipt_id>"`), while denying wrong principal/URI/effect, `approval="never"`, `denied_schemes`, or revoked receipts.
- [x] AC-03: Paired unit tests (`tests/test_receipt_backed_permissions.py`), full pytest suite, `./project/governance-check.sh`, and `wellman check` pass.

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
| Estimated effort | 54 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
