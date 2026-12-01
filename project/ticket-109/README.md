# Ticket 109: Keep exact TellMesh plan approvals out of ambient UriBus grants

- **ID**: ticket-109
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-11-30

## Goal and scope

An approval for one TellMesh plan must stay bound to that plan. The UriBus
grant refresh currently projects approved rows to reusable capability grants,
which cannot carry the plan digest. Filter scoped receipts at that boundary
while preserving the existing refresh of unscoped route grants.

SESSION_EXECUTION_AUTHORIZATION: Continue the Heyasa autonomy repairs, test
them and use the protected publication process.

## Acceptance criteria

- [x] AC-01: Plan-bound approvals create no ambient grant and return no
  receipt through ambient sync, even when the response omits scope metadata
  outside the signed receipt.
- [x] AC-02: Existing unscoped route refresh and revocation tests pass.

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
