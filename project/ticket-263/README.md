# Ticket 263: Fix orphan chain audit sequence collision with retention checkpoints

- **ID**: ticket-263
- **Owner**: agent:claude
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-17

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION: user requested execution of the 12-hour
health remediation on 2026-12-17.

`anchor_orphaned_prefix` assigned synthetic orphan-prefix audit rows from the
positive checkpoint sequence range without advancing the
`event_chain_checkpoints` AUTOINCREMENT state. A later retention checkpoint
reused that sequence and `expire_archives` failed with
`UNIQUE constraint failed: event_chain_expired.checkpoint_seq`.

Allocate orphan audit rows outside the checkpoint sequence range, renumber an
existing orphan audit row that collides with a checkpoint during expiry, and
cover both paths with regression tests.

## Acceptance criteria

- [x] AC-01: New orphan-prefix audit rows use a sequence disjoint from future checkpoint sequences.
- [x] AC-02: Expiry renumbers an existing orphan-prefix audit row colliding with a checkpoint instead of failing.
- [x] AC-03: Regression tests cover anchor-then-expiry and legacy collision healing.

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
