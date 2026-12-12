# Ticket 199: BUS-03 ACL before pagination with stable cursor

- **ID**: ticket-199
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-11

## Goal and scope

BUS-03: apply the ACL before the limit, and resume listings through a bound cursor.

`UrtLogStore.query` applied `LIMIT` in SQL and dropped invisible rows afterwards, so a caller
whose newest rows were all invisible received an empty page although visible records existed
further back. `UnifiedRegistry.search` had the same shape.

- `UrtLogStore.query_page` and `UnifiedRegistry.search_page` scan in keyset batches until
  `limit` visible items or the end, and return `next_cursor`. `query` and `search` keep their
  signatures and use the same scan.
- `urtlog.page_cursor` builds an opaque cursor. It holds only the position of the last
  *returned* item and is bound to the listing, the filters and sort order, and the caller's
  principal, roles, groups and clearance. A mismatch raises `CursorError` (HTTP 400).
- `events_query` and the registry MCP search return `next_cursor` and accept `cursor`.

## Acceptance criteria

- [x] AC-01: invisible newest rows no longer consume the limit. On `main` the assistant got `[]`;
  now it gets the 5 newest visible events.
- [x] AC-02: pages cover every visible record exactly once, in both orders, and end with no cursor.
- [x] AC-03: a cursor is refused for another filter set, order or caller, and when tampered with.
  It never encodes the position of an invisible record.
- [x] AC-04: registry pages skip entries above the caller's clearance without duplicates.
- [x] AC-05: full suite: 622 passed.

## Session authorization

SESSION_EXECUTION_AUTHORIZATION: the session `77941831-…` that started this ticket stopped at
its weekly limit while writing the tests. On 2026-12-11 the user asked another session to
finish it ("i dokończ"). The lease was taken over through `idle_takeover.py` once it was eligible.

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
| Estimated effort | 60 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
