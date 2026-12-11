# Ticket 192: expire retention archives older than N days with verifiable chain anchors

- **ID**: ticket-192
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-11

## Goal and scope

Keep the uribus/URTLog bus small: archive events older than 12 h every 12 h,
and delete retention archives older than 3 days, while `verify` still checks
every remaining link.

- `--archive-keep-days N` (`archive_keep_days`): checkpoints created more than N
  days ago move to `event_chain_expired`, their ID tombstones are dropped, and
  their files are deleted after commit. The hash of each expired link that
  precedes a retained link is kept in `event_chain_anchors`, so `verify` resumes
  there (`anchored_gaps`). The checkpoint holding the chain head is never
  expired, and tampered or missing archives are reported, not deleted.
- Existing stores skip the schema script, so the new tables are created inside
  the retention transaction.
- `archive_removed` streams rows in chain order instead of building the archive
  in memory.

## Acceptance criteria

- [x] AC-01: A 12-hour cycle with 3-day expiry keeps only archives from the
  last 3 days, and the chain verifies before and after new appends.
- [x] AC-02: Expiry drops tombstones, never expires the head checkpoint, keeps
  tampered archives, has a read-only dry run, and works on a store created
  before the tables existed.
- [x] AC-03: A real-state copy (168,078 events, 18 archives) with
  `--keep-days 0.5 --max-events 5000 --preserve-source operation-evaluator
  --archive-keep-days 3` takes 2.3 GB down to 639 MB, with peak RSS falling from
  1.5 GB to 573 MB. Expiry alone takes 22 s and 46 MB.

## Known pre-existing problem

On the live store, `verify` already fails with URTLOG-CHAIN-RECORD-MISSING at
chain_seq 1: 216,922 links (seq 1..217040) have neither an event row nor an
archive. This ticket does not change that.

## Session authorization

SESSION_EXECUTION_AUTHORIZATION: on 2026-12-11 the user asked to archive uribus
entries older than 12 h every 12 h and to delete archives every 3 days
("archiwizowania wpisow z uribus ktore sa starsze niz 12h ... kasowane co 3 dni").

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
