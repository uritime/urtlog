# URTLOG-CHAIN-RECORD-MISSING: Chain link has neither an event row nor an archive

## Error DSL

```log-error-dsl
{"category":"CHAIN","causes":["Event rows were deleted outside urtlog.retention, so their links were never archived","The store predates archive-preserving retention and its oldest links point at events removed by an earlier compaction","An archive file holding the event was deleted by hand while its checkpoint stayed"],"code":"URTLOG-CHAIN-RECORD-MISSING","doNot":["Do not delete the orphaned event_chain rows to make verify pass","Do not recompute prev_hash or chain_hash of existing links","Do not delete or rewrite archives to hide the gap","Do not treat --archive-keep-days anchors as repair of this gap"],"meaning":"urtlog verify-chain cannot prove the history from the genesis link: at least one link references an event whose record is gone, so every later link is unverified.","owner":"service:uritime-urtlog","relatedEventTypes":["validation_failed","error_raised"],"remediation":["Run urtlog verify-chain and record the first failing chain_seq and the count of links without events","Classify the orphaned range: count links without an events row and without an archived_event_ids tombstone","Preserve a read-only copy of urilog.sqlite3 and archive/ before any repair","Decide in a bounded ticket whether to record a reviewed compensating anchor for the orphaned prefix or to start a new verified chain epoch","Re-run verify-chain and the retention tests after the decision"],"schema":"wellmanifest.logs/error/v1","severity":"ERROR","title":"Chain link has neither an event row nor an archive","verification":["urtlog --state ~/.local/state/urtlog verify-chain","python3 -m pytest tests/test_chain.py tests/test_retention.py tests/test_retention_archive_expiry.py","./project/governance-check.sh"],"version":1}
```

## Situation

`verify-chain` reports `URTLOG-CHAIN-RECORD-MISSING` with `chain_seq` and
`event_id`. On the live host on 2026-12-11 the first failure was at
`chain_seq` 1. 216,922 links (seq 1..217040) had no `events` row and no
`archived_event_ids` tombstone.

## Meaning

The live link exists, but its record is gone and no archive holds it. The
hash of that link cannot be recomputed, so `verify` stops proving anything
from that point on. New events are still appended and linked, and archive
expiry (`--archive-keep-days`) works, but the result stays `ok: false`.

## Safe resolution

1. Run `urtlog verify-chain`. Record the first failing `chain_seq` and the
   number of links without events. Do not copy record contents into tickets.
2. Classify the range with read-only SQL: `event_chain` left join `events`
   where the event is missing, excluding IDs present in `archived_event_ids`.
3. Back up `urilog.sqlite3` and `archive/` read-only before any change.
4. Choose in a ticket between a reviewed compensating anchor that covers the
   orphaned prefix and a new chain epoch. Either choice records that the prefix
   is unverifiable; neither deletes it.
5. Run every command in the `verification` array.

## Verification

`verify-chain` returns `ok: true`, or reports only the documented prefix that
the reviewed decision accepted. The chain and retention tests pass.

## Do not

Do not delete orphaned links, recompute hashes, or edit or remove archives to
make verification pass. Anchors written by archive expiry cover only links that
were archived and later deleted on purpose. They are not a repair.

## Related events

Emit `validation_failed` when `verify-chain` fails and `error_raised` when this
code enters an operational stream. Related: `URTLOG-CHAIN-BROKEN` in
[README](README.md), and
[archive expiry](../docs/FEATURE/URIBUS_RETENTION_ARCHIVE_EXPIRY.md).
