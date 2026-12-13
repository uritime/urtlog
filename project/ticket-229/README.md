# Ticket 229: Ingest subactor-supervisor events JSONL into URTLog with IPv6/URN labels

- **ID**: ticket-229
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-13

## Goal and scope

Add a dedicated `supervisor` ingestion adapter (`adapt_supervisor_events_jsonl`) and `--source supervisor` CLI dispatch so local `supervisor-events.jsonl` telemetry (`uritime.urtlog.record/v2` and `wellmanifest.service-update-receipt/v1`) can be idempotently ingested into the central URTLog store with canonical IPv6 (`urn:uritime:loc:ip6:<addr>`) and host (`urn:uritime:host:<host>`) outputs. Bounded `--limit` runs slice from the tail so periodic ingestion always captures the latest events without reprocessing stale head records.

## Acceptance criteria

- [x] AC-01: `--source supervisor` ingests both `uritime.urtlog.record/v2` events and `wellmanifest.service-update-receipt/v1` receipts idempotently with canonical IPv6 + URN output refs and passes `pytest`.
- [x] AC-02: `./project/governance-check.sh` passes with 0 errors.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 36/100 |
| Complexity | M |
| Estimated effort | 37 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
