# Ticket 226: anchor orphaned chain prefix add koru fixplesk ingest and health alerts

- **ID**: ticket-226
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-13

## Goal and scope

Add auditable orphan-chain prefix anchoring (`chain-anchor-orphans` + `chain.anchor_orphaned_prefix`), Koru `.koru/runs/*/events.jsonl` and FixPlesk UriBus JSONL ingestion adapters (`ingest --source koru|fixplesk` with RFC 5952 IPv6 + RFC 8141 URN location labels), and structured `health-alerts` distinguishing true unsettled UriBus plans from settled `PLAN+LOG` pairs without colliding with `ticket-225` (`src/urtlog/store.py` untouched).

## Acceptance criteria

- [ ] AC-01: Scope is approved by a human owner.
- [x] AC-02: `chain-anchor-orphans` defaults to read-only dry-run and anchors orphaned pre-retention links into `event_chain_anchors` + `event_chain_expired` on `--apply` so `verify-chain` passes.
- [x] AC-03: `ingest --source koru|fixplesk` idempotently ingests Koru and FixPlesk streams labeled with RFC 5952 IPv6 and URN identifiers.
- [x] AC-04: `health-alerts` accurately counts failed evaluators, `willman.rest` failures, `heyasa.willman` started runs, orphaned chain links, and truly unsettled UriBus intents.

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
| Estimated effort | 57 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
