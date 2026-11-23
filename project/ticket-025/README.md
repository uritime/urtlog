# Ticket 025: React to first evidenced development and operations failures through OQLLM (PLF-29781)

- **ID**: ticket-025
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-23

## Goal and scope

Workspace PLF-25979, URTLog PLF-29781. Accept evidence-bearing development and operations checks at the Reflex ingestion boundary. Persist the observation before consulting the local OQLLM proxy and link its advisory verdict to the first failure.

Use `urtlog --state STATE ingest-facts` for a live JSONL stream of `reflex.observation/v1` records. Use `ingest --source reflex --file ANALYSIS --advise-facts` to consume a snapshot, and `retry-facts` to retry pending open episodes. Use the same state directory and principal for all three. A producer emits `event_type=check.fact`, an operation beginning with `dev.` or `ops.`, the repository, stable check target (`task_id` if narrower than the repository), `failure_code`, `source_event_id`, an offset timestamp and a SHA-256 `evidence_digest`. Outcome is `failure` or `success` after a verification of that same cause and target. Changing the occurrence count alone has no effect. A model transport failure stays pending for a retry after 60 seconds. A crash after a remote reply and before committing its receipt can require another inference.

## Acceptance criteria

- [x] First failure causes one persisted advisory linked to the source observation. Replays and simultaneous imports reuse its receipt.
- [x] Explicit recovery closes the episode. A new failure opens another one. Older evidence remains queryable.
- [x] Restart, retry, different causes, principals, targets and repositories are covered by regression tests.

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
