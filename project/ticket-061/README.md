# Ticket 061: Ingest SHS watchdog delivery blockers and classify policy-blocked outcomes

- **ID**: ticket-061
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-28

## Goal and scope

Extend `adapt_shs_incidents` (`_normalize_shs_watchdog` in `src/urtlog/shs_twinpilot.py`)
and `classify_failure_class` (`_FAILURE_RULES` in `src/urtlog/evaluation.py`) so SHS
watchdog snapshots carrying backlog `blocked` counts or `delivery.status` in
`{"blocked", "stalled"}` record failed cycle and child blocker events even when
`process_healthy`/`healthy` is true, and classify SHS policy-gated delivery blockers
(`needs_delivery_profile`, `awaiting_protected_controller`, `needs_capability`,
`publication_profile_missing`) under `policy_conflict` -> `escalate_owner`.
Additionally batch materialized `UrtLogStore.append_many` sequences via
`stage_batch_append` in `src/urtlog/event_journal.py` and `src/urtlog/store.py` so
ext4 `onedev/local-verify` completes without hitting the 300s `fsync` bottleneck.

## Acceptance criteria

- [x] AC-01: `tests/test_shs_twinpilot.py` verifies fail-closed ingestion and child blocker records for SHS watchdog `blocked`/`delivery`/`process_healthy` fields, `tests/test_evaluation.py` verifies `policy_conflict` / `transient_infra` classification and `escalate_owner` next action for SHS delivery blockers, and `tests/test_event_journal.py` verifies batched `append_many` commit & crash recovery.
- [x] AC-02: `wellman run --root <worktree> -- .venv/bin/python -m pytest -q`, `./project/governance-check.sh --actor agent`, and `wellman check` pass with 0 errors.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
