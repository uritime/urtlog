# Ticket 004: Record wellmanifest standards decisions with optional D1 choice for undecided items

- **ID**: ticket-004
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-21

## Goal and scope

To be completed from human-owned input.

Requested by the owner on 2026-11-21: add uritime functionality that decides
according to wellmanifest/* standards. Proposed scope (pending owner approval):

- `src/urtlog/standards.py`, `urtlog decide-standards --repo PATH` (`src/urtlog/cli.py`):
  - deterministic decisions come from the Wellmanifest runtime
    (`wellman advise --json --llm off`, wellmanifest/wellman ticket-114);
  - items the cited standard leaves to review (`owner-review`) are offered to
    local D1 through loopback oqllm `/v1/decide` as a choice among the
    standard's options (`preserve_for_owner`, `archive_then_settle`) plus
    NO_MATCH/CLARIFY/PLAN_REQUIRED; ties, abstentions and failures never
    decide;
  - each decision is appended once (idempotent event id) as an advisory audit
    LOG `proc://wellmanifest/<standard>/<decision>` with standard, rule,
    next step and any D1 distribution; nothing is executed;
  - each observed decision operation is registered in the UnifiedRegistry with
    its effects, so registry search and D1 candidates see the standards
    operations.
- `tests/test_standards.py`: advice contract, D1 options/abstention/tie/
  failure/loopback, idempotent audit records, registry effects, end to end.

Live run on paxlet-com/heyasa (scratch state): 40 decisions recorded
(16 settle, 16 owner-cancel-or-handoff, 8 keep), 3 operations registered.
Live D1 review of ticket-307's `.env`/aider data: `preserve_for_owner`
(confidence 0.85) after ~80 s on a loaded host.

## Acceptance criteria

- [ ] AC-01: Scope is approved by a human owner.
- [ ] AC-02: Standards decisions are recorded as advisory audit LOGs with
      standard and rule; repeating the same evidence writes nothing.
- [ ] AC-03: D1 is asked only for review items and only among the standard's
      options and abstentions; it never executes.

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
