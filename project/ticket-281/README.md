# Ticket 281: Export additive URTLog hardening APIs

- **ID**: ticket-281
- **Owner**: opencode (session uritime-followup-20261220)
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-20

## Goal and scope

Expose the additive URTLog hardening APIs through `urtlog.__init__` while
keeping every existing import and `__all__` entry intact.

## Acceptance criteria

- [x] AC-01: Package exports projections, agent context, OTel mapping, JSONL streaming, upcast, storage benchmark and backup public symbols.
- [x] AC-02: Regression test checks new exports and preservation of existing public symbols.
- [x] AC-03: Targeted and full suite pass; governance gate passes and evidence records base SHA/results.

## Session authorization

The user continuation request of 2026-12-19/20 extends the authorized URITime
audit/refactoring session as `SESSION_EXECUTION_AUTHORIZATION`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
