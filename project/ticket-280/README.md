# Ticket 280: URTLog compatibility CI exact-head and base fix

- **ID**: ticket-280
- **Owner**: opencode (session uritime-followup-20261220)
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-20

## Goal and scope

Harden `.github/workflows/urtlog-compatibility.yml`: check out exact PR head,
fetch full history, supply governance base SHA and `PYTHONPATH=src`.

## Acceptance criteria

- [x] AC-01: Workflow checks out exact PR head (`pull_request.head.sha || github.sha`) with `fetch-depth: 0`.
- [x] AC-02: Test step provides `WELLMANIFEST_BASE_SHA` and `PYTHONPATH=src`; all Python matrix jobs keep pinned actions.
- [x] AC-03: Full URTLog suite and governance gate pass; evidence records commands, results and base SHA.

## Session authorization

The user continuation request of 2026-12-19/20 extends the authorized URITime
audit/refactoring session as `SESSION_EXECUTION_AUTHORIZATION`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
