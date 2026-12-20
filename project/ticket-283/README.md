# Ticket 283: Add automated URITime cross-repo E2E and live PostgreSQL CI workflow (INT-005 INT-006 INT-007)

- **ID**: ticket-283
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-20

## Goal and scope

Add `.github/workflows/uritime-cross-repo-e2e.yml` automating cross-repository
URITime (`urt` + `urtlog` + `uribus`) shared golden contract validation and
deterministic E2E smoke execution alongside a live `postgres:16-alpine` job
running `tests/test_postgres_live_sink.py` (`INT-005`, `INT-006`, `INT-007`).

## Acceptance criteria

- [x] AC-01: Automate cross-repo (`urt`, `urtlog`, `uribus`) golden contract validation and end-to-end smoke execution with pinned action SHAs.
- [x] AC-02: Run `tests/test_postgres_live_sink.py` against a live `postgres:16-alpine` service container and pass local governance and cross-repo checks.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
