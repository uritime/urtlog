# Ticket 337: Add DockURI catalog manifest conformance tests for uritime/urtlog

- **ID**: ticket-337
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add zero-skip conformance and smoke tests in `tests/test_dockuri_manifest.py`
verifying `operations/dockuri.json` (`ticket-336`) for strict JSON, secret-free
content, closed pure schemas, unique IDs/URIs, callable `runtimeRef` resolution,
signature parity, and smoke calls to `summarise_evidence`, `infer_subject_kind`,
and `infer_risk_class`.

## Acceptance criteria

- [x] AC-01: `tests/test_dockuri_manifest.py` passes with zero skips and validates all 6 catalog operations.
- [x] AC-02: `ruff check tests/test_dockuri_manifest.py` reports zero issues.
- [x] AC-03: `./project/governance-check.sh` passes cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
