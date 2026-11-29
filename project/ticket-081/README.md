# Ticket 081: Split adapters into ingest_adapters and polyglot_catalog with facade

- **ID**: ticket-081
- **Owner**: agent:gemini
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Split `src/urtlog/adapters.py` (696 lines) into `src/urtlog/ingest_adapters.py` (event ingestion adapters) and `src/urtlog/polyglot_catalog.py` (`ResolvedCapability` and `PolyglotUriCatalog`), keeping `src/urtlog/adapters.py` as a thin `# wellmanifest: facade` shim with tests in `tests/test_adapters_split.py`.

## Acceptance criteria

- [x] AC-01: `wellman refactor-check --root . --package src/urtlog` reports zero findings on `adapters.py`, `ingest_adapters.py`, `polyglot_catalog.py`, and `tests/test_adapters_split.py`.
- [x] AC-02: Full `urtlog` pytest suite passes without regressions.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
