# Ticket 336: Add read-only DockURI catalog manifest for uritime/urtlog

- **ID**: ticket-336
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add `operations/dockuri.json` (`wellmanifest.dockuri/manifest/v1`,
`catalog_only_no_execution_grant`, `grants_execution_authority: false`)
declaring 6 pure URTLog operations aligned with Atlas r6.49
`GAP-REG-EVIDENCE-GAPS-005` (`classify_evidence`, `summarise_evidence`,
`vocabulary_catalog`, `classify_vocabulary`, `infer_subject_kind`,
`infer_risk_class`).

Conformance and smoke tests live in a follow-up `application` ticket
(`tests/test_dockuri_manifest.py`) per workstream ownership rules.

## Acceptance criteria

- [x] AC-01: `operations/dockuri.json` validates as strict JSON with 6 unique closed pure operations and `grants_execution_authority: false`.
- [x] AC-02: `./project/governance-check.sh` passes cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
