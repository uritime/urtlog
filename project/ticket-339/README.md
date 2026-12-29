# Ticket 339: Verify closed Draft 2020-12 outputSchema live conformance in test_dockuri_manifest

- **ID**: ticket-339
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Extend `tests/test_dockuri_manifest.py` with recursive closed-schema structural checks, a dependency-free Draft 2020-12 subset validator (plus optional `jsonschema.Draft202012Validator` when installed), live invocation validation for all 6/6 read-only operations in `operations/dockuri.json`, and a negative test rejecting unexpected extra properties.

Non-goals: do not modify `operations/dockuri.json` or any production Python modules. No execution authority granted.

## Acceptance criteria

- [x] AC-01: All 6/6 `outputSchema` definitions pass recursive closed-schema checks and live invocation validation under both `.venv/bin/python -m pytest -q tests/test_dockuri_manifest.py` (dependency-free validator, zero skips) and `python3 -m unittest tests/test_dockuri_manifest.py -v` (also invoking `jsonschema.Draft202012Validator`).
- [x] AC-02: `ruff check tests/test_dockuri_manifest.py` passes with 0 errors.
- [x] AC-03: `./project/governance-check.sh` emits `GOV-PASS` and `wellman check` reports 0 errors.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 48/100 |
| Complexity | M |
| Estimated effort | 44 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
