# Ticket 338: Close typed outputSchema definitions in operations/dockuri.json

- **ID**: ticket-338
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Close all 4 bare `{"type": "object"}` `outputSchema` definitions (and tighten the 2 string schemas with `minLength: 1`) in `operations/dockuri.json` so all 6/6 read-only catalog operations declare closed Draft 2020-12 output contracts matching `src/urtlog/ticket_evidence.py`, `src/urtlog/uribus_vocabulary.py`, `src/urtlog/service_permissions.py`, and `src/urtlog/tellmesh_decisions.py`.

Non-goals: do not modify production Python modules or `tests/test_dockuri_manifest.py` (covered separately by the follow-up `application` ticket). No execution authority granted.

## Acceptance criteria

- [x] AC-01: All 6/6 operations in `operations/dockuri.json` declare closed/typed Draft 2020-12 `outputSchema` contracts validated live against `jsonschema.Draft202012Validator` and CoTutorial `_classify_output_schema` (`6/6 closed`).
- [x] AC-02: Existing DockURI manifest conformance test suite passes (`pytest -q tests/test_dockuri_manifest.py`).
- [x] AC-03: Governance (`./project/governance-check.sh`) and `wellman check` pass with 0 errors and zero `GOV-PATH-001` path leaks.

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
