# Ticket 194: document 12h uribus retention, archive expiry, schedule inventory and host memory remediation

- **ID**: ticket-194
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-11

## Goal and scope

Dokumentacja prac z 2026-12-11 według standardów `wellmanifest/docs`, `logs` i `report`:

- `docs/FEATURE/URIBUS_RETENTION_ARCHIVE_EXPIRY.md` (v2): retencja co 12 h i wygasanie archiwów (#193);
- `docs/FEATURE/SCHEDULE_INVENTORY.md` (v2): rejestrator procesów cyklicznych (#194);
- `error/URTLOG-CHAIN-RECORD-MISSING.md`: runbook z blokiem `log-error-dsl`;
- `docs/analysis/uribus-host-memory-2026-12-11.md` z manifestem `.report.json`.

## Acceptance criteria

- [x] AC-01: checker docs w przypiętej rewizji `b536d01`: `--prepare` bez uwag dla trzech dokumentów;
  `--deliverable` zgłasza wyłącznie `DOCS_METADATA` dla runbooka `error/URTLOG-CHAIN-RECORD-MISSING.md`.
  Format logs zabrania nagłówka metadanych, a wyjątek dla runbooków (`errors/{CODE}.md`) wprowadził
  dopiero wellmanifest/docs `68b1ded`. Następny krok: podbić pin docs i przenieść runbooki do `errors/`.
- [x] AC-02: runbook przechodzi `load_error_documents` z `wellmanifest/logs` (nagłówek, sekcje, kanoniczny blok DSL).
- [x] AC-03: manifest przechodzi `operations/conformance.py` z `wellmanifest/report@4dd5039`
  (jsonschema 4.26.0); skan redakcji nie znalazł niczego.

## Session authorization

SESSION_EXECUTION_AUTHORIZATION: on 2026-12-11 the user asked for this documentation
("stworz dokumentacje do tego za pomoca standardu wellmanifest/logs,docs,report").

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 64/100 |
| Complexity | L |
| Estimated effort | 66 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
