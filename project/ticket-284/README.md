# Ticket 284: Add optional ApiFit read-only CLI preview profile and offline wheel contract

- **ID**: ticket-284
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-20

## Goal and scope

Add optional `apifit` read-only CLI preview compilation (`src/urtlog/apifit_ask.py`), offline wheel pin (`tests/apifit/requirements.txt`), and contract/round-trip tests (`tests/test_apifit_ask.py`) for `uritime/urtlog` without mutating repository state or adding mandatory runtime dependencies.

## Acceptance criteria

- [x] AC-01: Expose read-only `urtlog` CLI endpoints (`urtlog.version`, `urtlog.verify_chain`, `urtlog.brief`, `urtlog.query`) under `wellmanifest.api-registry/v1` with fail-closed validation and zero state mutation.
- [x] AC-02: Pin optional offline `apifit==0.4.1` dependency in `tests/apifit/requirements.txt` and pass tests both without `apifit` and with live `apifit.ask`.
- [x] AC-03: Pass `code2llm`, `./project/governance-check.sh` (local and `--actor ci`), and `wellman check`.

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
