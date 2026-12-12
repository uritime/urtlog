# Ticket 213: Extract the shared numeric coercion helper

- **ID**: ticket-213
- **Owner**: agent:opencode
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-12

## Goal and scope

Remove the duplicated `_as_number` / `_as_float` helper from the service
permission and urirun bridge modules and share one `urtlog.values.as_number`.

## Acceptance criteria

- [x] AC-01: `src/urtlog/values.py` owns `as_number`.
- [x] AC-02: Both consumers import it; `_as_number`/`_as_float` stay as compatibility aliases.
- [x] AC-03: `tests/test_values.py` covers numbers, numeric strings, bools, None and invalid values.
- [x] AC-04: The full URTLog suite passes (674 tests); reDUP drops the helper group (12 -> 11).

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
