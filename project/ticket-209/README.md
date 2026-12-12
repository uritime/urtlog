# Ticket 209: Extract shared HTTP and loopback validation

- **ID**: ticket-209
- **Owner**: agent:opencode
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-12

## Goal and scope

Use the reDUP findings from `uritime/urtlog` to extract the duplicated outbound
HTTP safety helpers into one component:

- `NoRedirect` handler;
- `is_loopback_host`;
- `validate_origin` (TellMesh origin);
- `validate_loopback_url` (local probe URLs);
- `default_opener` (redirect-suppressed loopback transport).

Consumers: CQRS sink, TellMesh events/resources, autonomy status and fleet
observability.

## reDUP evidence

The scan reported three 100% structural groups: `_is_loopback_host` (3 files),
`_validate_origin` (2 files) and `_validate_loopback_url` (2 files), plus the
shared `_NoRedirect` handler. The new module removes 48 lines of duplicated
safety logic.

## Acceptance criteria

- [x] AC-01: `src/urtlog/net_validation.py` owns the five helpers.
- [x] AC-02: The six consumers import the shared helpers; private names remain as compatibility aliases for existing tests/imports.
- [x] AC-03: `tests/test_net_validation.py` covers loopback, origin and probe URL validation plus redirect rejection.
- [x] AC-04: The full URTLog suite passes (660 tests).

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
