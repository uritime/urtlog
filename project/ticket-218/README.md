# Ticket 218: Clean the deep reDUP micro-duplicates

- **ID**: ticket-218
- **Owner**: agent:opencode
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-12

## Goal and scope

Reduce the remaining 4–5 line deep-scan groups without weakening the
zero-dependency `uribus_client` or changing exception hierarchies.

## Acceptance criteria

- [x] AC-01: `_object` validation lives in `urtlog.uribus_validation.require_object` and both delivery/vocabulary modules use it.
- [x] AC-02: `_positive_int` lives in `urtlog.values.positive_int` and both benchmark/SQLite lifecycle modules use it via their own exception classes.
- [x] AC-03: `close_store` centralizes the reader-owner close in `sqlite_lifecycle`; registry/store methods are one-line delegates.
- [x] AC-04: The two query-only reader tests are one parametrized test.
- [x] AC-05: Full suite passes (684 tests); deep reDUP drops from 6 to 2 groups.
- [ ] AC-06: The 2 remaining groups are intentional and documented: the `uribus_client` time formatter must stay standalone, and the exception `__init__` boilerplate is left to avoid a base-error hierarchy change.

## Intentional remainder

- `format_utc_us` in `uribus_client.py` is a deliberate zero-dependency copy; importing `.dsl` would break the standalone client promise.
- The four exception `__init__` bodies are boilerplate; a shared base error class is a public exception-hierarchy change outside this low-risk cleanup.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
