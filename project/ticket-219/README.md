# Ticket 219: Accept URI-shaped text queries in URTLog FTS search

- **ID**: ticket-219
- **Owner**: agent:opencode
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-13
- **Issue**: wellmanifest/new-project#750 (`NP-074`)

## Goal and scope

`urtlog query --text proc://uribus/fleet` raised
`sqlite3.OperationalError: fts5: syntax error near "/"`. Route both the store
query path and the table view through one FTS5 expression builder that keeps
valid boolean/hyphen expressions and falls back to a quoted literal for
URI-shaped text.

## Acceptance criteria

- [x] AC-01: `store.query(text_query="proc://uribus/fleet")` returns the
      matching bus event instead of raising `OperationalError`.
- [x] AC-02: Existing `PLF-30356` hyphen quoting and
      `discovery NOT reopened` boolean search behavior is preserved.
- [x] AC-03: `table_view.fetch_table_events(TableFilter(text_query=...))` uses
      the same safe expression builder and accepts URI-shaped text.
- [x] AC-04: Invalid-only text such as `AND` returns no rows without raising.
- [x] AC-05: Full suite passes (686 tests) and managed governance passes.

## Validation

```bash
/home/tom/github/uritime/urtlog/.venv/bin/python -m pytest -q
```

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
