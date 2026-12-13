# Ticket 224: Serve read-only endpoint index on REST root GET /

- **ID**: ticket-224
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-13

## Goal and scope

Serve a lock-free, read-only endpoint index on `GET /` in `src/urtlog/server.py` (JSON `uritime.urtlog.rest-index/v1` by default and for `?format=json`, strict-CSP HTML overview for browser `Accept: text/html` or `?format=html`), while keeping unknown paths failing closed with `404 {"error": "not_found", ...}`.

## Acceptance criteria

- [x] AC-01: Default `GET /` returns `200` JSON `uritime.urtlog.rest-index/v1` with `read_only=true`, `grants_authority=false`, and full `GET`/`POST` endpoint lists.
- [x] AC-02: Browser `GET /` (`Accept: text/html`) and `GET /?format=html` return `200` strict-CSP HTML; `GET /?format=json` forces JSON; unknown paths continue returning `404 not_found`.
- [x] AC-03: `GET /` stays lock-free while `req_lock` is held (`test_rest_root_index.py`, `test_server_concurrency.py`, and `./project/governance-check.sh --base origin/main` pass).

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
| Estimated effort | 51 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
