# Ticket 143: fix(uribus): validate URL scheme/credentials/query/fragment, suppress redirects, and cap response reads in HttpLoopbackUriTransport

- **ID**: ticket-143
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-02

## Goal and scope

Harden `urtlog.uribus.HttpLoopbackUriTransport` by rejecting non-HTTP(S) schemes, credentials, queries, and fragments on `base_url` (`REMOTE_LOOPBACK_REFUSED`), suppressing HTTP redirects via `_NoRedirect` across both loopback and remote modes, and capping response (`1 MiB`) and `HTTPError` (`64 KiB`) body reads cleanly (`URIBUS_RESPONSE_TOO_LARGE`).

## Acceptance criteria

- [x] AC-01: `HttpLoopbackUriTransport` rejects invalid scheme/netloc and URL credentials, query strings, or fragments with `UriBusPlacementError("REMOTE_LOOPBACK_REFUSED", ...)`.
- [x] AC-02: `_NoRedirect` suppresses HTTP redirects on `HttpLoopbackUriTransport._opener`.
- [x] AC-03: `_req` enforces `_MAX_HTTP_RESPONSE_BYTES` (`1 MiB`) raising `URIBUS_RESPONSE_TOO_LARGE` (`502`) and caps `HTTPError` body reads at `_MAX_HTTP_ERROR_BYTES` (`64 KiB`).
- [x] AC-04: Unit tests (`pytest`), live E2E against `http://127.0.0.1:18799`, `./project/governance-check.sh`, and `wellman check` pass.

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
