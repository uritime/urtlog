# Ticket 329: Preserve scheme default ports and case-sensitive paths in UnifiedRegistry (UL-03)

- **ID**: ticket-329
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-23

## Goal and scope

Scope-Ecosystem task `uritime/urtlog/ul-03` (R0, P1, seq 055; URG
`urn:uritime:gap:42e94de1566ebb901288c16f`). Normalize `url_prefix_path()` in
`src/urtlog/registry.py` with accurate per-scheme default ports (`ftp=21`,
`ftps=990`, `http=80`, `ws=80`, `https=443`, `wss=443`, `sftp=22`, `ssh=22`),
no invented default port for unknown schemes (using the unambiguous `"-"` port
slot), and case-sensitive URL path segments while keeping scheme and host
lowercased per RFC 3986. Verify that registry discovery for URI entries does
not imply availability or decision admissibility.

`SESSION_EXECUTION_AUTHORIZATION`: user requested executing the planned
Scope-Ecosystem r5.0 items on 2026-12-23.

## Acceptance criteria

- [x] AC-01: Default ports map accurately (`ftp=21`, `ftps=990`, `http/ws=80`, `https/wss=443`, `sftp/ssh=22`); explicit ports are always honored.
- [x] AC-02: Unknown schemes without an explicit port emit `"-"` instead of `80`, preventing collision with explicit-port URLs.
- [x] AC-03: Scheme and host are lowercased, while path segment case is preserved (`/Data` != `/data`).
- [x] AC-04: Discovered URI entries remain `available=False`, `canonical=False`, and `decision_candidates(..., None)` returns `[]`.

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
