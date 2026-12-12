# Ticket 204: Reclaim persistent SQLite readers of finished HTTP handler threads (fd leak)

- **ID**: ticket-204
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-12

## Goal and scope

The loopback REST API leaks one or two SQLite connections per idempotent request.
`sqlite_lifecycle.persistent_reader` caches a reader per thread and keeps a strong
reference in its registry; `ThreadingHTTPServer` connection threads end but their
readers stay open. On 2026-12-12 the live service reached the 1024 file-descriptor
limit with 1020 SQLite descriptors; `accept()` then failed and `serve_forever`
busy-spun while every endpoint, including `/health`, timed out. Reclaim the
readers when a handler thread exits and cover the behavior with a regression
test.

`SESSION_EXECUTION_AUTHORIZATION` — the owner requested continued autonomous
repair on 2026-12-12 and authorized using the local protected delivery process.

## Acceptance criteria

- [x] AC-01: A finished handler thread leaves no persistent reader in
  `sqlite_lifecycle` and the process file-descriptor count stays bounded.
- [x] AC-02: Reader reuse within one connection is preserved; unrelated
  lifecycle and concurrency tests stay green.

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
