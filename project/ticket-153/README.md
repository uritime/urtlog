# Ticket 153: raise loopback http request_queue_size and skip redundant audit on empty device queue leases

- **ID**: ticket-153
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-03

## Goal and scope

Raise `_LoopbackHTTPServer.request_queue_size` to `128` in `src/urtlog/server.py` and skip redundant `_audit` SQLite writes when `proc://uribus/device/queue/lease` returns no command (while recording exact `command_id` on non-empty leases).

## Acceptance criteria

- [x] AC-01: `_LoopbackHTTPServer.request_queue_size >= 128` verified in `tests/test_server_concurrency.py`.
- [x] AC-02: Idle `proc://uribus/device/queue/lease` does not append redundant `_audit` events while active leases record `urn:uritime:device-command:<id>`, verified in `tests/test_uribus_device_queue.py`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 56/100 |
| Complexity | M |
| Estimated effort | 57 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
