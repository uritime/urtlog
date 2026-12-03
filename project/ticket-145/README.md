# Ticket 145: Mark DEVICE_QUEUE_HANDLERS concurrent_io in UrtServiceFacade so decision calls do not stall dispatcher

- **ID**: ticket-145
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-03

## Goal and scope

Mark `DEVICE_QUEUE_HANDLERS` (`proc://uribus/device/queue/*`) with `concurrent_io=True` in `UrtServiceFacade` (`src/urtlog/server.py`) so `heyasa-device-dispatcher` and operator queue calls execute under `DeviceCommandQueue`'s own SQLite/thread lock instead of serializing behind `_db_lock()`.

## Acceptance criteria

- [x] AC-01: All `DEVICE_QUEUE_HANDLERS` routes are passed to `self.uribus.mark_concurrent_io(...)` after handler registration in `UrtServiceFacade`.
- [x] AC-02: Multi-threaded concurrency test verifies `proc://uribus/device/queue/*` calls complete promptly while a non-concurrent UriBus handler holds `_db_lock()`.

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
