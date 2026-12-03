# Ticket 154: Skip durable urtlog writes for empty device queue lease polls and enable queue WAL

- **ID**: ticket-154
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-03

## Goal and scope

`SESSION_EXECUTION_AUTHORIZATION`: eliminate durable `urilog.sqlite3` / `events.jsonl` write amplification and lock stalls caused by high-frequency empty `proc://uribus/device/queue/lease` polls: add optional `ephemeral_if` fast-path on `UriBus.register_handler` / `_dispatch_call` / `_finish_execution` in `src/urtlog/uribus.py`, enable WAL + `busy_timeout=5000` + explicit connection closing via `@contextmanager` + read-before-write `_expire` guard in `src/urtlog/uribus_device_queue.py`, mark empty `proc://uribus/device/queue/lease` polls ephemeral (`ephemeral_if`), and audit `lease` only when a command is leased with its real `command_id`. Cover with tests in `tests/test_uribus_device_queue.py` and `tests/test_server_concurrency.py`.

## Acceptance criteria

- [x] AC-01: `UriBus.register_handler`, `_dispatch_call`, and `_finish_execution` in `src/urtlog/uribus.py` support `ephemeral_if` so matching read-empty polls emit zero `PLAN`/`LOG` writes while preserving full durability on errors, non-empty results, `plan_only=True`, and `idempotency_key`.
- [x] AC-02: `DeviceCommandQueue` and `register_device_queue_handlers` in `src/urtlog/uribus_device_queue.py` configure SQLite WAL mode and close every connection via `@contextmanager`, guard `_expire` with an indexed read check, mark empty `lease` polls ephemeral, and audit real leased commands with `command["id"]`.
- [x] AC-03: Targeted queue/concurrency/domain/execution tests, `./project/governance-check.sh --base origin/main`, and `python3 -m wellman check` pass cleanly on the ticket branch for Validator PR verification.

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
