# Ticket 215: Extract the shared probe TTL cache

- **ID**: ticket-215
- **Owner**: agent:opencode
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-12

## Goal and scope

Remove the duplicated `_TtlCache` implementation from the four UriBus probe
modules and share one `urtlog.probe_cache.TtlCache`.

## reDUP evidence

`get`/`set` were 100% structural duplicates across
`uribus_observability.py`, `uribus_autonomy_status.py`,
`uribus_autonomy_diagnostics.py` and `uribus_fleet_observability.py`; the
duplicate body was the complete TTL cache class.

## Acceptance criteria

- [x] AC-01: `src/urtlog/probe_cache.py` owns `TtlCache`.
- [x] AC-02: The four modules import it and keep their own `_CACHE` instance.
- [x] AC-03: `tests/test_probe_cache.py` covers hits, bypass, expiry, eviction and clear.
- [x] AC-04: The full URTLog suite passes (684 tests); reDUP drops to 9 groups with only test helpers and the thin CLI wrapper left.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
