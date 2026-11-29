# Ticket 087: Add urirun-contract bridge for UriBus, UnifiedRegistry, and service permissions

- **ID**: ticket-087
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Add `src/urtlog/urirun_bridge.py` bridging `urirun` / `urirun-contract` (`Contract`, `contracts.json`, compiled `bindings`) with `UriBus`, `UnifiedRegistry`, and unified `service`/`code_service`/`device` capability grant specs (aligned with `tellmesh/uriguard` + `tellmesh/uricontrol` and `urtlog.service_permissions`), covered by unit and integration tests in `tests/test_urirun_bridge.py`.

## Acceptance criteria

- [x] AC-01: Implement `src/urtlog/urirun_bridge.py` (`<= 500` lines) with contract extraction across `CONTRACTS` dataclasses, `contracts.json`, and compiled `bindings`, `urirun_contract_to_grant_spec`, `build_capability_grants_from_urirun`, `import_urirun_contracts_into_registry`, and `register_urirun_connector_on_bus` (local-only device placement + optional permission-engine gating).
- [x] AC-02: Pass `PYTHONPATH=src pytest -q`, `./project/governance-check.sh --actor agent`, and `wellman check` cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
