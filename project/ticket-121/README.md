# Ticket 121: Expose full UrtServiceFacade UriBus on UrtClient SDK and export registered UriBus routes in resource access catalog

- **ID**: ticket-121
- **Owner**: antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-01

## Goal and scope

Expose `UrtClient.uribus` (lazily constructing `UrtServiceFacade`) and `UrtClient.call_uribus(...)` in `src/urtlog/sdk.py` so Python SDK consumers can dispatch across all 12 UriBus route families, and add `uribus=` support to `export_resource_access_catalog()` in `src/urtlog/resource_access.py` to export read/observe `proc://` handlers conformantly while skipping mutating routes.

## Acceptance criteria

- [x] AC-01: `pytest -q tests/test_uribus_sdk_facade.py tests/test_resource_access_export.py` passes.
- [x] AC-02: `./project/governance-check.sh --base origin/main` passes with `GOV-PASS`.
