# Ticket 085: Add service, code-service, and device permission base

- **ID**: ticket-085
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Add a fail-closed, zero-dependency permission and capability base (`src/urtlog/service_permissions.py`) shared across `uritime/urtlog`, `uritime/uribus`, and `tellmesh/*` (`uricontrol`, `uriguard`, `heyasa`) for authorizing `service`, `code_service`, and `device` targets, exporting the public symbols in `src/urtlog/__init__.py` and verifying behavior + `UriBus` integration in `tests/test_service_permissions.py`.

## Acceptance criteria

- [x] AC-01: Implement `ServicePermissionEngine`, `CapabilityGrant`, `PermissionRequest`, `PermissionDecision`, `NumericLimit`, `ShellGuardPolicy`, `parse_uriguard_limits`, `infer_subject_kind`, `evaluate_tellmesh_envelope`, and `register_service_permission_handler` with fail-closed `device` local-only defaults, approval/lease gates, TellMesh `uriguard`/`uricontrol` parity, `SecurityPolicy` (`DENY > ALLOW`) integration, and `UrtLogStore.record_audit` emission.
- [x] AC-02: Export public symbols from `src/urtlog/__init__.py` and pass `pytest -q`, `./project/governance-check.sh --actor agent`, and `wellman check`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
