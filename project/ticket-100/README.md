# Ticket 100: Add TellMesh autonomy decision client and CapabilityGrant sync

- **ID**: ticket-100
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-30

## Goal and scope

Implement the `tellmesh.autonomy-decision/v1` client and fail-closed `CapabilityGrant` synchronization bridge in `urtlog.tellmesh_decisions` so `ServicePermissionEngine` approval-required denials can be escalated to `https://tellmesh.com/login/permissions.html` and approved owner receipts (`rcpt_tm_...`) automatically unblock `UriBus` execution.

SESSION_EXECUTION_AUTHORIZATION from the user request to implement, test, publish, and deploy the TellMesh autonomy permission and decision bridge for unified UriBus execution.

## Acceptance criteria

- [x] AC-01: `validate_tellmesh_origin` enforces HTTPS for all non-loopback TellMesh hosts and allows `http://` only for loopback (`127.0.0.1`, `localhost`, `::1`).
- [x] AC-02: `escalate_permission_denial` posts idempotent decision requests only when `not decision.allowed and decision.requires_approval`.
- [x] AC-03: `grants_from_approved_decisions` validates `status == "approved"`, non-empty `approval_receipt`, and non-expired `grant_expires_at` / `route_grant.expires_at` before converting to `CapabilityGrant` tuples.
- [x] AC-04: `register_tellmesh_decision_handlers` exposes `proc://tellmesh/decisions/request` and `proc://tellmesh/decisions/sync` on `UriBus`, verified end-to-end with `ServicePermissionEngine` and no skipped tests.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
