# Ticket 120: Enable TellMesh-granted mutating plan execution and resource-access catalog endpoint on UriBus

- **ID**: ticket-120
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-01
- **Session Authorization**: `SESSION_EXECUTION_AUTHORIZATION` (user autonomous execution request)

## Goal and scope

Enable end-to-end execution of TellMesh-approved mutating plans on `UriBus`, bind `proc://uribus/{device,app,code}/invoke` DSL targets strictly to `operation_ref`, align `service_permissions.infer_subject_kind` with peripheral/domain prefixes, and expose `GET /v1/resource-access/catalog` (`wellmanifest.resource-access-catalog/v1`) for `oqllm/proxy`.

## Acceptance criteria

- [x] AC-01: `UrtServiceFacade.task_execute` accepts TellMesh `approval_receipt` / `plan_hash` / `uri` / `plan_event_id`, verifies & consumes the single-use grant against `ApprovalReceiptRegistry`, and unlocks the approved mutating effect only for the granted URI.
- [x] AC-02: `UrtServiceFacade.authorize_task_call` fails closed on missing mutating receipt when `receipt_verifier` is active, and `_domain_invoke` rejects `dsl` whose parsed URI != `operation_ref`.
- [x] AC-03: `infer_subject_kind` classifies `dev://`, `lan://`, `audio://`, `gpu://`, `ipp://`, `proc://device/*`, and `proc://code/*` accurately without breaking `repo://` service grants.
- [x] AC-04: Expose `GET /v1/resource-access/catalog` (and `registry_search(format="resource-access")`) without altering `uribus` handler count (`25`).
