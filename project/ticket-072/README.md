# Ticket 072: Split security module into security_acl and vault with thin facade

- **ID**: ticket-072
- **Owner**: agent:gemini
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Split `src/urtlog/security.py` (577 lines) into an acyclic DAG consisting of `src/urtlog/security_acl.py` (`SENSITIVITY_RANK`, `AccessDeniedError`, `AccessContext`, `AccessAuditEntry`, `AclRule`, `SecurityPolicy`, `compute_ni_sha256`) and `src/urtlog/vault.py` (`UrnVault`), keeping `src/urtlog/security.py` as a `# wellmanifest: facade` compatibility shim (`<= 40` lines) with paired unit tests in `tests/test_security_vault_split.py`.

## Acceptance criteria

- [x] AC-01: `wellman refactor-check --root . --package src/urtlog` reports zero size/facade/cycle findings across `security.py`, `security_acl.py`, `vault.py`, and `tests/test_security_vault_split.py`.
- [x] AC-02: Full `urtlog` test suite passes without modifying `src/urtlog/__init__.py` or callers.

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
