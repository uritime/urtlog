# Ticket 128: Preserve assistant and ops default memberships in serve-rest and serve-mcp

- **ID**: ticket-128
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-01

## Goal and scope

Preserve default `roles=frozenset({"assistant"})` and `groups=frozenset({"ops"})` in `urtlog.cli` when starting `serve-rest` or `serve-mcp` without explicit `--role`/`--group` flags, while honoring explicit memberships when provided.
Recorded authorization: `SESSION_EXECUTION_AUTHORIZATION` from user continuation instruction.

## Acceptance criteria

- [x] AC-01: `serve-rest` and `serve-mcp` pass `assistant`/`ops` default memberships to `build_rest_server` / `UrtMcpServer` when `--role`/`--group` are omitted.
- [x] AC-02: Explicit `--role` or `--group` flags override defaults without injecting `assistant` or `ops`.
- [x] AC-03: Unit tests in `tests/test_cli_state.py`, `./project/governance-check.sh`, and `wellman check` pass.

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
