# Ticket 163: Project TellMesh llm grants into oqllm model shares over UriBus

- **ID**: ticket-163
- **Owner**: agent:claude
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-04

## Goal and scope

`SESSION_EXECUTION_AUTHORIZATION`: the owner asked (2026-12-04) to make TellMesh the permission provider for sharing LLMs, with oqllm as gateway, using UriBus on uritime/urtlog. Adds `src/urtlog/oqllm_shares.py` (`proc://oqllm/shares/sync`: TellMesh `llm://generate/*` grants from the permission engine -> oqllm model shares named `tellmesh:<grant_id>`), registers it in `server.py` when `OQLLM_SHARES_API_KEY[_FILE]` is set, and tests it in `tests/test_oqllm_shares.py`. Design: oqllm/api `docs/decisions/model-sharing-gateway.md` v3.

## Acceptance criteria

- [x] AC-01: Grants map to shares (e-mail, domain, mesh, public; rpm and daily token limits); unsupported audiences (org:, devices) and patterns are skipped with a reason.
- [x] AC-02: Sync creates, updates and deletes only `tellmesh:` shares, supports dry runs, refuses a non-owner account, never exposes the key, and each run is recorded in URTLog.
- [x] AC-03: `pytest tests` (472 passed), `./project/governance-check.sh` and `wellman check` pass.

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
| Estimated effort | 54 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
