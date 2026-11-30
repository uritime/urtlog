# Ticket 111: UriBus device domain: include mesh peripheral schemes (lan, audio, gpu, ipp)

- **ID**: ticket-111
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-30

## Goal and scope

Owner request 2026-11-30: find and fix what blocks HeyAsa autonomy across UriBus data, Tellmesh permissions and oqllm/subllm (heyasa/heyasa `docs/ANALYSIS/HEYASA_AUTONOMY_LAYER_GAPS.md`, PR #1263). Live: `proc://uribus/device/discover` returned `count: 0` although the registry holds the mesh's devices, because `heyasa-mesh` registers them as `lan://`, `audio://`, `gpu://` and `ipp://` while the device domain read only `dev://` and `proc://device/`. D1 then answered `blocked: empty_registry_candidates` and no Tellmesh approval was ever requested.

The device domain now also covers those four peripheral schemes for discovery and invocation (`op/<scheme>/` and `url/<scheme>/` registry prefixes). Service schemes registered by the mesh (`docker://`, `http(s)://`) stay outside the device domain. Invocation still goes through `authorize_task_call`, so grants and approvals keep deciding.

SESSION_EXECUTION_AUTHORIZATION: The owner asked to continue autonomously and fix the autonomy ecosystem. The agent does not merge or deploy.

## Acceptance criteria

- [x] AC-01: Device discovery returns `dev://`, `lan://` and `audio://` entries; a `lan://` prefix narrows to LAN hosts.
- [x] AC-02: App discovery does not return peripherals; `docker://` is still rejected as a device prefix.
- [x] AC-03: The full suite (338 passed) and `./project/governance-check.sh` pass.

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
