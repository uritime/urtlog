# Ticket 146: fix(security): suppress redirects, isolate loopback proxies, and cap responses in cqrs_sink, tellmesh_resources, and tellmesh_events

- **ID**: ticket-146
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-03

## Goal and scope

Suppress 3xx HTTP redirects, isolate loopback `ProxyHandler({})`, validate TellMesh origins (`http`/`https`, no userinfo/query/fragment), and cap HTTP response reads across `urtlog.cqrs_sink.ClickHouseHttpSink`, `urtlog.tellmesh_resources.fetch_resources`, and `urtlog.tellmesh_events.fetch_tellmesh_urtlog`.

## Acceptance criteria

- [x] AC-01: `ClickHouseHttpSink._post` (`src/urtlog/cqrs_sink.py`) suppresses redirects, isolates loopback proxies, and caps response reads at `1 MiB`.
- [x] AC-02: `fetch_resources` (`src/urtlog/tellmesh_resources.py`) and `fetch_tellmesh_urtlog` (`src/urtlog/tellmesh_events.py`) validate origins and replace the default `urlopen` opener with a redirect-suppressing, loopback-proxy-isolated opener while preserving explicit `opener` injection.
- [x] AC-03: Targeted unit tests (`test_cqrs_sink.py`, `test_tellmesh_resources.py`, `test_uribus_attach.py`, `test_tellmesh_decisions.py`, `test_uribus.py`), `./project/governance-check.sh`, and `wellman check` pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 60/100 |
| Complexity | L |
| Estimated effort | 63 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
