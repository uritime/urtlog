# Ticket 071: Add unified UriBus runtime, REST/MCP/CLI surfaces, and unsettled-plan recovery

- **ID**: ticket-071
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Wdrożenie jednej wspólnej szyny procesów **`UriBus`** (`src/urtlog/uribus.py`) w `uritime/urtlog` łączącej:
- warstwę bez-zależnościowego wykonywania `PLAN` przed działaniem → przyczynowy `LOG` w `UrtLogStore` (`settled_plan_statuses`, trwała idempotencja oraz odzyskiwanie niedomkniętych planów `recover_unsettled_plans`),
- wielokanałową komunikację `poa.*` / `urt.*` / `urtl.*` / `tlm.*` z 6-torowym priorytetem (`PriorityLaneQueue`, `TelemetryWindow`) i izolacją strefy chmurowej (`deny_cloud_exports=("urtl.>", "tlml.>")`),
- warstwę bezpieczeństwa komunikatów (`UriBusSigner` HMAC-SHA256 oraz Ed25519 z oknem łaski rotacji kluczy, weryfikacją zegara `MESH_STALE`, ochroną replay `MESH_REPLAY` oraz `assert_roles`),
- plugowalne transporty (`InMemoryUriTransport`, `HttpLoopbackUriTransport`) i spójne powierzchnie **Python SDK / CLI (`urtlog uribus ...`) / REST (`/v1/uribus/*`) / MCP (`uribus_status`, `uribus_call`, `uribus_recover`)**.

## Acceptance criteria

- [x] AC-01: `src/urtlog/uribus.py` dostarcza `UriBus`, `UriBusSigner`, `UriBusTrustStore`, `InMemoryUriTransport`, `HttpLoopbackUriTransport`, `subject_matches` bez zewnętrznych zależności uruchomieniowych i w limicie <= 480 linii.
- [x] AC-02: Wywołania `UriBus.call` zapisują trwały `PLAN` przed wykonaniem i powiązany `LOG` po wykonaniu, egzekwują limit 64 KiB (`PayloadTooLargeError` / 413), trwałą idempotencję między restartami oraz wznawiają osierocone plany przez `recover_unsettled_plans`.
- [x] AC-03: Powierzchnie REST (`/v1/uribus/status`, `/v1/uribus/call`, `/v1/uribus/recover`), MCP (`uribus_status`, `uribus_call`, `uribus_recover`) i CLI (`urtlog uribus status|call|recover`) działają spójnie pod wspólnym `AccessContext` i eksportami w `urtlog.__init__`.
- [x] AC-04: Testy `tests/test_uribus.py`, pełna suita OneDev (`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`) i standardowa `pytest`, `./project/governance-check.sh` oraz `wellman check` przechodzą bez błędów.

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
| Estimated effort | 60 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
