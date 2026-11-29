---
{
  "schema": "wellmanifest.docs/document/v2",
  "id": "tellmesh-evops-urtlog-extraction",
  "kind": "refactoring-plan",
  "version": 1,
  "title": "Plan ekstrakcji warstwy TellMesh na bazie urtlog i evops",
  "status": "accepted",
  "owner": "uritime/urtlog",
  "scope": "repository",
  "updated": "2026-11-29",
  "source_revision": "ca1b17cdea64fdd10003091528698322eaaa4288",
  "priority": "P1",
  "evidence": [
    "repo://uritime/urtlog/src/urtlog/mesh_comm.py",
    "repo://uritime/urtlog/src/urtlog/security.py",
    "repo://uritime/urtlog/src/urtlog/settlements.py",
    "https://github.com/heyasa/evops/blob/14ea0d7f4007bd5d7bb59c6adade8e95a9073b0f/evops/meshsec.py",
    "https://github.com/wellmanifest/wellman/commit/a56302b7eb6f3939f151a1d8eae35180c985e3be"
  ]
}
---

# Plan ekstrakcji warstwy TellMesh na bazie urtlog i evops

<!-- docs:section summary -->
## Granica domen i cel konsolidacji

Wydzielenie warstwy transportowo-sprzętowej z `heyasa` porządkuje ekosystem w trzy rozłączne domeny:
- `oqllm.com` (`oqllm/proxy`): proxy doradcze LLM/D1/mowy, obwody awaryjne i budżety VRAM (np. Jetson Orin 8 GB + `qwen2.5-coder:3b`).
- `tellmesh.com` (`@tellmesh`): kanoniczna szyna URI dla urządzeń, kamer, ADB i usług (`uricontrol` + `uriguard` + `uriresolver` + `uritransport`), zastępująca duplikaty portali (`mesh.heyasa.com`, `set.heyasa.com`, `CLIKVM_*`).
- `heyasa.com` (`heyasa`): UX asystenta, kontekst użytkownika oraz bramka akceptacji człowieka; korzysta z `@tellmesh` wyłącznie przez kontrakty.

<!-- docs:section details -->
## Wzorce z urtlog i evops oraz kolejność ekstrakcji

Mechanizmy do bezpośredniego przejęcia w `@tellmesh` zamiast doraźnego kodu w `heyasa/*mesh*.py`:
1. **`uritime/urtlog`**: dwutrybowy magazyn hash-chained (`store.py`, `settlements.py` `settled_plan_statuses`, `retention.py` `preserve_sources`) zamiast niełańcuchowanego JSONL i słowników RAM; `UrnVault` (`security.py`) z limitem `64 KiB` i referencjami `ni:///sha-256;...` zamiast 4 MiB base64 PNG; 6-torowy priorytet `P0_ALARM..P5_TELEMETRY`, brzegowy `TelemetryWindow` i `MeshControlState` (`mesh_comm.py`); `UnifiedRegistry` + `poa_refresh.py` + `evaluation.py` (circuit breaker i 600B wycinki D1).
2. **`heyasa/evops`**: `meshsec.py` (Ed25519, okno `30 s`, cache `10k` nonce, `assertRoles`, rotacja kluczy z okresem przejściowym) zamiast UDP `:47080` i 4-cyfrowych PIN-ów; topologia NATS Hub + Leaf (`deploy/nats/leaf-venue.conf`, `deny_exports: ["urtl.>"]`) jako docelowy `NatsAdapter` dla `tellmesh/uritransport`; deklaratywny lifecycle `mesh-device.lifecycle` i rezydencja `placement.yaml` (`cloud: forbidden`); szyfrowany SQLite (`dbkey.py` `sqlite3mc://`); generator OpenAPI 3.1 / AsyncAPI 3.0 / MCP (`surfaces.py`).

Empiryczny audyt `wellman refactor-check` na 12 modułach Mesh w `heyasa` (`268` modułów pakietu, `0` cykli importowych):
- Wymagane **6 fasad** `<=150` linii (`REUSE-011`) po stronie hosta: `cli`, `mcp_server`, `rest_commands`, `rest_server`, `set_control`, `set_watch`.
- **8 sprzężeń wychodzących** do odwrócenia przed ekstrakcją: `terminal_audio`, `remote_access`, `terminal_pairing`, `use_discovery`/`use_registry`/`use_sync`, `urtlog_cli`, `set_watch`.
- Kolejność ekstrakcji *leaf-first*: rozbić cykl wzajemny `cli_mesh <-> mesh_device_profile`, potem przenieść `adb_mesh_bridge -> hardware_bridge -> mesh_android_node -> mesh_audio_bridge -> mesh_connect_ui -> mesh_enroll -> mesh_node_heartbeat -> mesh_semcod -> set_portal -> mesh_fabric`.

<!-- docs:section validation -->
## Weryfikacja

- `wellman refactor-check` na pakiecie `heyasa` oraz `tellmesh` (graf zależności i limit `<=500` linii).
- Testy jednostkowe `uritime/urtlog` (`207 passed`), w tym `URTLOG_OQLLM_URL`/`URTLOG_D1_MODEL` (`ticket-068`).
- `./project/governance-check.sh --base main` i `docs/standard/check.py --complete`.

<!-- docs:section risks -->
## Ryzyka i ograniczenia

- Bez konsolidacji trzech warstw w `@tellmesh` (`tellmesh`, `urisys`/`uricontrol`, `urimesh`) powstanie czwarta warstwa duplikująca kontrakty.
- Strumienie kamer/mikrofonów/ekranu muszą zachować politykę `cloud: forbidden` i `deny_exports` na węzłach brzegowych NATS.
- Nierozwiązany cykl `cli_mesh <-> mesh_device_profile` zablokuje czysty podział pakietów.
