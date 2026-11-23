---
{
  "schema": "wellmanifest.docs/document/v2",
  "id": "urtlog-adoption-status-heyasa",
  "kind": "analysis",
  "version": 1,
  "title": "Stan wdrożenia urtlog 0.4.0 w repozytoriach Heyasa",
  "status": "accepted",
  "owner": "uritime/urtlog",
  "scope": "repository",
  "updated": "2026-11-23",
  "source_revision": "470790a78b939020d50953ad9783316e1ee011fa",
  "priority": "P2",
  "evidence": [
    "github://uritime/urtlog/pull/23",
    "github://heyasa/heyasa/pull/1057",
    "github://heyasa/willmux/pull/1024",
    "github://heyasa/willgui/pull/23",
    "github://heyasa/willman/pull/779",
    "github://heyasa/proxy-llm/pull/16"
  ]
}
---

# Stan wdrożenia urtlog 0.4.0 w repozytoriach Heyasa

<!-- docs:section summary -->
## Cel i rezultat

Realizacja planu z [analizy adapterów warstw](URTLOG_LAYER_ADAPTERS_HEYASA_REUSE.md). Wydanie `0.4.0` (`uritime/urtlog#23`) zawiera `urtlog.instrument` i `urtlog.bridge_kernel`. Wszystkie pięć migracji jest scalonych: trzy repozytoria używają wspólnego jądra wycinka decyzyjnego zamiast własnych kopii, a cztery mogą opcjonalnie zapisywać wywołania REST jako URL / skróty żądania i odpowiedzi / status.

| Repozytorium | Zmiana | PR |
| --- | --- | --- |
| `heyasa` | jądro wycinka + zapis REST (`HEYASA_URTLOG_HTTP=1`) | `#1057` scalony |
| `willmux` | jądro wycinka | `#1024` scalony |
| `willgui` | jądro wycinka + zapis konsoli (`WILLGUI_URTLOG_HTTP=1`) | `#23` scalony |
| `willman` | zapis REST z szablonami tras (`WILLMAN_URTLOG_HTTP=1`) | `#779` scalony |
| `proxy-llm` | zapis żądań i zagnieżdżonego `dispatch` (`PROXY_LLM_URTLOG_HTTP=1`) | `#16` scalony |
| `willcore` | bez zmian (ticket-027) | — |

<!-- docs:section details -->
## Zakres i rozwiązanie

Każdy zapis wymaga osobnej flagi obok `URTLOG_STATE_DIR`, bo rekord to synchroniczny zapis SQLite. Bez flagi, katalogu stanu lub urtlog `>=0.4.0` zachowanie jest niezmienione. Zachowane lokalnie: `resolve_state_dir`, `_load_urtlog` i `bridge_health_summary`, bo działają bez urtlog, oraz `_slug` w willmux i willcore, bo zachowuje wielkość liter w emitowanych URI.

Willcore nie ma dokładnych kopii jądra: inne `resolve_state_dir` (`expanduser().resolve()`), `_slug` bez obniżania liter i `_parse_ts_us` bez odpowiednika. Zamiana zmieniłaby URI `willcore://event/...` już zapisanych rekordów.

Środowiska podniesione z `0.3.0` do `0.4.0` za zgodą właściciela, z kopią plików `0.3.0`: venv heyasa, współdzielona miniconda (produkcyjny `willmux-https`), venvy willmux i willman. Produkcyjny `proxy-llm` używa systemowego interpretera bez urtlog, więc zapis jest tam nieaktywny.

<!-- docs:section validation -->
## Weryfikacja

- Heyasa: pełny zestaw `6662 passed`; obecny kod na `0.4.0` przechodzi `113` testów urtlog.
- Willmux: `89 passed` na `.venv` i `9 passed` na minicondzie; test `test_live_cockpit_decision_emits_urtlog_and_roundtrips_brief` nie przechodzi na `0.3.0`, co uzasadniło aktualizację przed scaleniem.
- Willman: brak nowych błędów; 9 błędów gałęzi występuje też na niezmienionym `main` (tam 14).
- Willgui i proxy-llm: testy przechodzą z urtlog `0.4.0` i bez niego (testy zapisu pomijane).
- Ustalenia procesowe: profil weryfikacji heyasa dopuszcza `heyasa/X.py` tylko ze zmianą `tests/test_X.py`; limit 500 linii obejmuje moduły heyasa i willman; GitHub nie wykonuje sterownika scalania `project/TICKETS.md`, więc gałęzie wymagają lokalnego scalenia `main`.

<!-- docs:section risks -->
## Ryzyka i następny krok

- PyPI: przebieg `45228630477` przeszedł `build-and-verify`, ale publikację odrzucono (`invalid-publisher`). Wymagany Trusted Publisher na pypi.org (`uritime/urtlog`, `publish-pypi.yml`, środowisko `pypi`); potem ponowne `workflow_dispatch` z `publish=true`. Nic nie opublikowano.
- Usługi korzystają z `0.4.0` dopiero po restarcie (`heyasa.service`, `willmux-https`).
- Odłożone: kanoniczny format audytu `mesh_semcod` (zmienia publiczne `list_audit`), minimalna wersja urtlog w `pyproject.toml` heyasa (`>=0.3.0`), adapter CLI `run_command`, MCP `serverInfo.version` nadal `0.3.0`.
- Integracja PHP/JS/TS: [URTLog w PHP, JavaScripcie, TypeScripcie i narzędziach AI](URTLOG_POLYGLOT_INTEROPERABILITY.md).
