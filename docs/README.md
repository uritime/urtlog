# Dokumentacja `uritime/urtlog`

Indeks dokumentacji technicznej i analiz operacyjnych repozytorium `uritime/urtlog`.

## Zapis i weryfikacja operacji

- [Modele do kodu na RTX 4060 z 8 GB VRAM](analysis/rtx4060-code-quantization-2026-12-16.md) — porównanie pięciu wariantów Qwen i Gemma, zajętość pamięci oraz wyniki testów kodu. [Dane pomiarowe](analysis/rtx4060-code-quantization-2026-12-16.report.json).
- [D1 w UriBus i lokalne modele do kodu](analysis/uribus-d1-model-benchmark-2026-12-16.md) — 30 scenariuszy decyzji oraz testy generowania, naprawy i refaktoryzacji kodu dla 31 modeli. [Dane pomiarowe](analysis/uribus-d1-model-benchmark-2026-12-16.report.json).
- [Pochodzenie zdarzeń i adresy wejścia oraz wyjścia](INFORMATION/EVENT_PROVENANCE.md) — jak powiązać obserwację sensora z wykonaniem procesu i odczytać wynik z CLI.
- [Retencja uribus co 12 h i wygasanie archiwów po 3 dniach](FEATURE/URIBUS_RETENTION_ARCHIVE_EXPIRY.md) — `--archive-keep-days`, kotwice łańcucha i jednostki retencji hosta (2026-12-11).
- [Podgląd i zapis w uribus procesów cyklicznych i zaplanowanych](FEATURE/SCHEDULE_INVENTORY.md) — `urtlog.schedule_inventory show|record|units` (2026-12-11).
- [Rozmiar szyny uribus i ochrona pamięci hosta po zawieszeniu 2026-12-11](analysis/uribus-host-memory-2026-12-11.md) — pomiar 2,3 GB → 639 MB, stan wdrożenia i otwarte kroki. [Manifest dowodów](analysis/uribus-host-memory-2026-12-11.report.json).
- [Audyt standardu UriBus (`wellmanifest/uribus`), okna 12 h / archiwum 3 dni oraz współdzielenia stanów ticketów i `project/*/*` przez URN/URL](analysis/uribus-storage-ticket-state-standard-audit-2026-12-13.md) — pomiary żywego stanu (69% sztorm `approval/register`, `--max-events 5000` skracający 12 h do ~20 min), rozbieżności specyfikacji i docelowa architektura 3-warstwowa (2026-12-13).
- [Architektura warstwy decyzji i delegacji w UriBus opartej o rekordy `CONTRACT`, poświadczenia człowieka (`PersonAuth`/`TellMesh`/`Lockerless`) i wykonanie w `cotutorial`](analysis/uribus-contract-decision-delegation-cotutorial-2026-12-13.md) — model dwupłaszczyznowy, schemat mandatu `uritime.contract-mandate/v1`, cykl życia `PROPOSE`→`RATIFY`→`EXECUTE`→`REVOKE`, 8-punktowa bramka fail-closed, 10 luk w kodzie i 4-falowy plan wdrożenia (2026-12-13).
- [UriBus: Audyt ekosystemu autonomii, analiza TRIZ, wyszukiwanie rozwiązań (`d1:3b` + `deepseek-v4.1-flash-1017`), roadmapa sprintów i lista pytań decyzyjnych](analysis/uribus-schema-resilient-autonomy-triz-d1-roadmap-2026-12-14.md) — żywy audyt usług (`oqllm`, `opencode`, `tillm`, `koru`, `willman`, `heyasa`, `planfile`, `uri-pot/*`), tabela sprzeczności TRIZ, kaskada konformalna `d1:3b -> deepseek-1017`, roadmapa 4 sprintów ([planfile YAML](analysis/uribus-autonomy-sprints-2026-12-14.planfile.yaml)) i 12 pytań decyzyjnych (2026-12-14).
- [Test SDK w aplikacji i zadaniu CI](analysis/sdk-reuse.md) — powtarzalny pomiar dwóch producentów i weryfikacji łańcucha. [Manifest dowodów](analysis/sdk-reuse.report.json).
- [Readback łączności węzła `heyasa-mini-pc` dla pilotażu `pilot-2n` (`PLF-44697`)](analysis/pilot-2n-node2-connectivity.md) — lokalna diagnostyka tunelu `heyasa-mini-pc-urtlog-tunnel.service` (`exit 255`, rozbieżność `.69` vs `.70`, przeterminowany `mesh-peer-observation.json` i brak `heyasa-mesh-register.service`).

## Architektura i refaktoryzacja

- [Rejestr dostępnych opcji: urtlog, TellMesh, OQLLM a standardy wellmanifest](analysis/capability-registry-standard.md) — jak powstaje rejestr usług, oprogramowania, urządzeń, danych, dostępów i operacji; brak jednego standardu w `wellmanifest/*` i propozycja `wellmanifest/registry` (2026-12-01).
- [Architektura `uritime/urtlog`](ARCHITECTURE.md) — model `URT x URI x URN_IN x URN_OUT`, rejestr POA i dwutrybowy DSL dla Heyasa.
- [Plan ekstrakcji warstwy TellMesh na bazie urtlog i evops](REFACTORING/TELLMESH_EVOPS_URTLOG_EXTRACTION.md) — granica domen `oqllm`/`tellmesh`/`heyasa`, wzorce z `urtlog` i `evops` oraz kolejność migracji.

## Analizy (`docs/ANALYSIS/`)

- [Jak URTLog potwierdza doręczenie po przerwaniu procesu nadawcy](ANALYSIS/PILOT_2N_RECONCILIATION.md) — cztery odczyty dwóch lokalnych dzienników i granice dowodu doręczenia.
- [UriBus PLAN/LOG a praca autonomii](ANALYSIS/URIBUS_PLAN_LOG_AUTONOMY_COVERAGE.md) — magistrala rozlicza 999/999 planów (mediana 15 ms), ale kampanie willmana, `coding-agent` i Planfile ją omijają, a 15 520 pustych dzierżaw `device/queue/lease` na dobę to większość ruchu; lista poprawek (2026-12-03).
- [Obciążenie hosta nvidia, procesy zombie i opóźnienia zaplanowanych zadań Heyasa](ANALYSIS/NVIDIA_HOST_LOAD_AND_SCHEDULED_TASK_LATENCY.md) — audyt obciążenia (`loadavg 105.04 -> 43.70` po zatrzymaniu 22 osieroconych kontenerów labu), `24` procesów `<defunct>`, pętli `safetytwin-agent` oraz porównanie szybkiej warstwy URTLog/Mesh (`<1 s`) i wolnej pętli `heyasa.service` (2026-11-30).
- [Ewaluacja offline doradcy D1 na zapisanych decyzjach Heyasa i Willman](ANALYSIS/D1_ADVISOR_RECORDED_REPLAY_EVAL.md) — powtórka offline modelu `d1:3b` na `NVIDIA GeForce RTX 4060` (PLF-29707, 2026-11-22).
- [Pomiar produkcyjny trybu shadow D1 oraz próba diagnostyczna URI Jetsona (`PLF-011`)](ANALYSIS/D1_SHADOW_PRODUCTION_AND_JETSON_READONLY_EVAL.md) — telemetria produkcyjna `heyasa` (`PLF-29702`) i bezpieczna sonda read-only blokady `PLF-008` (2026-11-22).
- [Adaptery warstw urtlog (HTTP, CLI, funkcje) i reużycie w ekosystemie Heyasa](ANALYSIS/URTLOG_LAYER_ADAPTERS_HEYASA_REUSE.md) — krotka `LOG` jako zapis żądań API, komend shell i wywołań funkcji/klas; mapa reużycia w repozytoriach `heyasa` (2026-11-23).
- [URTLog w PHP, JavaScripcie, TypeScripcie i narzędziach AI](ANALYSIS/URTLOG_POLYGLOT_INTEROPERABILITY.md) — zweryfikowany zapis z trzech języków, wspólny kontrakt JSON, odczyt przez Heyasa i kolejność wdrożenia MCP oraz OTLP (PLF-29780).
- [Stan wdrożenia urtlog 0.4.0 w repozytoriach Heyasa](ANALYSIS/URTLOG_ADOPTION_STATUS_HEYASA.md) — wspólne jądro wycinka i opcjonalny zapis wywołań REST w heyasa, willmux, willgui, willman i proxy-llm; blokada publikacji na PyPI (2026-11-23).
