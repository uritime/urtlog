---
{
  "schema": "wellmanifest.docs/document/v1",
  "id": "uribus-schema-resilient-autonomy-triz-d1-roadmap-2026-12-14",
  "kind": "analysis",
  "version": 1,
  "title": "UriBus: Audyt ekosystemu autonomii, analiza TRIZ, wyszukiwanie rozwiązań (d1:3b + DeepSeek-1017), roadmapa sprintów i lista pytań decyzyjnych",
  "status": "draft",
  "owner": "uritime/urtlog",
  "created": "2026-12-14",
  "updated": "2026-12-14",
  "review_after": "2027-01-14",
  "source_revision": "7959aa356a49813331c34c3722fd73d51a701ed8",
  "scope": "repository",
  "affected_repositories": [
    "uritime/urtlog",
    "uritime/uribus",
    "oqllm/api",
    "semcod/archpat",
    "autogrammar/tillm",
    "uri-pot/triz",
    "uri-pot/uritask",
    "uri-pot/uribench",
    "uri-pot/uriportal"
  ],
  "evidence": [
    "https://github.com/uritime/urtlog/pull/250",
    "https://github.com/uritime/uribus/pull/20",
    "https://github.com/oqllm/api/pull/74",
    "https://github.com/semcod/archpat/pull/12"
  ]
}
---

# UriBus: Audyt ekosystemu autonomii, analiza TRIZ, wyszukiwanie rozwiązań (`d1:3b` + `deepseek-v4.1-flash-1017`), roadmapa sprintów i lista pytań decyzyjnych

<!-- docs:section question -->
## Pytanie

Jak zestroić ekosystem autonomii (`koru`, `willman`, `willmux`, `tillm`, `opencode`, `planfile`, `heyasa`, `oqllm`, `uri-pot/*`) wokół odpornej na dryf schematów magistrali `UriBus`, wykorzystując metodologię TRIZ (`wellmanifest/triz` + `uri-pot/triz`) oraz hybrydowe wyszukiwanie rozwiązań łączące szybki beztokenowy model decyzyjny `d1:3b` z modelem rozumującym `deepseek-v4.1-flash-1017` (OpenRouter / OQLLM), aby przywrócić ciągły postęp autonomiczny i bezpiecznie przyjmować obce repozytoria bez narzuconych standardów?

<!-- docs:section scope -->
## Zakres

Analiza oraz plan wielosprintowy obejmują stan ekosystemu zbadany na żywo dnia `2026-12-14`:

- Szyna i adaptery: `uritime/urtlog` (`main` @ `7959aa35`, po PR #250 / `ticket-235`), `uritime/uribus` (`main` @ `de70f76`, po PR #20 / `ticket-012`), `oqllm/api` (`main` @ `1901853`, po PR #74 / `ticket-064`), `semcod/archpat` (`main` @ `1800c22`, po PR #12 / `ticket-008`).
- Warstwa delegacji i orkiestracji: `autogrammar/tillm`, `opencode` (`v1.19.6`), `semcod/koru`, `paxlet-com/willman` (`v0.3.8`), `paxlet-com/willmux`, `semcod/planfile`, `paxlet-com/heyasa`.
- Warstwa TRIZ, benchmarkingu i konformizmu: `wellmanifest/triz`, `uri-pot/triz`, `uri-pot/uribench`, `uri-pot/uritask`, `uri-pot/uriportal`, `wellmanifest/scope`, `wellmanifest/docs`.

<!-- docs:section method -->
## Metoda

1. **Inwentaryzacja runtime vs `main`** — sondy HTTP (`/health`, `/v1/models`, `/v1/uribus/status`), `systemctl --user`, `koru --doctor`, `willman nodes`, `oqllm-deepseek-1017-probe` oraz uruchomienia `opencode run --pure`.
2. **Analiza sprzeczności TRIZ** — bezpośrednie odczyty z `uripot_triz.standard.bridge_signal()` opartego na `wellmanifest/triz` (`39` parametrów Altszullera, `40` zasad wynalazczych, `36` komórek macierzy sprzeczności, `4` wymiary separacji fizycznej, `38` reguł mostu awarii).
3. **Przegląd metod SOTA (2025–2026)** — *Split-Conformal Prediction* i *Set-Size Deferral* dla kaskad `d1:3b -> LLM`, multi-agent *TRIZ-LLM* (*TRIZBench*), *Tolerant Reader* + *Event Upcasting* oraz pętle samonaprawy *MAPE-K* z zamkniętą destylacją zwrotną.
4. **Deklaratywna roadmapa Planfile** — towarzyszący plik [uribus-autonomy-sprints-2026-12-14.planfile.yaml](uribus-autonomy-sprints-2026-12-14.planfile.yaml) z podziałem na 4 sprinty i mierzalne kryteria akceptacji.

<!-- docs:section evidence -->
## 1. Audyt żywego ekosystemu autonomii (`2026-12-14`)

| Komponent / Usługa | Adres / Wersja | Stan obserwowany na żywo | Wykryte luki i rozjazdy |
| :--- | :--- | :--- | :--- |
| **`oqllm-proxy` (`oqllm-local`)** | `http://127.0.0.1:11437` (`v0.8.8`) | `healthy`, `116` modeli (`deepseek-v4.1-flash-1017`, `d1:3b`), `oqllm-deepseek-1017-probe` → HTTP `200 OK` | `deepseek-v4.1-flash-1017` jest modelem rozumującym; przy `max_tokens < 512` cały budżet trafia do `reasoning_content`, co zwraca pusty `content` i `502` w SubLLM. |
| **`opencode`** | `v1.19.6` (`/snap/opencode`) | `opencode run --pure -m openrouter/deepseek/deepseek-v4.1-flash-1017` wykonuje się poprawnie | W `~/.config/opencode/opencode.json` lokalny wpis `oqllm/deepseek-v4.1-flash-1017` ma `"tool_call": false`; reguły SubLLM nie mają sufiksu `-1017`. |
| **`autogrammar/tillm`** | `v0.1.44` (`tillm`) | Moduły Pythona ładują się poprawnie | Brak dostawcy `oqllm` (`:11437`) w `providers_registry.py`; `cli.py` wywołuje `bootstrap_project_env()` (`env2llm` rekurencyjny `glob`) przed `clients`/`providers`, co zawiesza podkomendy read-only w katalogach parasolowych; pomija `openrouter` dla `opencode` bez zmiennej środowiskowej. |
| **`semcod/koru`** | `koru --doctor` | `c2004-koru-autonomous.service` i `koru-lane-*.service` (`opencode`) aktywne | `planfile CLI 0.1.129` na `PATH` przesłania `import planfile 0.1.127`; w `urtlog` brakuje `policy.yaml` / `koru.yaml`. |
| **`willman-hub` (`nvidia-hub`)** | `http://127.0.0.1:8780` (`v0.3.8`) | `ready`, `3/3` workerów, `3` węzły online (`nvidia-hub`, `orin-13` `oqllm-proxy:0.8.7`, `willmos-70`), `KORU_TILLM_CLIENT=opencode` | Przypięty `intake` używa katalogu `paxlet-com-extension-20261116-forge`, podczas gdy `subactor-coding-agent` używa `dockuri-paxlet-20261120-maskservice`; żaden nie dopuszcza repozytoriów `uri-pot/*`; wygasły shim `/tmp/...` w `willman-node`. |
| **`heyasa`** | `http://127.0.0.1:7080` | Most `urtlog_bridge` aktywny (`75` handlerów, konwersja `1.0`), połączona z `willman` | Status `degraded` (`VELOCITY_DEGRADED`: `0/12` ukończonych zadań, `495` otwartych kandydatów, `45` incydentów w `awaiting_rule`, `74` odroczenia `coding-agent`). |
| **`planfile` centralny** | `http://127.0.0.1:18769` (`v0.1.129`) | `/health` `ok`, `urtlog_bridge.urtlog_importable=true` | `urtlog_bridge.enabled=false`; `/tickets/discovery?mode=queue&queue=coding-agent` zwraca HTTP `503 ticket_index_stale` (~81.6% CPU, ~3.88 GB RSS). |
| **`uritime-urtlog-api`** | `http://127.0.0.1:18799` | `/health` `ok`, `75` handlerów (`proc://uribus/decision/d1` aktywny) | **Runtime drift**: działający proces nadal ma `75` handlerów sprzed PR #250 (nowe trasy `scope/standards/*`, `ticket/preprocess`, `audit/fluctuations` czekają na fast-forward checkoutu runtime i restart usługi). |
| **`uri-pot/triz` + `wellmanifest/triz`** | `v0.3.0` (`uripot-triz-advisor.timer` co 15m) | `39` parametrów, `40` zasad, `36` komórek macierzy, `38` reguł mostu, walidacja `TRIZ-AUTH-001` i `TRIZ-IFR-001` | Etap 1 audytu gotowości `PARTIAL` (`10.87%` pokrycia kodów w UriBus), etap 3 `PARTIAL_BLOCKED` (`45` `awaiting_rule`); brak konformalnego scorera `d1:3b` w CLI; otwarty `PLF-005` (`manifest.lock.json`). |
| **`uri-pot/{uribench,uritask,uriportal}`** | `uribench :18795`, `uriportal :8080` | `uribench` (`26` przebiegów, `6/9` klas anomalii, `quality_first`) działa na żywo | `uribench` ma niezatwierdzone artefakty `runs/cont-20261214-*` i brak `manifest.lock.json`; `uritask` nie ma `.governance/` ani `.planfile/`; `uriportal` utrzymuje `13` otwartych worktree. |

<!-- docs:section facts -->
## 2. Analiza TRIZ (`wellmanifest/triz` + `uri-pot/triz`)

Bezpośrednia konsultacja bazy `wellmanifest/triz` przez `uripot_triz.standard.bridge_signal()` ujawnia pięć głównych sprzeczności technicznych i fizycznych blokujących autonomię:

| Kod sygnału | Parametr poprawiany vs pogarszany | Zasady wynalazcze (macierz 1973) | Separacja fizyczna i Ideal Final Result (IFR) |
| :--- | :--- | :--- | :--- |
| **`QUALIFICATION_DRIFT` / `URIBUS_REST_RUNTIME_DRIFT`** | `(35)` Zdolność adaptacji vs `(27)` Niezawodność | `35` (Zmiana parametrów), `13` (Odwrotność), `8` (Przeciwwaga), `24` (Pośrednik) | **Rozdzielenie całości od części**: kanoniczny rdzeń obwiedni (`ticket-envelope/v1`, rdzeń bezpieczeństwa niezmienny) oddzielony od bezstratnego `preserved_extensions` oraz reguł `scope://<domain>/<org>/<project>[/<workspace>[/<user>]]`. **IFR**: zmiana formatu zewnętrznego repozytorium nigdy nie przerywa potoku i sama generuje propozycję adaptera. |
| **`AUTONOMY_VELOCITY_STALL`** | `(39)` Wydajność vs `(37)` Złożoność sterowania | `35` (Zmiana parametrów), `18` (Drgania), `27` (Tania krótkotrwałość), `2` (Wydzielenie) | **Separacja w czasie**: szybkie decyzje routingu i klasyfikacji wykonuje lokalny beztokenowy `d1:3b` (`~30–300 ms`), a wolny model rozumujący (`deepseek-v4.1-flash-1017`) uruchamia się wyłącznie przy niejednoznaczności konformalnej. **IFR**: `0` tokenów i `<50 ms` dla spraw oczywistych, pełna moc rozumowania tylko dla przypadków niepewnych. |
| **`LIM-GOVERNANCE-009`** | `(35)` Zdolność adaptacji vs `(36)` Złożoność urządzenia | `15` (Dynamika), `29` (Pneumatyka/bufor), `37` (Rozszerzalność), `28` (Zastąpienie mechaniki) | **Separacja warunkowa (`upon_condition`)**: brak wymogu obecności `wellmanifest` w obcym repozytorium — zamiast tego warstwa adaptacyjna nakłada konfigurowalny profil `wellmanifest/scope` z twardym dolnym ogranicznikiem (`grants_merge_authority=false`, zero sekretów). **IFR**: użytkownik wnosi własne konwencje w obcym repo, a bezpieczeństwo pozostaje matematycznie niezmienne. |
| **`LIM-CONTEXT-007`** | `(39)` Wydajność vs `(24)` Utrata informacji | `13` (Odwrotność), `15` (Dynamika), `23` (Sprzężenie zwrotne), `35` (Zmiana parametrów) | **Rozdzielenie całości od części**: duże załączniki (`>4096 B`) odkładane są do `UrnVault` z referencją `urn:`, a do kontekstu LLM trafia tylko zwięzły `ticket_brief` + `drift_signals`. **IFR**: `0 B` surowych logów w promptach przy `100%` zachowania dowodów. |
| **`STALE_OBSERVATION_BACKLOG`** | `(38)` Poziom automatyzacji vs `(27)` Niezawodność | `5` (Łączenie), `12` (Ekwiotencjalność), `35` (Zmiana parametrów), `26` (Kopiowanie) | **Separacja warunkowa**: automatyczne wygaszanie / kwantyfikacja zaległych incydentów `awaiting_rule` przez filtr okna czasowego i priorytetyzację świeżego dryfu zamiast głodzenia kolejki. **IFR**: bieżący audyt fluktuacji widzi bieżącą regresję w `<60 s`, niezależnie od historycznego długu. |

<!-- docs:section hypotheses -->
## 3. Research SOTA (2025–2026): Wyszukiwanie najlepszych rozwiązań z LLM i `d1:3b`

Na podstawie aktualnych prac badawczych (*Conformal Cascades / Set-Size Deferral*, *TRIZBench* / wieloagentowe TRIZ-LLM, *Tolerant Reader + Event Upcasting*, *MAPE-K Self-Healing Contracts*, *RouteNLP closed-loop distillation*) proponujemy czterostopniowy mechanizm decyzyjny w `UriBus`:

1. **Split-Conformal Prediction & Set-Size Deferral (`d1:3b -> deepseek-v4.1-flash-1017`)**:
   - Zamiast arbitralnych progów pewności (`p >= 0.55`), które dla surowych predykcji małych modeli są źle skalibrowane, liczymy kwantyl niekonformalności $\hat{q}_{1-\alpha}$ na oknie kalibracyjnym z `UrtLogStore`:
     $$\hat{q} = \text{Quantile}\left(\{1 - p_i(y_i^*)\}_{i=1}^n,\; \frac{\lceil (n+1)(1-\alpha) \rceil}{n}\right)$$
   - Dla nowego zdarzenia dryfu `d1:3b` (zero-token forward pass na `/v1/decide`) zwraca rozkład prawdopodobieństwa opcji + obowiązkowe klasy wstrzymania (`CLARIFY`, `NO_MATCH`, `PLAN_REQUIRED`). Budujemy zbiór konformalny $C(x) = \{y : 1 - p(y|x) \le \hat{q}\}$.
   - **Reguła kaskady**:
     - $|C(x)| = 1$ oraz $y \notin \{\text{CLARIFY}, \text{NO\_MATCH}, \text{PLAN\_REQUIRED}\}$ → **Akceptacja `$0` z gwarancją błędu $\le \alpha$** (ścieżka `d1_singleton`).
     - $|C(x)| > 1$, $|C(x)| = 0$ lub zbiór zawiera opcję wstrzymania → **Eskalacja wyłącznie zawężonego zbioru opcji $C(x)$** do `deepseek-v4.1-flash-1017` (`max_tokens >= 512`) przez `http://127.0.0.1:11437/v1/chat/completions` (ścieżka `escalate_deepseek_1017`).
   - Daje to **40–80% redukcji kosztów/latencji** względem odpytywania dużego LLM w każdej sprawie, przy zachowaniu formalnej granicy ryzyka.

2. **Czteroetapowe wyszukiwanie TRIZ + LLM o minimalnym koszcie**:
   - *Etap 1 (`$0`, deterministyczny)*: `uripot_triz.standard.bridge_signal()` mapuje anomalię (`ERROR_RATE_SPIKE`, `SCHEMA_DRIFT_CLUSTERING`, `TRAFFIC_STORM_SURGE`, `PERSISTENT_LONG_TERM_DEGRADATION`) na parę sprzecznych parametrów Altszullera oraz wymiar separacji fizycznej.
   - *Etap 2 (`d1:3b`, `<300 ms`)*: `uripot_triz.d1_scorer.score_triz_principles_with_d1()` ocenia kandydackie zasady wynalazcze bez generowania tokenów i wyznacza zbiór konformalny $C(x)$.
   - *Etap 3 (`deepseek-v4.1-flash-1017`, warunkowo gdy $|C(x)| \ne 1$)*: trzy wyspecjalizowane role (*Analityk Sprzeczności* → *Nawigator Macierzy TRIZ* → *Syntezator Kontraktów*) generują konkretny patch `scope://` (`field_aliases`, `state_aliases`, regułę upcastingu lub wariant architektoniczny).
   - *Etap 4 (Bramka formalna)*: `semcod/archpat` weryfikuje `FIT-CQRS-001..007`, a `uri-pot/uribench` porównuje kandydatów w trybie `quality_first` (`authority: ADVISORY`, zero automatycznego nadawania uprawnień merge/lease).

3. **Ciągła pętla doskonalenia MAPE-K i zamknięta destylacja (`UrtLogStore` → `wellmanifest/scope`)**:
   - **Monitor**: ciągły audyt porównuje okno krótkie (`60 min`) z długim (`24 h`) z filtrem po `scope_uri` i `event_type`.
   - **Analyze**: klasyfikuje fluktuacje i klastry dryfu (`drift_fields`, nieznane stany) przy użyciu wzorca *Tolerant Reader + Lossless Upcasting*.
   - **Plan**: generuje kandydackie patche standardów (`suggested_scope_adaptations`) na odpowiednim szczeblu hierarchii (`org` / `project` / `workspace` / `user`), nigdy nie nadpisując niezmiennego rdzenia bezpieczeństwa.
   - **Execute (za zgodą / polityką)**: zatwierdzone patche zasilają profil `wellmanifest/scope`, a logi eskalacji LLM stają się zestawem kalibracyjnym dla kolejnego kroku destylacji / rekalibracji $\hat{q}$.

<!-- docs:section limitations -->
## 4. Roadmapa wielosprintowa (Sprint 1–4)

Pełny zapis maszynowy znajduje się w [uribus-autonomy-sprints-2026-12-14.planfile.yaml](uribus-autonomy-sprints-2026-12-14.planfile.yaml).

- **Sprint 1 (`current` — Stabilizacja ścieżki agentowej & Kaskada Konformalna)**:
  1. `TILLM-OQLLM-001` (`autogrammar/tillm`): dodanie lokalnego dostawcy `oqllm` (`http://127.0.0.1:11437/v1`, domyślny model `deepseek-v4.1-flash-1017`) oraz pomijanie skanowania `env2llm` dla komend read-only (`clients`, `providers`, `provider`, `nlp`, `validate`).
  2. `TRIZ-D1-001` (`uri-pot/triz`): moduł `d1_scorer.py` ze split-konformalnym kwantylem i podkomendą CLI `uripot-triz score-d1`.
  3. `URTLOG-CONF-001` (`uritime/urtlog`): moduł `uribus_conformal_cascade.py` (kaskada `d1:3b` → `deepseek-v4.1-flash-1017` z `max_tokens >= 512` i ścieżką `fail-open`).
- **Sprint 2 (`backlog` — Ciągły audyt fluktuacji, adaptacja `scope://` i higiena Planfile)**:
  1. `URTLOG-AUD-002` (`uritime/urtlog`): cykliczny timer/daemon ciągłego audytu fluktuacji + `proc://uribus/scope/standards/propose` (tryb `advisory` z ratyfikacją).
  2. `INFRA-PF-001`: eliminacja przesłaniania `planfile 0.1.129 vs 0.1.127`, diagnostyka `503 ticket_index_stale` w `:18769` i czyszczenie zaległych incydentów `awaiting_rule` w `willman`/`heyasa`.
  3. `OPENCODE-SUBLLM-001`: wyrównanie polityk SubLLM dla `deepseek-v4.1-flash-1017` oraz naprawa deklaracji `"tool_call"` / profilu transportowego w `opencode`.
- **Sprint 3 (`planned` — Konwergencja bramy OQLLM i włączenie `uri-pot/*`)**:
  1. `OQLLM-TRIZ-001` (`oqllm/api`): endpointy `/v1/uribus/triz/bridge` i `/v1/uribus/decision/cascade` z parytetem OpenAPI + ASGI + Plesk PHP.
  2. `URIPOT-GOV-001` (`uri-pot/uritask`, `uri-pot/uribench`, `uri-pot/triz` `PLF-005`): adopcja `.governance/manifest.lock.json` i rejestracja w katalogu `coding-agent` + porządki `uriportal` (`13` worktree).
  3. `RUNTIME-ROLLOUT-001`: wdrożenie scalonego `uritime/urtlog` i `oqllm/api` na żywe usługi `:18799` i bramę produkcyjną.
- **Sprint 4 (`planned` — Zamknięta pętla destylacji i kalibracja wielowęzłowa)**:
  1. Kalibracja split-konformalna na historycznych decyzjach `UrtLogStore` (auto-tuning $\hat{q}$ per `scope_uri`).
  2. Rozszerzenie `uribench` z `6/9` do `9/9` klas anomalii oraz spięcie kalibracji z węzłem GPU `orin-13` (`oqllm-proxy:0.8.7`).

<!-- docs:section recommendations -->
## 5. Lista 12 pytań decyzyjnych do właściciela (z rekomendacją domyślną)

### A. Runtime, kolejki i rozjazdy wdrożeń
1. **Czy zrestartować i zaktualizować lokalne checkouty runtime dla `uritime-urtlog-api.service` (`:18799`) oraz bramki `oqllm/api` od razu po przejściu testów w Sprint 1?**
   - *Rekomendacja*: **Tak (kontrolowany reload z automatycznym smoke testem `/v1/uribus/status`)**, bo obecnie `:18799` ma tylko `75` starych handlerów i nie wystawia nowych tras PR #250.
   - *Ryzyko/Kompromis*: chwilowy restart usługi (~1–2 s); alternatywą jest ręczne okno wdrożeniowe po zakończeniu Sprintu 2.
2. **Jak uzdrowić centralny serwer Planfile (`:18769`, `ticket_index_stale`) i rozjazd katalogów `willman intake` (`paxlet-com-extension-20261116`) vs `subactor-coding-agent` (`dockuri-paxlet-20261120`)?**
   - *Rekomendacja*: **Zunifikować oba na jednym przypiętym katalogu i odświeżyć indeks SQLite/YAML po zredukowaniu historycznego backlogu `awaiting_rule` (`45`)**, zanim zwiększymy limit równoległych workerów.
3. **Czy repozytoria `uri-pot/{triz,uribench,uritask,uriportal}` mają zostać dopisane do `CODING_AGENT_MANAGED_REPOSITORY_CATALOG`, czy obsługiwane lokalnie przez tory `koru-lane-*`?**
   - *Rekomendacja*: **Wpiąć `uri-pot/triz` i `uri-pot/uribench` do centralnego katalogu po domknięciu `PLF-005` (`manifest.lock.json`)**, a dla `uri-pot/uritask` najpierw przyjąć `.governance/` i `.planfile/`.

### B. Standaryzacja `wellmanifest/scope` w obcych repozytoriach (bez narzuconych standardów)
4. **Jaką domyślną politykę walidacji ustawić dla zupełnie nowych repozytoriów spoza `wellmanifest/*` (`tolerant_upcast` vs `strict_quarantine`)?**
   - *Rekomendacja*: **`tolerant_upcast` jako domyślny start dla nowych scope'ów `scope://<domain>/<org>/<project>`**, z opcjonalnym podniesieniem do `strict_quarantine` w profilu projektu po 14 dniach bez nowych `drift_fields`.
5. **Kto ma prawo nadpisywać konwencje na poziomach `workspace` i `user` (np. własne `field_aliases` lub `state_aliases` użytkownika)?**
   - *Rekomendacja*: **Pełna swoboda użytkownika w warstwie `workspace`/`user` pod warunkiem twardego wymuszenia niezmiennego rdzenia bezpieczeństwa (`grants_merge_authority=false`, zero sekretów, zakaz zmian w `IMMUTABLE_FORBIDDEN_URI_PATTERNS`)**.
6. **Jak daleko ma sięgać automatyczna adaptacja wykrytych aliasów z ciągłego audytu fluktuacji?**
   - *Rekomendacja*: **Zapisywać propozycję w `PROC` (`proc://uribus/scope/standards/propose`) i aktywować automatycznie tylko na poziomie `sandbox`/`workspace` przy powtarzalności `>= 5` i pewności konformalnej `d1:3b` (`|C(x)| = 1`)**, natomiast poziom `org`/`project` wymagać musi akceptacji właściciela.

### C. Kaskada konformalna `d1:3b` → `deepseek-v4.1-flash-1017`
7. **Jaki docelowy poziom ryzyka błędu ($\alpha$) przyjąć w split-conformal prediction dla eskalacji z `d1:3b` do `deepseek-v4.1-flash-1017`?**
   - *Rekomendacja*: **$\alpha = 0.10$ dla standardowego triażu dryfu i $\alpha = 0.05$ dla decyzji wpływających na kontrakty lub politykę bezpieczeństwa** (mniejsze $\alpha$ częściej eskaluje niejednoznaczne zbiory do `deepseek-v4.1-flash-1017`).
8. **Jaką drogą `opencode` i `tillm` mają wywoływać `deepseek-v4.1-flash-1017` przy zadaniach wymagających narzędzi (`tool_call`)?**
   - *Rekomendacja*: **Domyślnie `openrouter/deepseek/deepseek-v4.1-flash-1017` dla pełnej pracy agentowej `opencode` (narzędzia + edycja plików)** oraz lokalna bramka `oqllm` (`:11437`, `max_tokens >= 512`) dla jednokrokowych eskalacji JSON bez tool-call, do czasu włączenia pełnego proxy tool-calling w `:11437` / `opencode.json`.
9. **Jaką minimalną rezerwę kalibracyjną przyjąć dla nowych repozytoriów (`cold start`) zanim zbierze się $n \ge 30$ próbek w `UrtLogStore`?**
   - *Rekomendacja*: **Dziedziczyć zbiór kalibracyjny ze szczebla nadrzędnego `scope://<domain>/<org>` (lub konserwatywne $\hat{q}_0 = 0.35$)**, zamiast ufać surowym progom `p >= 0.55`.

### D. TRIZ i ciągłe doskonalenie
10. **Czy automatyczna analiza TRIZ (`uripot_triz`) ma uruchamiać się na każdym wykrytym klastrze anomalii w oknie krótkim (`60 min`), czy tylko po przekroczeniu progu kosztu/powtarzalności?**
    - *Rekomendacja*: **Natychmiastowy `$0` `bridge_signal()` + `d1:3b` dla każdej anomalii; kosztowna synteza 3-agentowa TRIZ-LLM wyłącznie po `>= 3` powtórzeniach w oknie `60 min` lub `quarantine_rate > 0.05`**.
11. **Czy propozycje TRIZ wygenerowane podczas nocnej/cyklicznej pętli powinny tworzyć automatycznie tickety `Planfile` w `backlog` danego repozytorium?**
    - *Rekomendacja*: **Tak, z kontraktem `TicketProposalV1` i deduplikacją po `code + scope_uri + contract_sha`**, nigdy bezpośrednio w kolejce natychmiastowej `coding-agent` bez kwalifikacji gotowości.

### E. Limity hosta, koszty i publikacja
12. **Jakie twarde limity budżetowe i obciążenia hosta ustawić przy równoległej delegacji agentów (`opencode` / `koru` / `willman`)?**
    - *Rekomendacja*: **Zgodnie z `wellmanifest/nolimits`: wstrzymać nowe eskalacje `deepseek-v4.1-flash-1017` po przekroczeniu budżetu w `semcod/costs`, utrzymywać limit równoległych workerów `<= 3` gdy `load_per_cpu > 3.0`, oraz traktować lokalne `d1:3b` i deterministyczne naprawy (`fixos`, `testless`) jako warstwę priorytetową zero-kosztową**.
