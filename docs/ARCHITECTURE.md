# Architektura `uritime/urtlog`: Jednolita Baza Zdarzeń w Czasie, Bezpieczeństwo URI/URN i Dwutrybowy DSL dla Heyasa

## 1. Dlaczego asystent Heyasa obecnie się gubi (diagnoza istniejącego stosu)

Analiza repozytoriów w `/home/tom/github/*` wykazała, że wiedza operacyjna jest dziś rozproszona między pięć niespójnych silosów:

| System | Co dziś zapisuje | Dlaczego Heyasa traci kontekst |
|---|---|---|
| `heyasa` (`urievents.sqlite3`) | Płaska tabela `uri_events` (`42 518` wierszy), `source_stream_cursors=0`, `imported_source_events=0` | Brak typowanego `URT` (`interval`/`rate`/`relative`), brak rozdzielenia `URN_IN` i `URN_OUT`, brak ACL per użytkownik/agent, brak importu zdarzeń z `monag`/`diagit`/`reflex`. |
| `semcod/monag` | Obserwacje aktywnych procesów agentów, worktree i czatów (`autodiag_store`, `monag.resume/v1`) | Oddzielny format od `urievents`; brak wiązania przyczynowego z przyszłymi intencjami i raportami `diagit`/`reflex`. |
| `semcod/diagit` | Niemutowalne zdarzenia protobuf + projekcja SQLite CQRS (`runs`, `findings`, `control_plans`, `diagit://`) | Wyniki audytu floty Git są osobno od historii wykonań `willman`/`heyasa` i od powtarzalnych awarii `reflex`. |
| `subactor/reflex` | Znormalizowane `reflex.observation/v1` + grupowane fingerprinty i propozycje `reflex.analysis/v1` | Propozycje naprawcze nie trafiają jako spójne `PLAN` do osi czasu z referencjami wejścia/wyjścia. |
| `uritime/*` (`urt`, `urt-records-proposal-0.1.0`, `autodo`, `autonom`) | Świetne, normatywne kontrakty `URT v1`, `URT Record v1` (CloudEvents + `ni:///sha-256;...`) i plan CQRS/ES | Brak jeszcze jednej, lekkiej, indeksowanej projekcji czasu i lineage spinającej wszystkie powyższe źródła i dającej Heyasie 1-milisekundowy `brief`. |

---

## 2. Jak połączyć `uritime/*`, `monag`, `diagit`, `reflex` i `dockuri`/`paxlet`/`taskand`

### 2.1. Kanoniczna 4-krotka (`URT × URI × URN_IN × URN_OUT`)

Zgodnie z propozycją użytkownika oraz profilem `uritime/urt` v1 i `urt-records-proposal-0.1.0`:

| Segment | Składniki | Rola |
|---|---|---|
| **`URT(at, range, step, anchor)`** | czas punktowy `at` (UTC mikrosekundy), zakres `[start, end)`, odstęp `step=PT<n>S`, opcjonalna kotwica `anchor` | Rozdziela *kiedy zdarzenie zaszło* (`LOG`) od *kiedy ma zajść* (`PLAN`), z pełną kompatybilnością z `urt:v1:instant:` / `urt:v1:interval:`. |
| **`URI(proces, akcja, usługa)`** | `scheme://service/process/action?params` | Stabilny adres operacji niezależny od języka implementacji (Python, Node, Rust, Bash, usługa HTTP). |
| **`URN_IN(...)`** | `urn:...` / `ni:///sha-256;...` (lista z rolami i poziomem wrażliwości) | Niemutowalna referencja danych wejściowych (lub planowanego wejścia z poprzedniego kroku DAG). |
| **`URN_OUT(...)`** | `urn:...` / `ni:///sha-256;...` | Referencja faktycznego wyniku (`LOG`) albo zadeklarowanego przyszłego artefaktu (`PLAN`, `planned=true` — nigdy nie mylonego z dokonanym faktem!). |

### 2.2. Rola `dockuri`, `paxlet` i `taskand` w wielojęzycznym adresowaniu URI

Każdy z tych trzech projektów wnosi inną, komplementarną warstwę adresowania:

1. **`dockuri/paxlet` (Tożsamość przenośnej zdolności — `urn:paxlet:<ns>:<name>`):**
   - Pakuje zasoby + akcje + deklarację `permissions` + `provenance` w przenośną jednostkę niezależną od hosta.
   - Lokalny resolver (`registry/local.json`) tłumaczy `urn:paxlet:...` na konkretny lokalizator `URI` w wybranym języku (Python/Node/shell) i zwraca ustandaryzowany `Receipt`.
2. **`dockuri/dockuri` (Rejestr procesów `proc://` i kontrolowane wykonanie z receiptami):**
   - Ujednolica wywołania operacji w postaci `proc://<domain>/<process>/<version>` (np. `proc://taskand.dev/twin/environment/v1`) z rejestrem `.dockuri/registry.sqlite3`, jawną deklaracją efektów (`pure`, `read`, `write`, `process`, `network`), budżetem czasu (`jobs.sqlite3`) i trwałym kluczem idempotencji `effect-id`.
   - Rozdziela **wybór (selection)** od **wykonania (attempt)** — idealne podłoże do wykonania wygenerowanych komend `PLAN` z `urtlog`.
3. **`paxlet-com/taskand` (Orkiestracja DAG: Planner → Validator → Orchestrator):**
   - Używa 3 głównych organizmów `proc://taskand.dev/{planner,validator,orchestrator}/*/v1` oraz ról RBAC na wzorcach URI (np. `admin`: `proc://taskand.dev/*`, `guest`: wyłącznie `proc://taskand.dev/chat/message/v1`).
   - Daje wzorzec **autoryzacji na prefiksach/wzorcach URI**, który `urtlog` rozszerza również na `URN_IN` i `URN_OUT`.

W `urtlog` spina to **`PolyglotUriCatalog`** (`src/urtlog/adapters.py`): dowolny plik, skrypt (Python/Node/Rust/Bash), pakiet `paxlet` lub usługa `dockuri`/`taskand` ma jedno kanoniczne `URI`, a warstwa wykonania rozwiązuje je jawnie bez domyślnych uprawnień (*zero ambient authority*).

---

## 3. Wybór magazynu danych: maksymalna efektywność dla Heyasa

Porównanie rozważanych opcji przechowywania:

| Opcja | Zalety | Wady | Werdykt |
|---|---|---|---|
| Sam plik JSONL | Niemutowalny, prosty diff/streaming, zero bazy | Pełny skan O(N) przy filtracji po czasie, URI, URN i pełnotekstowo — za wolne dla Heyasa przy dziesiątkach tysięcy zdarzeń | Jako **kanoniczny log źródłowy** (`events.jsonl`), nie jako jedyna warstwa zapytań |
| **JSONL (write-ahead log) + SQLite WAL + FTS5 + tabele lineage (`event_urns`)** | **< 1 ms** zapytania czasowe, wielowymiarowe filtry B-tree, błyskawiczny pełnotekstowy `FTS5`, natychmiastowy graf `URN_OUT → URN_IN`, zero zewnętrznego demona, odtwarzalne 100% z JSONL | Ograniczone do pojedynczego węzła dla zapisów równoległych (wystarczające na dziesiątki milionów lokalnych rekordów) | **REKOMENDOWANY rdzeń dla Heyasa (CQRS)** |
| DuckDB + Parquet | Świetne do wielomilionowych agregacji analitycznych i raportów kolumnowych | Słabsze w pojedynczych dopisach real-time i braku natywnego lekkiego FTS5 w tym samym pliku | Opcjonalny **eksport okresowy** z `events.jsonl` do archiwum analitycznego |
| PostgreSQL / ClickHouse | Wysoka współbieżność wielowęzłowa | Kolejny ciężki kontener/usługa (przy obecnej presji RAM/Swap na hoście to zbędne ryzyko) | Dopiero dla centralnej federacji wielu hostów |

**Dlaczego hybryda `events.jsonl` + `urilog.sqlite3` (WAL + FTS5 + `event_urns`) jest maksymalnie efektywna dla Heyasa:**
1. **O(log N) filtracja wielowymiarowa:** indeksy kompozytowe na `(range_start_us, range_end_us, at_us)`, `(kind, status, at_us)`, `(source, repository, at_us)`, `(uri_scheme, uri_service, uri_process, uri_action)`.
2. **Błyskawiczny lineage i DAG (`event_urns`):** indeks `(urn, direction, event_id)` pozwala w ułamku milisekundy odpowiedzieć:
   - *„Co wyprodukowało ten błąd/artefakt?”* (`direction='out'`),
   - *„Które zadania czekają na ten wynik?”* (`direction='in'`),
   - *„Jaka jest topologiczna kolejność wykonania zaplanowanych komend DSL?”* (`plan_dag()`).
3. **Antidotum na „gubienie się” Heyasa (`heyasa_brief()`):** zamiast ładować surowe kilkunastomegowe logi do kontekstu LLM, Heyasa pobiera pojedynczy, deterministyczny, przefiltrowany uprawnieniami brief (`top_failure_hotspots`, `ready_to_execute_now`, `next_scheduled`, `planned_dag_ok`).

---

## 4. Model bezpieczeństwa (Security-by-Design dla URI i URN)

1. **Separacja metadanych od treści (`UrnVault`):**
   - Indeks SQLite (`urilog.sqlite3`) i log `events.jsonl` przechowują **wyłącznie identyfikatory `URN` oraz skróty `ni:///sha-256;...`**, nigdy surowych sekretów ani wrażliwych payloadów.
   - Surowe bajty trzyma osobny, adresowany treścią `UrnVault` (`blobs/<sha256>` + `meta/<hash(urn)>.json`) z weryfikacją integralności SHA-256 przy każdym odczycie.
2. **Kontrola dostępu per `AccessContext(principal, roles, max_sensitivity)` (fail-closed):**
   - Posiadanie ciągu `URI` lub `URN` **nigdy** nie daje prawa odczytu ani wykonania.
   - Polityka `SecurityPolicy` ocenia poziom wrażliwości (`public < internal < restricted < secret`) oraz jawne reguły `AclRule` na wzorcach `uri` i `urn`.
   - W trybie `redact` nieuprawniony podmiot widzi deterministyczny token `urn:redacted:sha256:...` / `uri:redacted:sha256:...` bez ujawnienia treści; w trybie `drop` wiersz znika całkowicie.
   - **Ochrona przed wyciekiem przez wyrocznię filtrów (oracle leak):** zapytanie FTS5 lub filtr po konkretnym `input_urn`/`output_urn` **nie zwraca** wierszy, dla których dany `URI`/`URN` musiał zostać zredagowany dla tego użytkownika.
3. **Rozdzielenie faktów od planów oraz bezpieczny wykonawca dwutrybowy (`UrtExecutor`):**
   - Zapis `PLAN` (`kind="intent"`) nigdy nie ustawia statusu `succeeded` i sam nie uruchamia żadnego procesu.
   - `UrtExecutor` (`src/urtlog/executor.py`) wykorzystuje tę **samą strukturę `UrtEventRecord`** i tę samą bazę `UrtLogStore`:
     1. Rozwiązuje aktywny graf `plan_dag(ctx, include_settled=False)` (odrzuca cykle fail-closed).
     2. Weryfikuje okno czasowe `URT`: krok przed czasem (`at > now`) czeka; krok po oknie (`end < now`) zostaje bezpiecznie zamknięty jako `LOG STATUS(canceled)` (ochrona przed spóźnionym wykonaniem / *misfire*).
     3. Weryfikuje ACL dla `URI` i każdego `URN_IN` w `UrnVault`, ścisłą rejestrację w `PolyglotUriCatalog` (`strict=True` — brak *ambient execution*) oraz jawne `allowed_effects` (`pure`, `read`, `write`, `process`, `network`).
     4. Wywołuje realny adapter (`dockuri` `proc://`, `paxlet` `urn:paxlet:...`, `taskand` `proc://taskand.dev/...`, `file://`), zapisuje wynik do `UrnVault` z weryfikacją `ni:///sha-256;...` i dopisuje przyczynowy `LOG` (`started` → `succeeded|failed` z `causation_id=plan.event_id`).
     5. Zapewnia ścisłą idempotentność (ponowne `run_due()` nie wykona ponownie rozliczonego planu) oraz dla kroków cyklicznych (`step > 0`) automatycznie dopisuje kolejne wystąpienie `PLAN` w `at + step`.
