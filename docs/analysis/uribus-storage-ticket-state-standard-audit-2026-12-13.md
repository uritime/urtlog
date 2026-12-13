---
{
  "schema": "wellmanifest.docs/document/v1",
  "id": "uribus-storage-ticket-state-standard-audit-2026-12-13",
  "kind": "analysis",
  "version": 1,
  "title": "Audyt standardu UriBus (wellmanifest/uribus), okna 12 h / archiwum 3 dni oraz współdzielenia stanów ticketów i project/*/* przez URN/URL",
  "status": "accepted",
  "owner": "uritime/urtlog",
  "created": "2026-12-13",
  "updated": "2026-12-13",
  "review_after": "2027-01-13",
  "source_revision": "02dc6d4b8417aa018b3280fcc92a2254170719e3",
  "scope": "repository",
  "affected_repositories": [
    "uritime/urtlog"
  ],
  "evidence": [
    "https://github.com/uritime/urtlog/pull/193",
    "https://github.com/uritime/urtlog/pull/194",
    "https://github.com/uritime/urtlog/pull/226",
    "https://github.com/semcod/planfile/pull/522",
    "https://github.com/subactor/coding-agent/pull/453"
  ]
}
---

# Audyt standardu UriBus (`wellmanifest/uribus`), okna 12 h / archiwum 3 dni oraz współdzielenia stanów ticketów i `project/*/*` przez URN/URL

<!-- docs:section question -->
## Pytanie

Jaki standard przechowywania i wymiany danych w ramach `UriBus` (`uritime/urtlog` +
`wellmanifest/uribus`) pozwoli przechowywać stany ticketów i projektów w oknie
bieżącym 12 h w czasie rzeczywistym, zachować pozostałe dane w archiwum do 3 dni
wstecz, zlikwidować twardo zakodowane listy w repozytoriach przez współdzielenie
stanów (`personauth` + `heyasa` + `willman` + `koru` + `planfile`) oraz adresować
artefakty `project/*/*` przez `URN`/`URL` bez wyłączania ich z repozytoriów Git?
Ponadto: czy obecny standard `wellmanifest/uribus` jest spójny z wdrożeniami i co
należy poprawić?

<!-- docs:section scope -->
## Zakres

- Specyfikacje standardów: `wellmanifest/uribus` (`be993f3`),
  `wellmanifest/logs` (`wellmanifest.logs/uribus-autonomy-profile/v1`,
  `535a197`), `wellmanifest/STANDARDS.md`.
- Implementacja i żywy stan `uritime/urtlog` (`204124d-main` na API `:18799`,
  `dce45dc6-pr194` na retencji, `02dc6d4` na `main`) oraz `uritime/uribus`
  (`8f9d4c7`).
- Wdrożenia pilotażowe i integracje: `personauth/personauth-com`,
  `heyasa/heyasa`, `heyasa/willman`, `semcod/planfile` (`:18769`),
  `subactor/coding-agent`.
- Poza zakresem: zmiana chronionych polityk/rejestrów lub wdrożenie zmian
  kodu na żywym hoście w ramach tego ticketa dokumentacyjnego.

<!-- docs:section method -->
## Metoda

1. Inspekcja statyczna schematów JSON i walidatora `wellmanifest/uribus`
   (`uribus_standard.py`, `schemas/*.json`), profilu `wellmanifest/logs` oraz
   modułów `uritime/urtlog` (`uribus.py`, `retention.py`, `chain.py`,
   `cqrs_sink.py`, `settlements.py`, `uribus_task_bridge.py`).
2. Pomiar żywej instancji `uritime-urtlog-api` (`http://127.0.0.1:18799/v1/uribus/status`)
   i stanu `~/.local/state/urtlog/` (`urilog.sqlite3`, `registry.sqlite3`,
   `events.jsonl`, `archive/*.jsonl.gz`, logi `uritime-urtlog-retention.service`).
3. Konfrontacja wdrożeń pilotażowych (`personauth-com`, `planfile :18769`,
   `willman-hub`, `heyasa`) z wymaganiami 12 h / 3 dni i współdzielenia stanów.

<!-- docs:section evidence -->
## Dowody

- Wynik `python3 -m uribus_standard conformance`: `PASS closed sets match the installed urtlog`
  (zgodność wyłącznie zamkniętych zbiorów `OUTCOMES`, `FAILURE_CLASSES`, `NEXT_ACTIONS`).
- Żywa sonda `GET http://127.0.0.1:18799/v1/uribus/status`: 68 zarejestrowanych
  handlerów `proc://...`, z czego co najmniej 12 używa prefiksów spoza `proc://uribus/`.
- Pomiar SQLite `~/.local/state/urtlog/urilog.sqlite3` (2026-12-13 09:58 UTC):
  `185 546` wierszy (`181 254` z ostatnich 12 h = `458,54 MB` `record_json`),
  rozmiar pliku `1,5 GB` (`390 668` stron × 4 KB, WAL `32 MB`), 25 indeksów B-tree + FTS5 `events_fts`.
- Log `uritime-urtlog-retention.service`: po retencji `--keep-days 0.5 --max-events 5000`
  zostaje `5 000` zdarzeń (`11,5 MB` JSONL), a przebieg zużywa `46–57 s` CPU i `1,8–2,5 GB` RAM
  (szczyt SQLite podczas `VACUUM`: `2,507 GB`).
- `registry.sqlite3`: `4,7 MB`, `3 793` wpisy (`1 995` `urn`, `1 780` `uri`, `18` `url`).

<!-- docs:section facts -->
## Fakty

### 1. Błędy i rozbieżności w `wellmanifest/uribus` oraz między specyfikacją a wdrożeniami

1. **Rozdwojony SSOT (`wellmanifest/logs` vs `wellmanifest/uribus`)**:
   `wellmanifest/logs/docs/information/uribus-autonomy-integration.md` twierdzi,
   że nie istnieje osobne repozytorium `wellmanifest/uribus`, podczas gdy
   `wellmanifest/uribus` jest wpisane w `STANDARDS.md` i istnieje lokalnie
   (bez pakowania `pyproject.toml`, bez `project/` i bez zdalnego repozytorium).
2. **Sprzeczny regex URI trasy (`proc://uribus/...`)**:
   `wellmanifest/uribus` (`uribus_standard.py` oraz `uribus-call.schema.json` i
   `uribus-envelope.schema.json`) wymusza `^proc://uribus/[a-z][a-z0-9/_-]*$`.
   Odrzuca to:
   - **12 żywych handlerów** na `:18799` (`proc://autonomy/status`,
     `proc://heyasa/status`, `proc://onedev/status`, `proc://oqllm/shares/sync`,
     `proc://planfile/status`, `proc://subactor/repo/audit`, `proc://taskand/status`,
     `proc://tellmesh/{decisions/request,decisions/sync,events/sync,resources/sync}`,
     `proc://urirun/frameworks/list`, `proc://willman/{blockers/summary,status}`),
   - **4 trasy `proc://personauth/*`** (`oidc/metadata`, `oauth/token`,
     `oauth/device`, `oauth/userinfo`) zadeklarowane w tym samym
     `wellmanifest/logs/contracts/uribus-autonomy.profile.v1.json` i skopiowane do
     `personauth-com/.governance/uribus-autonomy.profile.v1.json`.
3. **Zbyt wąska gramatyka `target_urn`**:
   `^urn:[a-z][a-z0-9-]*:[a-z][a-z0-9-]*:[A-Za-z0-9._:-]+$` zakazuje znaku `/`
   i opisuje głównie `host|sensor|analysis|storage`. Nie potrafi bezpośrednio
   adresować repozytoriów (`owner/repo`), ticketów (`repo/ticket-123`) ani
   artefaktów `project/ticket-NNN/intent.json`.
4. **Pokrycie 1 z 68 tras**:
   `wellmanifest/uribus` definiuje wyłącznie schemat argumentów dla
   `proc://uribus/eval/record`. Brakuje kontraktów dla stanów ticketów, projektów,
   dzierżaw, PR-ów, zgód PersonAuth oraz zapytań do archiwum.
5. **Stan pilotaży odbiega od deklaracji w profilach**:
   - `personauth/personauth-com`: obecnie propaguje jedynie nagłówek
     `X-UriBus-Trace-Id` i serwuje statyczne `GET /api/v1/uribus/catalog`; nie
     publikuje jeszcze do szyny żywych zdarzeń OIDC/zgód ani weryfikacji tokenów
     dla `POST /v1/uribus/call` (który zakłada wyłącznie lokalny loopback
     `X-Urtlog-Principal: service:<tool>`).
   - Kontener `subactor-planfile-central-494-20261208` (`:18769`): zgłasza w `/health`
     `urtlog_bridge.enabled=false` i `urtlog_importable=false` (brak mostka do URTLog).
   - `willman-hub`: do dziś działał na wydaniu `492a26c` bez `EXPORT_PLANFILE_EXECUTION_EVENTS=1`.
   - Rozjazd wersji usług: `uritime-urtlog-api` działa na wydaniu `204124d-main`,
     a `uritime-urtlog-retention` na `dce45dc6-pr194`.

### 2. Pomiar żywego magazynu 12 h / 3 dni (`~/.local/state/urtlog/`)

| Składnik / Okno | Liczba wierszy / plików | Rozmiar | Obserwacja |
| --- | --- | --- | --- |
| `urilog.sqlite3` (całość + WAL) | `185 546` | `1,5 GB` (`+32 MB` WAL) | `3,3×` amplifikacja względem `468,6 MB` `record_json` (25 indeksów + `events_fts`) |
| Okno `<= 12 h` (`12-12 23:06`..`12-13 09:58`) | `181 254` | `458,54 MB` JSON | 97,7% żywej bazy narosło w niecałe 11 h |
| Okno `12 h .. 72 h` + `> 72 h` w SQLite | `4 422` | `10,03 MB` JSON | Szczątkowe rekordy ocalone przez `--preserve-source operation-evaluator` |
| `events.jsonl` | bieżący log | `447 MB` | Dubluje zapis `record_json` na dysku |
| `archive/*.jsonl.gz` (3 dni) | `7` plików | `292 MB` | Czytane przez `chain.py` / `settlements.py`, **niedostępne** dla `proc://uribus/sql/query` |
| `registry.sqlite3` | `3 793` wpisy | `4,7 MB` | Dobry rozmiar; osobna tabela URN/URI/URL |

Rozkład źródeł w `urilog.sqlite3` ujawnia **dwa krytyczne źródła szumu** i **jeden
błąd konfiguracji SLA 12 h**:

1. **Sztorm powtórek `approval/register` (69% całej szyny)**:
   `proc://uribus/delegation/approval/register` (`66 150` zdarzeń / `215,0 MB`)
   oraz wewnętrzne `proc://urtlog/approval/register` (`55 575` zdarzeń /
   `101,88 MB`) generują łącznie `121 725` wierszy (`316,9 MB` surowego JSON) w
   ciągu 11 godzin. Brak deduplikacji/zmianowości i brak okna kubełkowego dla
   cyklicznych rejestracji zgód powoduje wypychanie właściwej historii.
2. **Brak `DataRef` dla dużych payloadów**:
   `proc://tellmesh/decisions/sync` zapisuje średnio `~52 KB` na zdarzenie
   (`23,53 MB` przy `450` wywołaniach) zamiast referencji do migawki/zmiany.
3. **Błąd SLA 12 h przez `--max-events 5000`**:
   `uritime-urtlog-retention.service` uruchamia się co 12 h z parametrami
   `--keep-days 0.5 --max-events 5000 --preserve-source operation-evaluator --archive-keep-days 3`.
   Przy bieżącym napływie `~16 500` zdarzeń/h limit `5 000` przycina gorącą bazę
   nie do **12 godzin**, lecz do **~18–20 minut**! Ponadto pełny `VACUUM` w jednym
   pliku SQLite pompuje chwilowy rozmiar do `2,5 GB` i zużywa `2,5 GB` RAM.

<!-- docs:section hypotheses -->
## Hipotezy

### Docelowa architektura przechowywania i wymiany (3 warstwy dla 12 h + 3 dni)

Aby w oknie 12 h obsługiwać wszystkie zadania w czasie rzeczywistym, zachować
pełny odczyt z archiwum do 3 dni wstecz i uniezależnić stan projektów od konkretnego
harnessa/LLM/Gita, standard `UriBus` powinien rozdzielić dane na **trzy warstwy**:

1. **Warstwa 1 — Zmaterializowany stan bieżący (`state.sqlite3`, WAL, rozmiar O(liczba encji), ~5–30 MB)**:
   - Zamiast odtwarzania statusu ticketa ze strumienia `180 tys.` zdarzeń,
     utrzymuje tabele projekcji: `ticket_states`, `project_states`, `lease_states`,
     `pr_states`, `artifact_refs`, `principal_grants`.
   - Klucz główny: kanoniczny `target_urn`, wersjonowanie monotoniczne
     `(revision, updated_at_us, content_sha256)`, zero wygaszania przez limit
     liczby zdarzeń (`--max-events` nie może usuwać bieżącego stanu otwartych ticketów).
   - Umożliwia zapytania `< 2 ms` dla `heyasa`, `willman`, `koru`, `personauth`,
     `planfile` niezależnie od tego, kto wykonał ostatni krok.

2. **Warstwa 2 — Gorący strumień 12 h (partycjonowane czasowo shardy SQLite WAL, np. 2 h lub 6 h)**:
   - Zamiast monolitycznego `urilog.sqlite3` i kosztownego `VACUUM` (`2,5 GB`),
     zapis trafia do aktywnego shardu `events-YYYYMMDD-HH.sqlite3`.
   - Rotacja po 12 h polega na przełączeniu wskaźnika i odłączeniu zamkniętego shardu
     (`O(1)`, zero blokad zapisu i zero `VACUUM` na gigabajtowym pliku).
   - Usunięcie `--max-events 5000` (lub podniesienie progu awaryjnego po eliminacji
     sztormu `approval/register`), usunięcie ciężkiego `FTS5` z całego `record_json`
     (indeksacja wyłącznie krótkiego `summary`, `target_urn`, `ticket_urn`, `status`,
     `at_us`) oraz twardy limit inline payloadu (`<= 4–8 KB`) z wymogiem
     `DataRef` (`urn:vault:sha256:...` lub `url + sha256`) dla większych obiektów.

3. **Warstwa 3 — Ciepłe archiwum 3 dni (12 h–72 h, zapytalne bez rozpakowywania całego strumienia)**:
   - Zamknięte shardy starsze niż 12 h trafiają do `archive/` jako skompresowane
     shardy `zstd` + plik manifestu `archive/manifest.json` (`shard_id`,
     `min_at_us`, `max_at_us`, `event_count`, `sha256`, kotwica łańcucha `chain_anchor`,
     opcjonalny filtr/indeks `ticket_urn`/`repo`).
   - Zapytania `UriBus` (`proc://uribus/ticket/history`, `proc://uribus/sql/query`,
     `window=12h` domyślnie, `window=72h` z jawnej flagi) sklejają Warstwę 2 +
     pasujące shardy Warstwy 3 (lub replikę CQRS w `Postgres`/`ClickHouse` z
     `urtlog/cqrs_sink.py`). Po 72 h wygasłe shardy zostawiają jedynie kotwicę
     kryptograficzną w `event_chain_anchors`.

### Adresowanie `project/*/*` przez `URN` + `URL` i współdzielenie `personauth` + `heyasa`

1. **Podwójne adresowanie (Git pozostaje SSOT dokumentu, UriBus jest SSOT bieżącego stanu i indeksu)**:
   - Pliki `project/TICKETS.md`, `project/ticket-NNN/README.md`, `intent.json`,
     `.subactor/leases/*.json` pozostają w repozytorium Git jako źródło prawdy audytu.
   - Projekcja do `UriBus` (`proc://uribus/ticket/upsert`, `proc://uribus/project/sync`)
     przenosi metadane operacyjne z twardo zakodowanych plików `.env` i `catalog.json`
     do zapytań `UriBus` bez usuwania plików z Gita.
   - Rozszerzona gramatyka URN (bez `/` lub z jawnym kodowaniem segmentu repozytorium):
     - Projekt/repozytorium: `urn:repo:github:<owner>:<repo>`
     - Ticket: `urn:ticket:<owner>.<repo>:<ticket_id>` (np. `urn:ticket:twinerd.www-twinerd-com:ticket-040`)
     - Artefakt `project/*/*`: `urn:artifact:<owner>.<repo>:<ticket_id>:<file_kind>` (np. `intent`, `readme`, `lease`, `report`)
     - Każda projekcja przenosi tablicę `locators` (`file:///...`, `https://github.com/<owner>/<repo>/blob/<sha>/project/...`, `git+sha://...`) oraz `content_sha256`, `status`, `phase`, `owner_actor`, `blocked_by`, `pr_url`, `required_checks`, `next_action`.
2. **Granica uprawnień (`wellmanifest/logs` zachowana)**:
   Projekcja `UriBus` jest dowodem i indeksem routingu — **nigdy** nie nadpisuje
   bezpośrednio dzierżawy, nie zatwierdza PR ani nie omija niezależnego Validatora.
3. **Współdzielenie `personauth` + `heyasa`**:
   - Poza lokalnym nagłówkiem `X-Urtlog-Principal: service:<tool>`, standard powinien
     dopuszczać powiązanie kontekstu wywołania z podpisanym tokenem/kwitem zgody
     `PersonAuth` (`sub`, `tenant`, `delegation_id`, `scope`, `exp`, `trace_id`)
     weryfikowanym fail-closed przed wykonaniem mutacji lub odczytu wrażliwych
     stanów projektów między aplikacjami (`personauth-com`, `heyasa`, `willman`, `planfile`).

<!-- docs:section limitations -->
## Ograniczenia

- Pomiar pochodzi z jednego hosta (`nvidia`, stan `~/.local/state/urtlog` z
  2026-12-13 09:58 UTC); w analizie statycznej nie uruchamiano migracji schematu
  na żywej bazie `urilog.sqlite3`.
- Konkretne poprawki w `wellmanifest/uribus`, `wellmanifest/logs` oraz wdrożenie
  partycjonowania shardów i projekcji `ticket_states` wymagają osobnych ticketów
  w poszczególnych repozytoriach.

<!-- docs:section recommendations -->
## Rekomendacje

1. **Natychmiast (ochrona okna 12 h w `uritime/urtlog`)**:
   - Zatrzymać sztorm `proc://uribus/delegation/approval/register` i
     `proc://urtlog/approval/register` (deduplikacja / kubełkowanie w oknie ≥ 60 s
     + emisja zdarzeń tylko przy zmianie stanu, nie przy każdym pustym sprawdzeniu).
   - Usunąć sprzeczny limit `--max-events 5000` z `uritime-urtlog-retention.service`
     (lub zastąpić go miękkim alarmem po wygaszeniu sztormu), bo przy obecnym ruchu
     skraca okno gorące do ~20 min zamiast 12 h.
   - Zaktualizować `uritime-urtlog-retention` i `uritime-urtlog-api` do spójnego wydania.
2. **Korekta standardu `wellmanifest/uribus` + `wellmanifest/logs`**:
   - Ujednolicić SSOT (zaktualizować przestarzałe stwierdzenie w `wellmanifest/logs`
     o braku `wellmanifest/uribus`, dodać `pyproject.toml`, `project/` i zdalne repo
     `wellmanifest/uribus`).
   - Rozszerzyć regex `uri` w `uribus_standard.py` i schematach JSON tak, aby
     obejmował dopuszczone przez profil prefiksy domenowe (`proc://personauth/*`,
     `proc://heyasa/*`, `proc://willman/*`, `proc://planfile/*`, `proc://tellmesh/*`,
     `proc://autonomy/*`, `proc://taskand/*`, `proc://onedev/*`, `proc://subactor/*`).
   - Dodać kontrakty dla `proc://uribus/ticket/{upsert,get,query,history}`,
     `proc://uribus/project/{sync,list}`, `proc://uribus/archive/query` (okna `12h` / `72h`)
     oraz rozszerzyć `TARGET_URN` i strukturę `locators` (`URN` + `URL` + `sha256`) dla `project/*/*`.
3. **Wdrożenie 3-warstwowego magazynu i pilotaż `personauth` + `heyasa` + `planfile`**:
   - Wprowadzić w `uritime/urtlog` Warstwę 1 (`state.sqlite3` dla ticketów/projektów/dzierżaw),
     Warstwę 2 (partycjonowane shardy 12 h bez FTS5 na surowym JSON i z limitem `DataRef`)
     oraz Warstwę 3 (zapytalne archiwum 72 h przez manifest/CQRS).
   - Włączyć `urtlog_bridge` w kontenerze Planfile (`:18769`) i publikację zdarzeń
     `personauth-com` (OIDC/zgody/delegacje) na `UriBus`, zastępując sztywne listy
     repozytoriów w `.env` i `catalog.json` zapytaniami do rejestru `UriBus`.
