---
{
  "schema": "wellmanifest.docs/document/v1",
  "id": "capability-registry-standard",
  "kind": "analysis",
  "version": 2,
  "title": "Rejestr dostępnych opcji: urtlog, TellMesh, OQLLM a standardy wellmanifest",
  "status": "draft",
  "owner": "uritime/urtlog",
  "created": "2026-12-01",
  "updated": "2026-12-01",
  "review_after": "2027-03-01",
  "source_revision": "cea2982c84af86f1fa38f8a9ce68b7b26a383bbf",
  "scope": "repository",
  "affected_repositories": [
    "uritime/urtlog"
  ],
  "evidence": [
    "https://github.com/uritime/urtlog/blob/975a2a393ad37e6a0458b63b508e07facf193aeb/src/urtlog/registry.py",
    "https://github.com/uritime/urtlog/blob/975a2a393ad37e6a0458b63b508e07facf193aeb/src/urtlog/polyglot_catalog.py",
    "https://github.com/tellmesh/tellmesh/blob/249b215d35589a5bd88532e5e1ff6acd26084893/contracts/registry.yaml",
    "https://github.com/oqllm/oqllm/blob/d2b86fd9bd7c0a9adf0dc58d7886bdd5efb832e1/src/oqllm/registry.py",
    "https://github.com/oqllm/proxy/blob/619c45882bf6e10df4165b84e2aee63a7441370b/src/oqllm_proxy/registry.py",
    "https://github.com/wellmanifest/account-runtime/blob/a153cc1b634d509174c284c673d9f36a9c9dc27f/standard/service-access.schema.json",
    "https://github.com/wellmanifest/mcp/blob/91f02710715ad46818bf84e21c34dde390a89653/src/wellmanifest_mcp/schemas/contracts.json",
    "https://github.com/wellmanifest/logs/blob/182034ff2f6bad30ff02083b2bcfc978134835dc/contracts/urtlog-bridge.schema.v1.json",
    "https://github.com/wellmanifest/poa/blob/cba52778fcc2d942fe879bc71b13695368c38647/docs/ARCHITECTURE.md",
    "https://github.com/wellmanifest/dockuri/blob/9c48dec40e405bd610527a67b5014f606e3b27d9/spec/DOCKURI_STANDARD.md",
    "https://github.com/wellmanifest/nl-api-llm/blob/f6b0b26e6c12d80086af376e67326d7bc038417b/schemas/api-registry.schema.json",
    "https://github.com/wellmanifest/data-plane/blob/fd62322a23c3ee2ae29c6ed878563b18d1316ccb/examples/source-registry.json"
  ]
}
---

# Rejestr dostępnych opcji: urtlog, TellMesh, OQLLM a standardy wellmanifest

<!-- docs:section question -->
## Pytanie

Jak jest generowany rejestr dostępnych opcji (usługi, oprogramowanie, urządzenia, dane, dostępy do haseł,
operacje), z którego korzysta urtlog/URI Bus (rejestr danych, planów i logów), TellMesh (dostęp do danych,
urządzeń, oprogramowania i poświadczeń) oraz OQLLM (operacyjne działanie na tych zasobach)? Czy mamy jeden
standard, czy trzeba go stworzyć, i czy istnieje on w `wellmanifest/*`?

<!-- docs:section scope -->
## Zakres

Analiza do odczytu, bez zmian w kodzie. Obejmuje: `uritime/urtlog@975a2a3`, `uritime/uribus@b9cbcba`
(tylko baza governance), `tellmesh/tellmesh@249b215`, `paxlet-com/tellmesh@2ec85c4` (`heyasa/tellmesh`
to symlink do tego samego katalogu), `oqllm/oqllm@d2b86fd`, `oqllm/proxy@619c458` oraz lokalne checkouty
`wellmanifest/*` wymienione w `STANDARDS.md` (77 repozytoriów).

<!-- docs:section method -->
## Metoda

Przegląd kodu, schematów i manifestów: wyszukiwanie słów `registry`, `catalog`, `inventory`,
`capabilit`, `schema`, `$id`, `wellmanifest.`, `dockuri`, `mcp`, `uriprocess` i `secrets`, a następnie
odczyt modułów, które budują lub eksportują rejestr. Numery linii odnoszą się do podanych rewizji.

<!-- docs:section evidence -->
## Dowody: jak powstaje rejestr dziś

| System | Rejestr | Jak jest zasilany | Format |
| --- | --- | --- | --- |
| urtlog | `UnifiedRegistry` (`src/urtlog/registry.py` L26-63, L81-130): `registry_entries` (`uri`=operacje, `url`=usługi, `urn`=dane/urządzenia/odwołania do vault), `poa_current`/`poa_retired` | Import i synchronizacja, bez generatora: `polyglot_catalog.py` (paxlet L100, dockuri L155, taskand L238); pull HTTP z OQLLM `/v1/poa/catalog` (L255, `oqllm.poa.catalog/v1`) i `poa_refresh.py`; import `wellmanifest.mcp/registry/v1` (L420); URI zaobserwowane w logu i metadane vault (`sync_from_store_and_vault` L472); push z TellMesh (`delegation_runtime.sync_tellmesh_services_and_devices` L283); CLI `urtlog registry-import` | SQLite i własne `uritime.urtlog.*/v1` |
| urtlog (logi/plany) | `store.py`: `events`, FTS5, `access_audit` oraz JSONL | Zdarzenia DSL `LOG\|PLAN URT(..) URI(..) URN_IN/OUT(..)` | `UrtEventRecord` |
| uribus | — | Repozytorium jest tylko bazą governance; runtime żyje w `urtlog/src/urtlog/uribus*.py` | — |
| TellMesh (hub) | `contracts/registry.yaml` + `resources.yaml` + `agents/*.yaml` | Ręcznie pisany YAML, scalany generatorami w `hypervisor` (`domain_pack/pack_writer.py`, `contract_registry/registry_builder.py`) | JSON Schema z `$id` `https://example.local/...` |
| TellMesh | Operatory: `uri2ops/operation_registry/registry.yaml`, `config/extra_operator_registry.yaml`, `domains/*/operator_registry.yaml` | Ręcznie, scalane listą zdalnych źródeł | YAML, handlery `python://` |
| TellMesh | `deployments/agent_deployments.yaml` | Generowany (`hypervisor/deployment_registry/writer.py`) | `deployment_registry.schema.json` |
| TellMesh | `.registry/{capability,operation,uri}_index.json` | `uri3 doctor --build-registry` (tylko touri + uri2ops) | JSON |
| TellMesh | `.nlp2dsl/registry/environment.json` | Skan hosta (`make doql-registry`, `uri3 scan`); nieaktualny (czerwiec 2026) | `nlp2dsl.system_map.v1` |
| TellMesh (heyasa/paxlet, worktree ticket-001) | SQLite: services, links, device_presence; `proc://tellmesh/registry/{services,devices}/...` na URI Bus | Import urządzeń Heyasa | `tellmesh.service/v1`, `tellmesh.topology/v1` |
| OQLLM | `CANONICAL_OPERATIONS` (`src/oqllm/registry.py` L35-145), około 11 operacji | Lista wpisana w kodzie plus liniowy skan `*.proc.yaml` w trzech stałych ścieżkach `~/github/...` (L179-215; bez parsera YAML, błędy są ciche) | Python dataclass `PoaOperation`, proto tylko jako dokumentacja |
| OQLLM proxy | `declared_catalog()` (`oqllm_proxy/registry.py` L402-425) | Jak wyżej, plus mostek do urtlog (`urtlog_bridge.py`) i sondy Ollama/subllm (`mesh.py` L51-76) | `oqllm.poa.catalog/v1` (sha256 i TTL 300 s) |

Przepływ: OQLLM dostarcza menu operacji (POA), TellMesh dostarcza uprawnienia, granty, usługi i
urządzenia, a urtlog je scala i ponownie eksportuje (`/v1/registry`, `/v1/poa/registry` z limitem
64 operacji, `/v1/mcp/registry`, MCP `registry_search`). TellMesh i OQLLM nie mają bezpośredniego
połączenia; łączy je tylko proxy przez `tellmesh.py`.

### Rejestry cząstkowe w wellmanifest

| Standard | Schemat | Rodzaje encji | Pochodzenie wpisów | Dojrzałość |
| --- | --- | --- | --- | --- |
| account-runtime | `wellmanifest.service-access-catalog/v1` | typy usług, rodzaje poświadczeń, konektory z `capabilities[]`, `operation://`, granty | deklarowane | 0.1.0-dev |
| mcp | `wellmanifest.mcp/registry/v1` | operacje (effect, availability, deploymentRevision, expiresAt) | generowane z Dockuri | 0.1.0 |
| dockuri | `dockuri.json`, DOCK-REG-001 | procedury/URI procesy | skan workspace | 0.1.0 |
| nl-api-llm | `wellmanifest.api-registry/v1` | usługi i endpointy (rest/cli/grpc/mcp...) | deklarowane | 0.1.0 |
| merge/wellman | `wellmanifest.operations/v1` | komendy/zapytania CQRS | deklarowane | egzekwowane przez governance_check |
| logs | profil urtlog-bridge | nietypowane uri/url/urn plus AccessContext | — | accepted (logs 0.5.0) |
| data-plane | `data-plane.sources/v1` | źródła danych (`connectionSecretRef`) | deklarowane | 0.2.0, propozycja |
| poa | POA-REGISTRY-001..005, `poa.binding/v1` | capability → dokładnie jedno wiązanie | tylko zasady normatywne | 0.1.0 |
| taskand | `catalog.v1`, `grants.v1` | procesy, granty | generowane | 1.1.1 |
| authority-lifecycle / secrets | `wellmanifest.authority/grant/v1`, `vault-manifest/v1` | granty, wpisy vault | deklarowane | 0.1.0-dev |
| wellm | `wellm.iot-device-config/v1` | konfiguracja urządzeń IoT | deklarowane | — |
| oql | lifecycle/fleet | konfiguracja urządzeń; odkrycie (discovery) nie daje autorytetu, jest tylko obserwacją | — | 0.1.0 |

Brakuje standardu inwentarza urządzeń i sprzętu oraz katalogu oprogramowania zainstalowanego na hostach.

<!-- docs:section facts -->
## Wynik

1. **Nie ma jednego standardu.** W `wellmanifest/*` nie ma pakietu, który obejmuje naraz usługi,
   oprogramowanie, urządzenia, źródła danych, odwołania do poświadczeń, granty i operacje. Nie ma też
   repozytorium `registry`, `catalog` ani `inventory`: nie występuje lokalnie, w `repos.manifest` ani
   w `STANDARDS.md`.
2. Jest około 10 rejestrów cząstkowych. Każdy obejmuje jeden rodzaj encji, ma własny kształt danych,
   własny słownik efektów i własny schemat identyfikatorów.
3. Dziś faktycznym punktem integracji jest **urtlog `UnifiedRegistry`**. Zbiera wpisy adapterami
   importu i synchronizacji, ale bez typowanego modelu encji: ma tylko `kind ∈ {uri,url,urn}`.
4. **Trzeba stworzyć standard.** Rekomendacja: nowy pakiet HOME (roboczo `wellmanifest/registry`),
   z jedną typowaną kopertą wpisu. Pakiet nie definiuje schematów domenowych od nowa, tylko się do
   nich odwołuje (szczegóły w sekcji Rekomendacje).

### Problemy i konflikty

- **Ta sama operacja w 4-5 kształtach:** `mcp/registry/v1`, `operations/v1`, `api-registry/v1`,
  katalog taskand, `poa.binding/v1`, a do tego trzy lokalne modele (urtlog `RegistryEntry`,
  OQLLM `PoaOperation`, operatory TellMesh).
- **Różne słowniki efektów:** `effect` (mcp), `read_only` (nl-api-llm), commands/queries (operations/v1),
  `effects_json` (urtlog).
- **Różne identyfikatory:** `operation://…/vN`, `proc://`, `resource://`, `agent://`, `urn:domain:type:id`,
  `urn:uuid`, `env://`.
- **Sprzeczne zasady pochodzenia:** dockuri i OQLLM traktują skan jako źródło rejestru, a poa i oql
  uznają odkrycie wyłącznie za obserwację i wymagają deklarowanego wiązania.
- **Poświadczenia:** TellMesh używa `env://` z odczytem w plaintext i zapisem do `.env`
  (`uri3/resolvers/env_resolver.py` L21-23, L60-80); nie odwołuje się do `wellmanifest/secrets`.
  urtlog trzyma odwołania do vault jako URN, i to jest właściwe podejście.
- **TellMesh sam ma 4+ równoległe rejestry agentów** (contracts 12, deployments 19, manifests 14, operators)
  i niespójne `$id` (`example.local` obok `uri3.io`).
- **Celowa reguła w urtlog (korekta, wersja 2):** `UnifiedRegistry.search()` ustawia
  `available = canonical = False` dla każdego wpisu `uri` (`registry.py` L559-560), więc eksport
  `wellmanifest.mcp/registry/v1` (L637) zwraca `available:false`. Wersja 1 tego dokumentu uznała to za
  prawdopodobny błąd. To jest zamierzona reguła fail-closed z ticket-002: operacja jest dostępna tylko
  wtedy, gdy ma świeżą deklarację POA i dokładne lokalne wiązanie (`decision_candidates`). Test
  `tests/test_urtlog.py` sprawdza, że `search(kind="uri", only_available=True)` jest puste.
- **OQLLM nie wykonuje operacji:** `dispatch` zwraca syntetyczny receipt (`poa.py` L267-297).

<!-- docs:section hypotheses -->
## Pytania otwarte

- Czy HOME standardu ma być nowe repozytorium (`wellmanifest/registry`), czy rozszerzenie `account-runtime` o urządzenia, dane i oprogramowanie? Rekomendacja: nowe repozytorium, bo zakres `account-runtime` jest celowo ograniczony do kont.
- Czy wpisy `discovered` (skan hosta, mDNS, `uri3 scan`) mogą trafiać do eksportu MCP z `available=true`? Zgodnie z poa i oql nie powinny trafiać bez deklarowanego wiązania.

<!-- docs:section limitations -->
## Ograniczenia

Analiza statyczna: nie uruchamiano importów rejestru ani serwerów. Kod heyasa/paxlet TellMesh istnieje tylko w niescalonym worktree `ticket-001--mesh-portal`. Ustalenie o `search()` z wersji 1 zostało skorygowane po odczycie testów (zob. wyżej). Repozytorium `wellmanifest/data-gateway` nie jest wymienione w `repos.manifest`.

<!-- docs:section recommendations -->
## Rekomendacje

> Decyzja właściciela (2026-12-01): zamiast nowego repozytorium `wellmanifest/registry` standard
> rozszerza `wellmanifest/account-runtime` o rodzinę `wellmanifest.resource-access-catalog/v1`
> (`docs/RESOURCE_ACCESS.md`, scalone w wellmanifest/account-runtime#15). Poniższa propozycja
> pozostaje jako zapis analizy; nazwy pól w standardzie są ostateczne tam, nie tutaj. Eksport z urtlog:
> ticket-118 (`urtlog registry-export`).

`wellmanifest/registry` (roboczo), schemat `wellmanifest.registry/entry/v1`:

- `kind`: `service | software | device | data-source | credential-ref | grant-ref | operation | connector | plan | log-stream`
- `id`: URN (`urn:<ns>:<kind>:<id>`); `address`: URI lub URL wywołania (`proc://`, `https://`...)
- `provenance`: `declared | discovered | generated`. Wpisy `discovered` są tylko obserwacją
  (zgodnie z poa/oql) i nie dają prawa wywołania.
- `revision` (sha256), `observedAt`, `expiresAt`, `owner`, `system`
- `effect`: wspólny słownik `observe | read | write | provision | destroy` z mapowaniem na mcp,
  operations/v1 i api-registry
- `access`: tylko odwołania (`credentialRef` → `wellmanifest/secrets`, `grantRef` → `authority-lifecycle`);
  nigdy wartości
- `detail`: `{schema, ref}`, czyli odwołanie do schematu domenowego (mcp/registry, api-registry,
  data-plane.sources, service-access, iot-device-config, taskand catalog), bez jego duplikowania

Role:

- **urtlog**: implementacja referencyjna magazynu i wyszukiwania (`UnifiedRegistry` dostaje `kind` i `provenance`)
- **TellMesh**: publikuje `service`, `device`, `credential-ref` i `grant-ref` (semantyka service-access)
- **OQLLM**: konsumuje snapshot zamiast `CANONICAL_OPERATIONS` i skanu `*.proc.yaml`, a rozwiązuje
  capability według POA-REGISTRY

Kolejne kroki (każdy osobnym ticketem, w repozytorium właściciela):

1. Propozycja w `wellmanifest/incubator/proposals/` z przeglądem właścicieli zakresów
   (account-runtime, mcp, logs, poa, secrets).
2. Po akceptacji: nowe repozytorium standardu ze schematem kopert, mapowaniem efektów i testami konformancji.
3. Adopcja w urtlog: eksport `wellmanifest.resource-access-catalog/v1` (ticket-118), bez zmiany reguły `search()`.
4. Adopcja w OQLLM (proxy jako źródło) i TellMesh (zastąpienie `env://` plaintext odwołaniami do vault).
