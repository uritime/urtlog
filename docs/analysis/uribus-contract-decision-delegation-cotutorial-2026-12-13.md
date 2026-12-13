---
{
  "schema": "wellmanifest.docs/document/v1",
  "id": "uribus-contract-decision-delegation-cotutorial-2026-12-13",
  "kind": "analysis",
  "version": 1,
  "title": "Architektura warstwy decyzji i delegacji w UriBus opartej o rekordy CONTRACT, poświadczenia człowieka (PersonAuth/TellMesh/Lockerless) i wykonanie w cotutorial",
  "status": "accepted",
  "owner": "uritime/urtlog",
  "created": "2026-12-13",
  "updated": "2026-12-13",
  "review_after": "2027-01-13",
  "source_revision": "48846e5dd4951f696d135d072d5eae22fd5deb85",
  "scope": "repository",
  "affected_repositories": [
    "uritime/urtlog"
  ],
  "evidence": [
    "https://github.com/uritime/urtlog/pull/229",
    "https://github.com/uritime/urtlog/pull/230",
    "https://github.com/cotutorial/cotutorial/pull/117",
    "https://github.com/heyasa/heyasa/pull/1462"
  ]
}
---

# Architektura warstwy decyzji i delegacji w UriBus opartej o rekordy `CONTRACT`, poświadczenia człowieka (`PersonAuth`/`TellMesh`/`Lockerless`) i wykonanie w `cotutorial`

<!-- docs:section question -->
## Pytanie

W jaki sposób zbudować w ramach `UriBus` (`uritime/urtlog`) spójną, weryfikowalną warstwę decyzji i delegacji uprawnień oraz powierzać `cotutorial` wykonanie operacji na podstawie poświadczenia pochodzącego od człowieka, które deleguje prawo do wskazanych zasobów i poświadczeń na określony czas (`URT`) według jawnych zasad poświadczonych rekordem `CONTRACT` w `UriBus` — bez naruszenia fundamentalnej reguły bezpieczeństwa, że sama magistrala nie nadaje uprawnień ani nie przechowuje surowych sekretów?

<!-- docs:section scope -->
## Zakres

Analiza obejmuje bieżący stan kodu i specyfikacji w następujących repozytoriach:

- `uritime/urtlog` (`main` @ `48846e5dd4951f696d135d072d5eae22fd5deb85`, po scaleniu PR #229 `ticket-220` i PR #230 `ticket-221` oraz równolegle z otwartym `ticket-222` dla `hil-timeline`): moduły `src/urtlog/dsl.py`, `src/urtlog/uribus_client.py`, `src/urtlog/approval_receipts.py`, `src/urtlog/service_permissions.py`, `src/urtlog/tellmesh_decisions.py`, `src/urtlog/delegation.py`, `src/urtlog/delegation_runtime.py`, `src/urtlog/retention.py`, `src/urtlog/urirun_bridge.py`, `src/urtlog/resource_access.py`, `src/urtlog/settlements.py`, `src/urtlog/vault.py`.
- `wellmanifest/uribus` (`docs/URIBUS.md`, `schemas/*.json`) oraz `wellmanifest/logs` (`docs/information/uribus-autonomy-integration.md`).
- `personauth/personauth-com` (`app/vendor/personauth/Principal.php`, `Provider.php`), `personauth/docs` (`docs/session-service.md`), `personauth/subauth` (`docs/ARCHITECTURE.md`).
- `tellmesh/tellmesh-com` (`public/login/permissions-api.php`, `public/gw/deploy-grant.php`, `public/login/owner-autonomy-api.php`).
- `lockerless/lockerless-com` (`app/lib/OperationLease.php`, `VaultTokensAndApprovalsTrait.php`, `VaultSharesTrait.php`, `VaultHwKeyTrait.php`).
- `cotutorial/cotutorial` (`main` @ `75fe95e`, po PR #117): `src/cotutorial/auth.py`, `src/cotutorial/ops_bridge.py`, `src/cotutorial/uribus_runtime.py`, `src/cotutorial/secret_relay.py` oraz projektowany moduł równoległego `ticket-112` (`src/cotutorial/hil_runtime.py`).

**Poza zakresem tego ticketa dokumentacyjnego:** modyfikacja kodu wykonawczego, zmiana polityk chronionych, wydawanie lub rotacja kluczy produkcyjnych ani delegowanie autonomicznego merge PR-ów lub obejście granic właściciela/walidatora.

<!-- docs:section method -->
## Metoda

1. Statyczna inspekcja implementacji rekordu `CONTRACT` scalonej w `uritime/urtlog` PR #230 (`62a6ab6`, `ticket-221`) oraz porównanie jej z istniejącymi silnikami uprawnień (`ServicePermissionEngine`, `ApprovalReceiptRegistry`, `TaskRegistryEnforcer`).
2. Analiza granic zaufania i zakazów protokołowych w `wellmanifest/uribus` i `wellmanifest/logs`.
3. Mapowanie dostępnych prymitywów tożsamości, decyzji i kustodii sekretów w `PersonAuth`, `SubAuth`, `TellMesh`, `Lockerless` oraz warstwy wykonawczej `cotutorial`.
4. Identyfikacja konkretnych luk między stanem obecnym a modelem delegacji czasowej opartej na `CONTRACT`, a następnie zaprojektowanie docelowej architektury dwupłaszczyznowej i wieloetapowego planu wdrożenia.

<!-- docs:section evidence -->
## Dowody

Bezpośrednia inspekcja plików źródłowych potwierdza następujące fakty implementacyjne:

1. **Rekord `CONTRACT` już istnieje w `uritime/urtlog/src/urtlog/dsl.py` i `uribus_client.py` (PR #230, commit `62a6ab6`):**
   - `VALID_KINDS` zawiera `"contract"`, `DSL_KIND_PREFIXES["contract"] = "CONTRACT"`, `VALID_LOG_TYPES` zawiera `"contract"`, a `VALID_STAGES` zawiera `"ratified"`.
   - `_CONTRACT_STATUSES = frozenset({"draft", "proposed", "active", "superseded", "revoked", "expired", "canceled"})`.
   - Funkcja `normalize_contract_metadata()` narzuca zamknięty zestaw pól (`{"id", "digest", "parties", "terms", "effective", "expires", "supersedes"}`): wymaga `digest` w formacie `sha256:<64 hex>`, niepustej listy `parties`, referencji `terms` wyłącznie jako `URN`, `URI` lub `sha256` (zabrania wklejania surowego tekstu umowy), waliduje znaczniki RFC3339 `effective` i `expires` (`expires > effective`) oraz opcjonalny identyfikator poprzednika `supersedes`.
   - Konstruktor `build_uribus_record()` i metoda `UrtEventRecord.to_dsl()` serializują blok `CONTRACT(id=..., digest=..., parties=..., terms=..., effective=..., expires=..., supersedes=...)`.
   - `project/ticket-221/README.md` zaznacza wprost: *"It is an inert, queryable declaration: it does not grant execution, sync, review or merge authority."*
2. **Rozdzielenie dowodu (`UriBus`) od władzy wykonawczej (`wellmanifest/uribus`, `wellmanifest/logs`):**
   - `wellmanifest/uribus/docs/URIBUS.md` zabrania przesyłania `grants` i `capability_grants` w żądaniu `wellmanifest.uribus/call/v1` — autorytatywny pozostaje wyłącznie silnik uprawnień hosta.
   - `wellmanifest/logs/docs/information/uribus-autonomy-integration.md` wymusza niezmienniki: `busGrantsExecutionAuthority: false`, `busGrantsLeaseAuthority: false`, `busGrantsMergeAuthority: false`, `requireIndependentValidatorForMerge: true`, `accessContextFailClosed: true`, `forbidUnboundReplay: true`, `forbidWildcardRoles: true`.
3. **Warstwa podpisanych zgód w `uritime/urtlog/src/urtlog/approval_receipts.py` i `service_permissions.py`:**
   - `ApprovalReceipt` (`schema="tellmesh.grant-receipt/v1"`, prefiks tokenu `tmrcpt1.`, `signature_alg="hmac-sha256"`) posiada już pola: `receipt_id`, `issuer`, `principal`, `uri_pattern`, `effects`, `issued_at`, `expires_at`, `tenant`, `subject_kind`, `grant_id`, `approved_by`, `risk_class` (`read_only`, `reversible`, `boundary`, `governance`), `jti`, `single_use`, `plan_hash`, `command_payload_sha256`, `max_mutations`, `max_cost_amount`, `max_cost_currency`.
   - `JtiReplayStore` zapewnia jednorazowe zużycie `jti`, `assert_secret_free()` blokuje pola sekretne wewnątrz paragonu, a `ApprovalReceiptRegistry` obsługuje rotację kluczy (`rotate_issuer_key`) i trwałą listę unieważnień (`revoke`).
   - `ServicePermissionEngine` z `CapabilityGrant` odrzuca dziką rolę `*`, sprawdza `placement_mode` (`local-only` dla urządzeń) i przy włączonym `receipt_verifier` wymaga kryptograficznego `approval_receipt` dla efektów mutujących (`bare approved=True rejected`).
   - `escalate_permission_denial()` oraz `grants_from_approved_decisions()` w `tellmesh_decisions.py` potrafią eskalować odmowy do TellMesh, synchronizować `revocations` i zamieniać zatwierdzenia tras bez `plan_hash` na czasowe `CapabilityGrant`, ale odrzucają surowy `plan_hash` w tzw. *ambient grants*.
4. **Ograniczona delegacja w `uritime/urtlog/src/urtlog/delegation.py` i `delegation_runtime.py`:**
   - `ResourceBinding` wymusza referencje `credential_refs` przez `DataRef(urn=..., sensitivity="secret")` (zakaz osadzania surowych sekretów).
   - `compile_task_mcp_registry()` kompiluje krótkotrwały rejestr `wellmanifest.mcp/registry/v1` (maksymalnie `MAX_REGISTRY_TTL_SECONDS = 300`, `MAX_REGISTRY_OPERATIONS = 64`), ale nie rozwiązuje jeszcze relacji do rekordu `CONTRACT` ani jego wielokrotnego wykorzystania w dłuższym oknie.
5. **Retencja `uritime/urtlog/src/urtlog/retention.py`:**
   - `compact_store()` przycina zdarzenia wyłącznie na podstawie `at_us >= cutoff_us` (`keep_days`) oraz limitu liczby wierszy (`max_events`, z opcjonalnym zachowaniem `preserve_sources`). Nie rozpoznaje `kind='contract'` ani daty `expires` kontraktu. Z audytu `ticket-220` (`uribus-storage-ticket-state-standard-audit-2026-12-13.md`) wynika dodatkowo, że konfiguracja `--keep-days 0.5 --max-events 5000` potrafi skrócić okno aktywne do ~20 minut podczas sztormu zdarzeń.
6. **Tożsamość i zakresy w `PersonAuth` oraz `SubAuth`:**
   - `Principal::fromSubject($issuer, $subject)` w `personauth/personauth-com` wylicza deterministyczny, nieujawniający e-maila identyfikator `pa:<sha256(issuer + "\0" + sub)>`.
   - `Provider::userinfo()` weryfikuje nieprzezroczyste (*opaque*) tokeny dostępowe online (`revoked = 0 AND expires_at >= now`).
   - `personauth/docs/docs/session-service.md` definiuje referencje `scope://<domain>/<organization>/<project>[/<workspace>[/<user>]]`, `session://browser/<id>`, `grant://browser/<id>` i `service://...` dla przekazywania gotowych sesji bez ujawniania haseł lub ciasteczek.
   - `personauth/subauth/docs/ARCHITECTURE.md` oddziela weryfikację tożsamości requestu (tokeny/HS256/nagłówki) od polityki domenowej właściciela.
7. **TellMesh (`permissions-api.php`, `deploy-grant.php`, `owner-autonomy-api.php`):**
   - `perm_mint_signed_grant()` podpisuje `tmrcpt1.` kluczem `receipt_signing_secret` (`hmac-sha256`), blokuje samozatwierdzenie (`decided_by != requested_by`), przy `effect=deploy` wymaga potwierdzenia `checked_plan_hash`, a unieważnienia zapisuje w `autonomy_revocations`.
   - Stojące zgody (`tellmesh-pregrant`) są obecnie twardo ograniczone do `deploy://<device>/*` oraz wzorca `PROC_STANDING_URI_RE` (`proc://device/<dev>/<ns>/*`); wywołania podlegające pod stojącą zgodę muszą każdorazowo pobrać własny paragon przez `action=request`.
8. **Lockerless (`OperationLease.php`, `VaultTokensAndApprovalsTrait.php`, `VaultSharesTrait.php`, `VaultHwKeyTrait.php`):**
   - `OperationLease::issue()` wydaje najkrótszą dzierżawę (`Lease::MIN_TTL`) ograniczoną do dokładnie jednego wpisu (`entry !== '*'`), `origin` i `field`, dopiero po zdalnym odkupieniu (`verify_url`) z dowodem `{tenant, operation, payload_hash, actor, grant_id, call_id}` — lecz wymaga obecnie statycznej konfiguracji pojedynczego wpisu w `$policy`.
   - `VaultHwKeyTrait` rejestruje klucze sprzętowe ECDSA P-256 (`hw_keys`) z monotonicznym licznikiem podpisów `sign_count` (ochrona przed replay).
   - `VaultTokensAndApprovalsTrait` dostarcza `approvalRequest`/`approvalDecide` (czasowe zgody w minutach) i rotowalne tokeny serwisowe (`lk_svc_*` / `lk_cat_*`).
9. **Warstwa wykonawcza `cotutorial/cotutorial` (PR #117 + `ticket-112`):**
   - `auth.py` unifikuje weryfikację obu formatów `tmrcpt1.` (`Format A` dwuczęściowy z osadzonym podpisem heksadecymalnym i `Format B` trójczęściowy `tellmesh-grant-mint`), odrzuca samozatwierdzenie i pobiera klucz weryfikacyjny z pamięci przez `lease_tellmesh_grant_hmac()`.
   - `ops_bridge.py` realizuje bezpieczną interpolację `--var KEY=VALUE`, natywny dispatch `proc://personauth|lockerless|tellmesh|heyasa|governance/*` oraz `execute_tellmesh_verified_owner_handoff` z odrzuceniem stojących delegacji agenta przy `owner_handoff`.
   - `uribus_runtime.py` (`--executor uribus`) emituje spójne zapisy `PLAN` → `LOG` z podpisem wykonawczym `cotutorial.run-receipt/v1`.
   - Projektowany równolegle moduł `hil_runtime.py` (`ticket-112`) wprowadza głębokie linki `https://tellmesh.com/login/permissions.html?request=dec_<16hex>&mode=approve_and_execute`, chronologię aktorów `uritime.uribus.hil-timeline/v1` i przekazywanie łańcucha `custody` (`commissioned_by`, `delegation_chain`, `executed_by`, `recipients`).

<!-- docs:section facts -->
## Fakty

### A. Stan gotowości komponentów w ekosystemie

| Warstwa | Komponent | Co już działa w kodzie | Rola w docelowej delegacji |
| --- | --- | --- | --- |
| Rejestr i DSL | `uritime/urtlog` | Rekord `CONTRACT`, `Custody`, `URT`, B-tree indeksy, `registry.sqlite3` | Jawna deklaracja mandatu, oś czasu, powiązanie przyczynowe i statusy cyklu życia |
| Magistrala | `wellmanifest/uribus` + `urtlog` | `wellmanifest.uribus/call/v1`, pary `PLAN`→`LOG`, idempotencja | Przepływ wywołań bez przekazywania `grants` w treści komunikatu |
| Tożsamość | `PersonAuth` + `SubAuth` | `pa:<sha256>`, Device Grant, `UserInfo`, `scope://`, `session://` | Korzeń tożsamości człowieka (`grantor`) i izolacja sesji roboczych |
| Decyzje i podpisy | `TellMesh` | `tmrcpt1.`, `autonomy_decisions`, `autonomy_revocations`, `plan_hash` | Ratyfikacja kontraktu przez człowieka, wydawanie i natychmiastowe unieważnianie grantów |
| Kustodia sekretów | `Lockerless` | `OperationLease`, `grant.create`, `approval.request/decide`, `hw_keys` | Wydawanie krótkotrwałych dzierżaw sekretów i opcjonalny podpis sprzętowy P-256 |
| Wykonawca | `cotutorial` + `heyasa` | `--executor uribus`, `ops_bridge.py`, `hil_runtime.py`, `tmrcpt1.` verify | Egzekwowanie bramek przed każdym krokiem, wykonywanie procedur i pauza `awaiting_human` |

### B. Dziesięć konkretnych luk zidentyfikowanych w obecnym kodzie

1. **`CONTRACT` w `urtlog` jest całkowicie bierny (brak projekcji i indeksów wykonawczych):** `events.jsonl` przechowuje rekordy `contract`, lecz nie istnieje tabela projekcji `contracts`, która utrzymywałaby aktualny stan (`draft` → `active` → `revoked`/`superseded`/`expired`), rozliczała limity ani blokowała duplikatów czy konfliktujących następców.
2. **Retencja `compact_store()` może usunąć aktywny `CONTRACT` z gorącego magazynu:** Przy `--max-events 5000` (lub krótkim `keep_days`) aktywny kontrakt wielodniowy wypada z tabeli `events` tak samo jak zwykłe logi, co przerywa lokalne rozwiązywanie mandatu w oknie 12 h.
3. **`ApprovalReceipt` (`tmrcpt1.`) nie wiąże się kryptograficznie z `CONTRACT` ani ze `scope://`:** Brak opcjonalnych pól `contract_id`, `contract_digest`, `scope_uri`, `delegation_depth`, `max_calls` i `rate_limit`, a weryfikacja używa wyłącznie symetrycznego `hmac-sha256` (co wymaga współdzielenia sekretu HMAC z weryfikatorami). Brakuje podpisu asymetrycznego (Ed25519 / ECDSA P-256 przez JWKS).
4. **Stojące zgody TellMesh (`tellmesh-pregrant`) nie obsługują kontraktów wielozasobowych:** `perm_find_active_device_*` i `PROC_STANDING_URI_RE` akceptują tylko `deploy://<dev>/*` oraz `proc://device/<dev>/<ns>/*`, ignorując mandaty `CONTRACT` obejmujące heterogeniczne zasoby (`proc://lockerless/...`, `proc://heyasa/...`, `scope://...`, `session://...`) oraz brakuje dedykowanego endpointu weryfikującego pojedyncze kroki kontraktu (`redeem_contract_step`).
5. **`Lockerless::OperationLease` obsługuje wyłącznie statyczną politykę pojedynczego wpisu:** Mechanizm `verify_url` jest już idealny architektonicznie (weryfikuje dowód poza pasmem dla `payload_hash` i `grant_id`), ale wymaga stałego `$policy['entry']`, zamiast akceptować zbiór `credential_refs` wynikający z ratyfikowanego i aktywnego kontraktu TellMesh.
6. **Brak trwałego licznika użycia dla ograniczeń ilościowych (`max_mutations`, `max_calls`, budżet):** `ApprovalReceipt` deklaruje pola `max_mutations` i `max_cost_amount`, jednak żaden komponent nie utrzymuje atomowego licznika zapytań/mutacji powiązanego z `contract_id` ani oknem czasowym.
7. **`cotutorial` nie posiada jeszcze egzekutora `ContractEnforcer` ani flagi `--contract`:** Choć `cotutorial` weryfikuje pojedynczy `tmrcpt1.` i buduje chronologię HiL, brakuje mu warstwy rozwiązującej `CONTRACT` w `UriBus`, sprawdzającej bieżące unieważnienia w TellMesh przed mutacją oraz automatycznie przerywającej wykonanie ze statusem `awaiting_human` i linkiem `dec_<16hex>` po wyjściu poza mandat.
8. **Standardy `wellmanifest/uribus` i `wellmanifest/logs` nie opisują jeszcze rodziny tras `contracts`:** Brak w zamkniętych słownikach schematów przestrzeni `proc://uribus/contracts/*` (`propose`, `ratify`, `resolve`, `verify`, `revoke`, `list`, `usage`), co powoduje rozjazd między walidatorem schematów a docelową warstwą decyzji.
9. **`PersonAuth` wydaje wyłącznie nieprzezroczyste tokeny sesyjne (`UserInfo`):** Sam `PersonAuth` nie wystawia krótkotrwałych podpisanych atestacji Ed25519 nad arbitralnym `contract_digest`; konieczne jest oparcie podpisu na `TellMesh` (po zalogowaniu przez PersonAuth) z opcjonalnym współpodpisem sprzętowym (`Lockerless` `hw_keys` P-256) lub dodanie dedykowanego endpointu atestacji w `PersonAuth`.
10. **Granica operacji niezbywalnych (`owner-only`) wymaga twardego wymuszenia poza treścią kontraktu:** Bez jawnej czarnej listy w kodzie weryfikatora błędnie skonfigurowany `CONTRACT` mógłby próbować delegować `*pr:merge*`, `*pr:approve*`, modyfikację polityk ochrony gałęzi czy przejęcie obcej dzierżawy — co stoi w bezpośredniej sprzeczności z regułami `wellmanifest/autonomy` i `wellmanifest/merge`.

<!-- docs:section hypotheses -->
## Hipotezy i architektura docelowa

### 1. Zasada naczelna: rozdzielenie płaszczyzny przejrzystości (`UriBus`) od płaszczyzny władzy kryptograficznej

Aby zachować niezmienniki `wellmanifest/uribus` i `wellmanifest/logs`, projekt wprowadza ścisły podział na dwie płaszczyzny połączone skrótem kryptograficznym `contract_digest`:

- **Płaszczyzna A — `UriBus` (`URTLog`) jako jawny rejestr stanu, zasad i pochodzenia (*Evidence & State Plane*):** przechowuje rekord `CONTRACT`, historię jego zmian (`draft` → `proposed` → `active` → `revoked`/`superseded`/`expired`), zdarzenia `PLAN` → `LOG`, liczniki zużycia oraz pełny łańcuch `Custody`. Zapis w `UriBus` jest dowodem i punktem odniesienia; sam w sobie nigdy nie uprawnia do uruchomienia mutacji ani pobrania sekretu.
- **Płaszczyzna B — `PersonAuth` + `TellMesh` + `Lockerless` jako źródło władzy i kustodii (*Authority & Custody Plane*):** tożsamość człowieka (`pa:<sha256>`) potwierdzona przez `PersonAuth` (opcjonalnie wzmocniona kluczem sprzętowym ECDSA P-256 w `Lockerless`) ratyfikuje `contract_digest` w `TellMesh`. `TellMesh` podpisuje dowód zgody (`tmrcpt1.`, docelowo asymetrycznie Ed25519/ES256) i publikuje status unieważnień, a `Lockerless` wydaje czasowe dzierżawy konkretnych pól sekretów (`OperationLease`) dopiero po pozytywnej weryfikacji dowodu poza pasmem.

```mermaid
flowchart LR
  Human["Człowiek (PersonAuth pa:&lt;sha256&gt; + HwKey P-256)"] -->|"1. Ratyfikuje contract_digest"| TellMesh["TellMesh Permissions Hub"]
  TellMesh -->|"2. Podpisuje tmrcpt1. / atestację"| UriBus["UriBus / URTLog (Rekord CONTRACT + Projekcja)"]
  Agent["Agent / Planista (HeyAsa / Willman)"] -->|"3. Proponuje mandat i wywołuje --contract"| Cotutorial["cotutorial ContractEnforcer"]
  UriBus -->|"4. Dostarcza kanoniczny dokument i status"| Cotutorial
  TellMesh -->|"5. Sprawdza podpis i brak unieważnienia"| Cotutorial
  Cotutorial -->|"6. Zdalne odkupienie (payload_hash + contract_digest)"| Lockerless["Lockerless Vault (OperationLease)"]
  Lockerless -->|"7. Krótkotrwała dzierżawa pola (bez logowania)"| Target["Zasób / Sandbox / Urządzenie / API"]
  Cotutorial -->|"8. Zapisuje PLAN -> LOG (Custody)"| UriBus
```

### 2. Kanoniczny dokument mandatu (`uritime.contract-mandate/v1`) i jego wiązanie z `CONTRACT`

Istniejąca funkcja `normalize_contract_metadata()` z `ticket-221` wymaga zamkniętego zbioru 7 pól w bloku `CONTRACT(...)` i zabrania umieszczania tam dowolnego tekstu. Zamiast rozbudowywać i łamać parser `dsl.py`, cała polityka delegacji jest serializowana jako deterministyczny (kanoniczny JSON o posortowanych kluczach) dokument `uritime.contract-mandate/v1`, przechowywany pod URN/URI wskazanym w `CONTRACT.terms`, a jego skrót SHA-256 stanowi wartość `CONTRACT.digest`.

Przykładowy dokument `uritime.contract-mandate/v1` (całkowicie pozbawiony surowych sekretów):

```json
{
  "schema": "uritime.contract-mandate/v1",
  "contract_id": "ctr_20261213_twinerd_verify",
  "scope_uri": "scope://personauth/tom/twinerd",
  "grantor": {
    "principal": "human:pa:0000000000000000000000000000000000000000000000000000000000000001",
    "issuer": "https://personauth.com",
    "auth_strength": ["personauth_oidc", "lockerless_hwkey_p256"]
  },
  "grantees": [
    "executor:cotutorial",
    "agent:heyasa"
  ],
  "time_window": {
    "effective": "2026-12-13T12:00:00Z",
    "expires": "2026-12-14T00:00:00Z",
    "max_step_ttl_s": 300
  },
  "resources": {
    "allowed_uri_patterns": [
      "proc://tellmesh/decisions/list",
      "proc://heyasa/status",
      "proc://device/twinerd-vm/docker/inspect/v1",
      "session://browser/*"
    ],
    "forbidden_uri_patterns": [
      "*pr:merge*",
      "*pr:approve*",
      "*policy*",
      "*branch-protection*",
      "*delete_repo*",
      "proc://governance/owner_handoff*"
    ],
    "allowed_effects": ["read", "write", "exec"],
    "allowed_placements": ["local", "lan"]
  },
  "credentials": {
    "allowed_credential_refs": [
      "urn:lockerless:entry:tellmesh-ci-ops:api_token",
      "urn:lockerless:entry:twinerd-demo:service_key"
    ],
    "require_operation_lease": true,
    "lease_ttl_s": 120
  },
  "rules": {
    "max_risk_class": "reversible",
    "max_calls": 20,
    "max_mutations": 5,
    "rate_limit_per_min": 6,
    "max_delegation_depth": 2,
    "allow_subdelegation": true,
    "require_plan_log_pair": true,
    "on_out_of_scope": "awaiting_human"
  }
}
```

Odpowiadający mu rekord `CONTRACT` w `UriBus` (`uritime.urtlog.record/v2`) jest w 100% zgodny z aktualnym parserem `src/urtlog/dsl.py`:

```text
CONTRACT URT(at=2026-12-13T12:00:00Z, range=2026-12-13T12:00:00Z/2026-12-14T00:00:00Z)
  URI(proc://uribus/contracts/ratify)
  URN_IN(urn:uritime:mandate:ctr_20261213_twinerd_verify)
  URN_OUT(urn:tellmesh:receipt:rcpt_tm_example_0001)
  STATUS(active)
  STAGE(stage=ratified, log_type=contract)
  CONTRACT(
    id=ctr_20261213_twinerd_verify,
    digest=sha256:<64hex_kanonicznego_json>,
    parties=human:pa:<64hex>|executor:cotutorial|agent:heyasa,
    terms=urn:uritime:mandate:ctr_20261213_twinerd_verify|urn:tellmesh:decision:dec_example_0001|urn:lockerless:policy:pol_example_0001,
    effective=2026-12-13T12:00:00Z,
    expires=2026-12-14T00:00:00Z
  )
```

### 3. Czterofazowy cykl życia decyzji i delegacji

```mermaid
sequenceDiagram
  autonumber
  participant A as "Agent / Planista (HeyAsa)"
  participant U as "UriBus / URTLog"
  participant H as "Człowiek (PersonAuth + HwKey)"
  participant T as "TellMesh Permissions Hub"
  participant C as "cotutorial (ContractEnforcer)"
  participant L as "Lockerless Vault"

  A->>U: "1. PROPOSE: CONTRACT(status=proposed, digest=sha256:...)"
  A->>T: "2. request_decision(contract_id, contract_digest, uri_patterns, ttl)"
  T-->>A: "dec_<16hex> + link /login/permissions.html?request=dec_<16hex>"
  H->>T: "3. RATIFY: logowanie PersonAuth (+ opcj. podpis HwKey) + decide(approve)"
  T-->>T: "Wystawia tmrcpt1. powiązany z contract_id i contract_digest"
  T->>U: "4. Emisja CONTRACT(status=active, stage=ratified) + URN_OUT(receipt)"
  A->>C: "5. EXECUTE: cotutorial --executor uribus --contract ctr_..."
  C->>U: "Pobiera mandat + sprawdza status aktywny i limit użycia"
  C->>T: "Weryfikuje podpis tmrcpt1., termin i brak wpisu w autonomy_revocations"
  alt "Krok mieści się w kontrakcie i potrzebuje sekretu"
    C->>L: "6. Żąda OperationLease z contract_digest i payload_hash"
    L->>T: "verify_url -> potwierdza ważność kontraktu i kroku"
    L-->>C: "Krótkotrwała dzierżawa (MIN_TTL) w pamięci"
    C->>U: "Emisja PLAN -> LOG (Custody + contract_ref)"
  else "Krok wykracza poza mandat lub limit wyczerpany"
    C->>T: "Eskaluje nowy wniosek dec_<16hex> dla pojedynczego kroku"
    C->>U: "Zapisuje status awaiting_human + link TellMesh i zatrzymuje mutację"
  end
  opt "Unieważnienie / Wygaśnięcie"
    H->>T: "revoke(contract_id / receipt_id)"
    T->>U: "Emisja CONTRACT(status=revoked) -> blokada natychmiastowa (fail-closed)"
  end
```

Poszczególne fazy działają następująco:

1. **Faza 1 — `PROPOSE` (Propozycja mandatu):** Agent lub narzędzie buduje kanoniczny dokument `uritime.contract-mandate/v1`, zapisuje go pod adresem treściowym (bez sekretów), publikuje na `UriBus` rekord `CONTRACT(status=proposed)` i rejestruje w TellMesh wniosek `dec_<16hex>` z dokładnym `contract_digest`. Na tym etapie kontrakt nie daje żadnych praw.
2. **Faza 2 — `RATIFY` (Poświadczenie człowieka):** Właściciel po uwierzytelnieniu w `PersonAuth` (`pa:<sha256>`) akceptuje zakres, zasoby, limity oraz czas `effective..expires` w TellMesh (dla `risk_class` `boundary` opcjonalnie lub obowiązkowo ze sprzętowym współpodpisem P-256 `hw_keys` z weryfikacją rosnącego `sign_count`). TellMesh odrzuca samozatwierdzenie (`decided_by != requested_by`), podpisuje atestację powiązaną z `contract_id` i `contract_digest`, a na `UriBus` pojawia się rekord `CONTRACT(status=active, stage=ratified)`.
3. **Faza 3 — `DELEGATE & EXECUTE` (Delegowane wykonanie w `cotutorial`):** Przed każdym krokiem (zwłaszcza mutującym lub sięgającym po sekret) `cotutorial` oraz `ServicePermissionEngine` uruchamiają 8-punktową bramkę fail-closed. Jeżeli krok nie wymaga bezpośredniego hasła — wykonuje się z pełnym śladem `PLAN` → `LOG` i łańcuchem `Custody`. Jeżeli potrzebuje sekretu z `Lockerless`, `OperationLease` przyjmuje wskazanie `credential_ref` należące do kontraktu i przed wydaniem dzierżawy odpytuje zwrotnie TellMesh/weryfikator dla danego `payload_hash` i `contract_digest`.
4. **Faza 4 — `REVOKE / SUPERSEDE / EXPIRE` (Zakończenie i unieważnienie):** Każda ze stron z prawem cofnięcia (człowiek w TellMesh lub lokalny operator z odpowiednią rolą w `UriBus`) może unieważnić kontrakt (`CONTRACT(status=revoked)` + wpis `autonomy_revocations`) albo zastąpić go węższym następcą (`supersedes=<poprzedni_id>`). Kolejny krok przed wykonaniem odbija się natychmiastowym błędem `contract_revoked`.

### 4. Ośmiopunktowa bramka fail-closed w `cotutorial` i `ServicePermissionEngine`

Każdy mutujący lub wymagający sekretu krok w `cotutorial` (`uribus_runtime.py` + `ops_bridge.py` + `hil_runtime.py`) oraz wywołanie chronione przez `ServicePermissionEngine` w `urtlog` musi przejść kolejno wszystkie 8 sprawdzeń (dowolny błąd przerywa mutację fail-closed):

1. **Rozwiązanie i integralność treści:** pobranie dokumentu mandatu i sprawdzenie, że `sha256(canonical_json(mandate)) == CONTRACT.digest`.
2. **Weryfikacja podpisu i podmiotowości człowieka:** weryfikacja podpisu atestacji (`tmrcpt1.` / docelowo Ed25519 JWKS) przez zaufanego wystawcę oraz potwierdzenie, że `grantor.principal` (`human:pa:...`) różni się od wykonawcy i inicjatora (zakaz samozatwierdzenia).
3. **Okno czasowe `URT`:** `effective <= now_utc <= expires` (z maksymalnym dopuszczalnym rozjazdem zegara ±60 s).
4. **Brak unieważnienia (stan aktywny):** sprawdzenie zarówno w lokalnej projekcji `contracts` (`status == 'active'`), jak i — dla operacji mutujących lub gdy pamięć podręczna przekroczyła TTL odświeżania — w kanale unieważnień TellMesh (`autonomy_revocations`).
5. **Dopasowanie wywołującego i głębokości delegacji:** wywołujący znajduje się w `grantees` lub ma ważną poddelegację o długości `<= max_delegation_depth`.
6. **Zasada zawężania zakresu (*Attenuation-Only*) i niezmienna czarna lista:** docelowe `uri`, `effect`, `placement`, `risk_class` i `credential_refs` są ścisłym podzbiorem mandatu oraz **nie pasują** do `forbidden_uri_patterns` ani do wbudowanej w kod niezmiennej czarnej listy operacji właścicielskich (`*pr:merge*`, `*pr:approve*`, `*policy*`, `*branch-protection*`, `*delete_repo*`, kradzież obcej dzierżawy).
7. **Atomowe rozliczenie limitów (`max_calls`, `max_mutations`, `rate_limit_per_min`):** rezerwacja slotu w tabeli `contract_usage` przed wykonaniem akcji; przy przekroczeniu limitu krok nie rusza.
8. **Kustodia i fallback HiL:** przy wyjściu kroku poza mandat i polityce `on_out_of_scope == "awaiting_human"`, `cotutorial` automatycznie rejestruje jednorazowy wniosek `dec_<16hex>` w TellMesh, emituje zdarzenie `LOG(status=awaiting_human)` z linkiem zatwierdzenia i kończy przebieg bez naruszania stanu systemu.

### 5. Zasada zawężania poddelegacji (*Attenuation*) i łańcuch `Custody`

Jeżeli kontrakt dopuszcza poddelegację (`allow_subdelegation: true`, np. człowiek → `agent:heyasa` → `executor:cotutorial` dla podzadania `ticket-223`), każdy kolejny poziom może parametry wyłącznie **zawężać** względem kontraktu nadrzędnego:

- zbiór URI i `credential_refs`: wyłącznie równy lub węższy podzbiór,
- efekty (`effects`) i `risk_class`: równe lub niższe według rankingu `_PERMISSION_RANK`,
- okno czasowe: `child.effective >= parent.effective` oraz `child.expires <= parent.expires`,
- budżet i mutacje: suma limitów dzieci nie przekracza pozostałej puli rodzica,
- identyfikowalność: każdy rekord `PLAN` i `LOG` w `UriBus` niesie pełną strukturę `Custody`: `commissioned_by = "human:pa:<64hex>"`, `delegation_chain = ["human:pa:<64hex>", "agent:heyasa", "executor:cotutorial"]`, `executed_by = "executor:cotutorial"` oraz referencję do kontraktu w `URN_IN`.

### 6. Zgodność z oknem 12 h / archiwum 3 dni w `uritime/urtlog`

Zgodnie z wnioskami audytu `ticket-220` (`uribus-storage-ticket-state-standard-audit-2026-12-13.md`), główny dziennik `events` ulega szybkiej rotacji przy `--max-events 5000`. Aby aktywne kontrakty nigdy nie zniknęły w trakcie pracy autonomii:

1. Dziennik zdarzeń (`events` / `events.jsonl`) nadal przechowuje niemodyfikowalne zdarzenia `CONTRACT(...)` w porządku czasowym, podlegając standardowej retencji 12 h gorącego okna i 3 dni skompresowanego archiwum.
2. Obok tabeli `events` w `urilog.sqlite3` (lub w wydzielonej tabeli projekcji stanu obok `registry.sqlite3`) powstają dwie lekkie tabele projekcji:
   - `contracts_state(contract_id PK, digest, status, grantor, parties_json, terms_json, effective_us, expires_us, supersedes, revoked_at_us, updated_at_us, last_event_id)`
   - `contract_usage(contract_id PK, calls_used, mutations_used, window_start_us, window_calls, last_call_us)`
3. Retencja rekordów w `contracts_state` zależy wyłącznie od cyklu życia mandatu: wpis pozostaje aktywny przez cały czas obowiązywania (`expires_us`), a po wygaśnięciu lub unieważnieniu jest utrzymywany przez co najmniej 3 dni karencji audytowej (`max(expires_us, revoked_at_us) + 3 dni`), całkowicie niezależnie od limitu `--max-events` w tabeli `events`.

### 7. Nowa rodzina tras `UriBus`: `proc://uribus/contracts/*`

Rozszerzenie `wellmanifest/uribus` oraz `uritime/urtlog` o rodzinę `contracts` porządkuje komunikację między agentami, `cotutorial` a hostem bez łamania zakazu `grants` w komunikacie `call/v1`:

| Trasa `UriBus` | Efekt | Cel i walidacja |
| --- | --- | --- |
| `proc://uribus/contracts/propose` | `write` | Rejestruje propozycję mandatu (`CONTRACT(status=proposed)`) i weryfikuje brak sekretów |
| `proc://uribus/contracts/ratify` | `boundary` | Przyjmuje podpisaną atestację z TellMesh/PersonAuth, sprawdza skrót i aktywuje projekcję |
| `proc://uribus/contracts/resolve` | `read` | Rozwiązuje `contract_id` → kanoniczny dokument + aktualny status + pozostałą pulę mutacji |
| `proc://uribus/contracts/verify` | `read` | Wykonuje suchą ocenę kroku (`uri`, `effect`, `credential_refs`) względem bramki 8-punktowej |
| `proc://uribus/contracts/revoke` | `write` | Unieważnia kontrakt w projekcji lokalnej i zapisuje `CONTRACT(status=revoked)` |
| `proc://uribus/contracts/list` | `read` | Zwraca aktywne lub wygasłe kontrakty z filtrem `grantor`, `grantee`, `scope_uri` |
| `proc://uribus/contracts/usage` | `read` | Raportuje zużycie limitów `calls_used` / `mutations_used` |

<!-- docs:section limitations -->
## Ograniczenia

1. **Operacje trwale niezbywalne (niezależne od istnienia `CONTRACT`):** Nawet przy ważnym, ratyfikowanym kontrakcie kod weryfikatora musi twardo odmawiać delegacji operacji zastrzeżonych dla niezależnego Walidatora lub bezpośredniej interwencji właściciela (`gh pr merge`, `gh pr review`, modyfikacja reguł ochrony gałęzi, zmiana polityk weryfikatora, usunięcie repozytorium). Dla `owner_handoff` bez jawnego potwierdzenia konkretnego `requestDigest` przez TellMesh zachowuje się dotychczasową twardą blokadę stojących delegacji.
2. **Ograniczenia symetrycznego HMAC (`hmac-sha256`):** Dopóki atestacje TellMesh używają wyłącznie symetrycznego sekretu HMAC, każdy weryfikator wykonawczy (`cotutorial`, `urtlog`) potrzebuje dostępu do tego samego klucza weryfikacyjnego (obecnie przez tymczasową dzierżawę z `Lockerless`). Przejście na podpisy asymetryczne (Ed25519 lub ECDSA P-256 + publiczny JWKS) jest warunkiem pełnego rozdzielenia weryfikacji od zdolności wystawiania paragonów.
3. **Spójność rozproszonego unieważniania i zegary:** Pomiędzy kliknięciem *Revoke* przez człowieka w TellMesh a odpytaniem z odległego węzła występuje okno opóźnienia sieciowego. Dlatego każdy krok mutujący oraz każde wydanie dzierżawy `Lockerless` musi wymagać świeżego sprawdzenia statusu unieważnień (lub krótkiego `lease_ttl_s <= 120` s) oraz tolerancji zegara nie większej niż ±60 s.
4. **Zależności operacyjne wykryte równolegle:** Przed produkcyjnym włączeniem warstwy kontraktów na hoście trzeba wdrożyć naprawę sztormu `approval/register` i limitu `--max-events 5000` z audytu `ticket-220` oraz poszerzyć listę dopuszczonych ścieżek `onedev-agent` dla `heyasa` (obecna blokada `HEYASA_SCOPE_NOT_ADMITTED` na PR #1462).

<!-- docs:section recommendations -->
## Rekomendacje i plan wdrożenia

Proponowana kolejność wdrożenia podzielona na cztery spójne fale prac (oddzielne tickety w docelowych repozytoriach):

| Fala | Docelowe repozytoria | Zakres zmian technicznych | Kryterium akceptacji i weryfikacji |
| --- | --- | --- | --- |
| **Fala 1: Fundament `UriBus` i projekcja** | `uritime/urtlog` | Dodać tabele `contracts_state` i `contract_usage` w `store.py`, wyłączyć aktywne kontrakty spod przedwczesnego usunięcia w `retention.py` (+3 dni po wygaśnięciu), dodać trasy `proc://uribus/contracts/*` oraz rozszerzyć `ApprovalReceipt` o opcjonalne pola `contract_id`, `contract_digest`, `scope_uri`, `max_calls`. | Testy retencji potwierdzają przeżycie aktywnego `CONTRACT` przy `--max-events 100`; testy negatywne odrzucają fałszywy `digest` i nadmiarowe mutacje. |
| **Fala 2: Atestacja w `TellMesh` (+ asymetria)** | `tellmesh/tellmesh-com`, `personauth/personauth-com` | Dodać w `permissions-api.php` obsługę wniosków typu `contract_mandate` powiązanych z `contract_digest`, endpoint weryfikacji kroku `action=redeem_contract_step` dla wywołań z `OperationLease`, wsparcie dla podpisów Ed25519/ES256 (JWKS) oraz opcjonalne współpodpisanie sprzętowe z `Lockerless`. | Wniosek `dec_<16hex>` zatwierdzony przez człowieka wystawia paragon z `contract_digest`; natychmiastowe `revoke` blokuje `redeem_contract_step` kodem `403`. |
| **Fala 3: Dynamiczna kustodia `Lockerless`** | `lockerless/lockerless-com` | Rozszerzyć `OperationLease::issue()` z pojedynczego statycznego wpisu na zakres `credential_refs` walidowany zwrotnie w `TellMesh` względem aktywnego `contract_digest` i `payload_hash`, przenosząc `scope://` oraz `contract_id` do audytu dzierżawy. | Próba pobrania sekretu spoza `allowed_credential_refs` kontraktu lub z unieważnionego kontraktu zwraca `403 forbidden`; sekret nie trafia do logów `UriBus`. |
| **Fala 4: Egzekutor `cotutorial`, standard i `heyasa`** | `cotutorial/cotutorial`, `wellmanifest/uribus`, `wellmanifest/logs`, `heyasa/heyasa` | Dodać w `cotutorial` flagę `--contract <id|urn>` i moduł `ContractEnforcer` oparty o bramkę 8-punktową oraz automatyczny fallback `awaiting_human` (`hil_runtime.py`); zarejestrować rodzinę `contracts` w `wellmanifest/uribus` i `wellmanifest/logs`; podłączyć automatyczne odtwarzanie tutoriali w `heyasa`. | Pełny przebieg e2e w `cotutorial --executor uribus --contract ...` przechodzi kroki w zakresie mandatu, pobiera krótką dzierżawę z `Lockerless`, a przy kroku spoza zakresu pauzuje w `awaiting_human` z linkiem `dec_<16hex>`. |
