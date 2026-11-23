---
{
  "schema": "wellmanifest.docs/document/v2",
  "id": "urtlog-polyglot-interoperability",
  "kind": "analysis",
  "version": 1,
  "title": "URTLog w PHP, JavaScripcie, TypeScripcie i narzędziach AI",
  "status": "draft",
  "owner": "uritime/urtlog",
  "scope": "repository",
  "updated": "2026-11-23",
  "source_revision": "0f23d6e98018b5fb066fe63137988640d949604d",
  "priority": "P2",
  "evidence": [
    "repo://uritime/urtlog/src/urtlog/server.py",
    "repo://uritime/urtlog/src/urtlog/dsl.py",
    "repo://uritime/urtlog/src/urtlog/store.py"
  ]
}
---

# URTLog w PHP, JavaScripcie, TypeScripcie i narzędziach AI

<!-- docs:section summary -->
## Wniosek

URTLog zachowuje jeden zapis, retencję i projekcje. PHP oraz Node.js używają
wspólnego kontraktu HTTP/JSON, frontend czyta przez backend Heyasa, a AI przez
MCP. Projekcja OTLP służy telemetrii. [ArchPat](https://github.com/semcod/archpat/blob/67d7169b7df8fba044025e5f2b412b2cc5f6ed49/docs/DESIGN.md),
[adaptery URTLog](URTLOG_LAYER_ADAPTERS_HEYASA_REUSE.md).

<!-- docs:section details -->
## Kontrakt i implementacja

1. **JSON.** `POST /v2/events` przyjmuje kopertę CloudEvents z istniejącego
   szkicu URT Record 0.1.0. `dataschema` wskazuje przypięty schemat payloadu.
   Zachować `execution.uri`, czas, wejścia i wyjścia. Dopasować
   `(source,id)` do obecnego `event_id` i odtwarzać mapę po restarcie.
   Identyczne ponowienie zwraca tę samą referencję, zmieniona treść zwraca
   `409`. DSL pozostaje adapterem tego samego magazynu.
   [CloudEvents](https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/spec.md),
   [OpenAPI 3.1.2](https://spec.openapis.org/oas/v3.1.2.html),
   [JSON Schema 2020-12](https://json-schema.org/draft/2020-12),
   [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457).
2. **Klienci.** PHP używa transportu PSR-18 i opcjonalnie middleware PSR-15.
   Jeden pakiet npm dla JS/TS używa `fetch`, generowanych deklaracji i
   walidacji runtime. Wspólne przykłady testują oba SDK.
   [PSR-18](https://www.php-fig.org/psr/psr-18/),
   [PSR-15](https://www.php-fig.org/psr/psr-15/).
3. **Frontend i eksport.** Zacząć od stronicowanego JSON. Dla aktualizacji na
   żywo dodać SSE z `Last-Event-ID` i kursorem związanym z filtrem i sesją.
   Dla eksportu i odtwarzania przygotować NDJSON. Publikację do brokera
   oprzeć na trwałym odczycie po commit albo atomowym outboxie.
   [WHATWG SSE](https://html.spec.whatwg.org/multipage/server-sent-events.html),
   [NDJSON](https://github.com/ndjson/ndjson-spec).
4. **AI.** Uaktualnić MCP stdio i dodać `outputSchema` dla odczytu rejestru,
   briefu i przebiegu. Wersję serwera pobierać z pakietu. Zdalny MCP wdrożyć
   przez uwierzytelnione Streamable HTTP. W OTLP korelować ślady i logi po
   `trace_id`. Zapisywać URI narzędzia, model żądany i użyty, tokeny,
   `run_id`, decyzję i wersję rejestru.
   [MCP](https://modelcontextprotocol.io/specification/2026-07-28/server/tools),
   [OTLP](https://opentelemetry.io/docs/specs/otlp/),
   [W3C Trace Context](https://www.w3.org/TR/trace-context/).

Wdrożenie zaczyna się od schematu i endpointu JSON oraz wspólnych przykładów w PHP i TS. Następnie
dodać odczyt w Heyasa, SSE, MCP oraz OTLP.
Pilot może użyć istniejącego `proc://heyasa/backlog/observe`. Walidację
nowego transportu rozpocząć od odczytu oryginalnego i odtworzonego zdarzenia
po restarcie oraz porównania projekcji API ze źródłowym potwierdzeniem.

<!-- docs:section validation -->
## Wyniki z działającego serwera

PHP 8.4.11 wstawił rekord przez `POST /v1/events/dsl`. Node.js 20.19.5
i kod z TypeScriptu 5.9.3 ponowiły zapis z tym samym `META(id=…)`.
Zmiana statusu z tym samym ID również zwróciła `inserted=false`.
Odczyt zwrócił jeden pierwotny rekord. MCP stdio zgłosił `2024-11-05`
i wersję `0.3.0` przy pakiecie `0.4.0`. Odczyt rejestru zwrócił
`structuredContent`, a dziewięć narzędzi nie deklarowało `outputSchema`.
Kwalifikacja produkcyjna PLF-29779 jest osobna.
[REST i MCP](../../src/urtlog/server.py).

Zapis z zaufanego procesu Node.js korzysta z DSL z nadanym `META(id=…)`.

```js
const response = await fetch(new URL("/v1/events/dsl", base), {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ dsl }),
  signal: AbortSignal.timeout(5000),
});
if (!response.ok) throw new Error(`URTLog returned ${response.status}`);
const receipt = await response.json();
```

<!-- docs:section risks -->
## Tożsamość i dowód wykonania

Backend Heyasa wyprowadza aktora z sesji. Obecny REST ufa lokalnym
`X-Urtlog-*`, a DSL przyjmuje aktora i właściciela. Przeglądarka podaje
wyłącznie ograniczone sygnały UX. Wynik POA zapisuje wykonawca po
potwierdzeniu efektu. MCP egzekwuje uprawnienia w fasadzie, a eksport AI
pomija treść promptów i odpowiedzi. Czas przekazywać jako RFC 3339,
pełne liczniki 64-bitowe jako ciągi dziesiętne z określoną jednostką.
Pierwszy pilot powinien sprawdzić odrzuconą tożsamość, retry po restarcie,
konflikt ID i cofnięcie dostępu podczas SSE.
[DSL](../../src/urtlog/dsl.py), [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259#section-6).
