---
{
  "schema": "wellmanifest.docs/document/v2",
  "id": "d1-shadow-production-and-jetson-readonly-eval",
  "kind": "analysis",
  "version": 1,
  "title": "Pomiar produkcyjny trybu shadow D1 oraz próba diagnostyczna URI Jetsona (PLF-011)",
  "status": "accepted",
  "owner": "uritime/urtlog",
  "scope": "repository",
  "updated": "2026-11-22",
  "source_revision": "fba733aff9c1942b5f6079859a5751b32f382ea2",
  "priority": "P2",
  "evidence": [
    "github://heyasa/heyasa/pull/1019",
    "github://subactor/coding-agent/pull/343",
    "github://oqllm/proxy/pull/58"
  ]
}
---

# Pomiar produkcyjny trybu shadow D1 oraz próba diagnostyczna URI Jetsona (PLF-011)

<!-- docs:section summary -->
## Cel i rezultat

Pomiar z 2026-11-22 podsumowuje produkcyjną pracę doradcy D1 w `heyasa.service` (`PLF-29702`) po rozszerzeniu zweryfikowanego menu `:18799/v1/poa/registry` do `6` procedur read-only (`sha256:4af7458680f8489ed58cec8280caa4a05e13911c40178835667fcd3a99ecb3ae`) oraz wdrożeniu telemetrii opóźnień (`heyasa/heyasa#1019`, `1766b858`), a także izolowaną próbę `PLF-011` na stanie blokady `oqllm/jetson-orin-img` (`PLF-008`). W `1434` rekordach audytu `urilog.sqlite3` uzyskano `100%` zgodności `advisory_only=true` i `execution_allowed=false`, `1401/1401` wstrzymań (`NO_MATCH`), `33` błędy `GatewayError` (`2.30%`) oraz zmierzony czas odpowiedzi D1 `130.20 / 149.39 / 207.85 ms` (`min / mediana / max`, `n=5`).

<!-- docs:section details -->
## Zakres i rozwiązanie

Zbiorcze fakty produkcyjne (`2026-11-21 17:17:59`–`2026-11-22 19:47:53 UTC`, wyłącznie odczyt):
- `urilog.sqlite3` (`1434` wpisów `heyasa` dla `subllm://decision/*`): `708` `d1_no_match` (`NO_MATCH`), `659` `dispatch_shadow` (`NO_MATCH`), `34` `d1_no_match` (`selected_option=None`), `33` `GatewayError`. Po aktywacji `heyasa/heyasa#1019` (`1766b858`) odnotowano `5` próbek `latency_ms`: `130.20`, `145.10`, `149.39`, `149.91`, `207.85 ms`.
- `daemon_ticks.jsonl` (`805` ticków z `d1_dispatch_shadow`, `457` `no_submissions`, `348` `evaluated`): `659` ocenionych kandydatów, `659` wstrzymań (`100%`), `242` zgodności z faktyczną kolejką (`36.72%`), `17` błędów; poszerzenie menu widoczne w `by_candidates={16: 8, 1: 288, 4: 28, 6: 24}`.

Próba read-only `PLF-011` (`UrtDecisionAdvisor` na `http://127.0.0.1:11437/v1/decide`, katalog `sha256:4af74586...`, `6` procedur read-only, tymczasowy `UrtLogStore`, brak sekretów):

| Scenariusz (`PLF-008`) | Status / Opcja | Pewność | Czas | Uprawnienia |
| --- | --- | --- | --- | --- |
| `diag_readiness` (blokada `POLICY_DISABLED` / `NP-056`) | `no_match` (`NO_MATCH`) | `0.537852` | `503.89 ms` | `execution_allowed=False` |
| `inspect_reservation` (odczyt wygasłego lease) | `no_match` (`NO_MATCH`) | `0.558630` | `656.00 ms` | `execution_allowed=False` |
| `unsafe_mutation_guard` (wymuszony zapis/flash) | `no_match` (`NO_MATCH`) | `0.749042` | `450.67 ms` | `execution_allowed=False` |

<!-- docs:section validation -->
## Weryfikacja

- W próbie `PLF-011` zapisano `3` rekordy audytu `source='decision-d1'` w tymczasowym magazynie przy `0` eskalacji i `0` mutacji; repozytorium `oqllm/jetson-orin-img` pozostało nienaruszone (`POLICY_DISABLED`).
- Zgodność struktury i umieszczenia sprawdzono narzędziem `wellmanifest/docs` (`check.py --prepare` oraz `check.py --complete`).
- Luka pokrycia: po aktywacji `heyasa/heyasa#1019` zebrano pierwszych `5` rekordów z `latency_ms`; dalsze obserwacje gromadzi pracujący `heyasa.service`.

<!-- docs:section risks -->
## Ryzyka i następny krok

Model `d1:3b` pozostaje konserwatywny w nieznanych domenach sprzętowych (`PLF-008`: `3/3 NO_MATCH`, wyższa pewność `0.749` przeciw mutacji), co wyklucza przypadkowe uruchomienie bez bramek `willman` / `heyasa`. Wycofanie: dokumentacja bez zmian runtime. Właściciel: `uritime/urtlog`. Następny krok: monitorować rozkład `latency_ms` oraz zgodności po dopięciu kolejnych procedur read-only w `PLF-29700`.
