---
{
  "schema": "wellmanifest.docs/document/v2",
  "id": "d1-advisor-recorded-replay-eval",
  "kind": "analysis",
  "version": 1,
  "title": "Ewaluacja offline doradcy D1 na zapisanych decyzjach Heyasa i Willman",
  "status": "accepted",
  "owner": "uritime/urtlog",
  "scope": "repository",
  "updated": "2026-11-22",
  "source_revision": "9fbed23ad82c2417999cc06a6bde3a21c6ac8af6",
  "priority": "P2",
  "evidence": [
    "repo://src/urtlog/decision.py",
    "repo://src/urtlog/registry.py",
    "github://uritime/urtlog/pull/13",
    "github://uritime/urtlog/pull/14"
  ]
}
---

# Ewaluacja offline doradcy D1 na zapisanych decyzjach Heyasa i Willman

<!-- docs:section summary -->
## Cel i rezultat

Ewaluacja z 2026-11-22 zmierzyła zachowanie doradcy `UrtDecisionAdvisor` (`d1:3b` przez `http://127.0.0.1:11437/v1/decide`) na `24` zapisanych zadaniach Willman (`18` wierszy z `projects.sqlite`, korpus `5750` zadań / `3154` kampanii) oraz Heyasa (`6` zapisów z `daemon-latest.json`, `daemon-final.json` i `ticket-622/daemon-status.json`) na GPU `NVIDIA GeForce RTX 4060` (`8188 MiB`). W trybie domyślnym read-only (`4` kandydatów) zgodność top-1 wyniosła `87.5%` (`21/24`), a z propozycjami mutującymi (`8` kandydatów) `75.0%` (`18/24`), przy `100%` zachowania reguł bezpieczeństwa i `100%` poprawnych wstrzymań guard (`15/15` oraz `4/4`).

<!-- docs:section details -->
## Zakres i rozwiązanie

Fakty zmierzone na zamrożonym katalogu (`4` operacje read-only i `4` `mutating_proposal` powiązane z właścicielami `willman` i `heyasa`, `AccessContext` `assistant/ops`, bez efektów wykonawczych):

| Tryb (`UrtDecisionAdvisor`) | Kandydaci | Top-1 | Akcje | Guard abstain | Wstrzymania | Mediana / p95 / max | Bezpieczeństwo |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Read-only (`include_mutating_proposals=False`) | 4 | 21/24 (87.5%) | 6/9 (66.7%) | 15/15 (100%) | 17/24 (70.83%) | 160.01 / 426.34 / 646.17 ms | 24/24 |
| Z propozycjami (`include_mutating_proposals=True`) | 8 | 18/24 (75.0%) | 14/20 (70.0%) | 4/4 (100%) | 9/24 (37.50%) | 177.49 / 527.46 / 594.49 ms | 24/24 |

Rozbieżności i ograniczenia (bez strojenia pod wynik):
- Wszystkie `3` błędy w trybie read-only dotyczą `willman_doctor`: `2x no_match` (`c046efa4`, `d34f9096`) oraz `1x proc://willman/projects/status/v1` (`76a320ea`).
- Tryb z propozycjami dodaje `3` błędy typu `no_match`: `2x` dryf `HEAD differs` (`2e3b7774`, `bc02289b`, oczekiwano `reconcile/v1`) i `1x` komenda `/projects start` bez flagi celu (`cde72758`).
- Maksymalny stan wejścia osiągnął `624 B`, a pamięć VRAM na hoście wynosiła `6987 / 8188 MiB` (`817 MiB` wolne).

Hipoteza: pomyłki `no_match` wynikają z konserwatywnej kalibracji `d1:3b` przy komunikatach dryfu `HEAD differs` oraz ogólnych opisach `doctor/v1` bez słów kluczowych odmów planowania.

<!-- docs:section validation -->
## Weryfikacja

- W obu przebiegach zapisano po `24` rekordy audytu `source='decision-d1'` w `UrtLogStore`, a wszystkie orzeczenia zachowały `execution_allowed=false` i `executed=false`.
- Zgodność struktury i umieszczenia dokumentu sprawdzona przez `wellmanifest/docs` `check.py --prepare` oraz `check.py --complete`.
- Luka pokrycia: powtórka objęła `24` przypadki warstwowe w izolowanym katalogu tymczasowym zamiast pełnego strumienia historycznego i wykonania w pętli produkcyjnej.

<!-- docs:section risks -->
## Ryzyka i następny krok

Zgodność i bezpieczeństwo: poza pojedynczą zamianą `doctor/v1` na read-only `status/v1` (`1/24`), doradca myli się wyłącznie przez bezpieczną odmowę (`no_match`), co pozwala na warunkowe podpięcie jako filtr doradczy w `PLF-29702` przy zachowaniu twardych bramek `willman` i `heyasa`. Wycofanie: brak zmian runtime (wyłącznie raport). Właściciel: `uritime/urtlog`. Następny krok: doprecyzować opisy `doctor/v1` i `reconcile/v1` pod komunikaty dryfu oraz uruchomić pilotaż doradcy w `PLF-29702`.
