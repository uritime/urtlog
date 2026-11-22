# Dokumentacja `uritime/urtlog`

Indeks dokumentacji technicznej i analiz operacyjnych repozytorium `uritime/urtlog`.

## Architektura

- [Architektura `uritime/urtlog`](ARCHITECTURE.md) — model `URT x URI x URN_IN x URN_OUT`, rejestr POA i dwutrybowy DSL dla Heyasa.

## Analizy (`docs/ANALYSIS/`)

- [Ewaluacja offline doradcy D1 na zapisanych decyzjach Heyasa i Willman](ANALYSIS/D1_ADVISOR_RECORDED_REPLAY_EVAL.md) — powtórka offline modelu `d1:3b` na `NVIDIA GeForce RTX 4060` (PLF-29707, 2026-11-22).
- [Pomiar produkcyjny trybu shadow D1 oraz próba diagnostyczna URI Jetsona (`PLF-011`)](ANALYSIS/D1_SHADOW_PRODUCTION_AND_JETSON_READONLY_EVAL.md) — telemetria produkcyjna `heyasa` (`PLF-29702`) i bezpieczna sonda read-only blokady `PLF-008` (2026-11-22).
