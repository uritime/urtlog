# URTLog verification and benchmark summary

Stan: audyt 2026-12-19/20. Zmiany pozostają w ticketach/worktree; brak
commitów, push i publikacji pakietów.

## Baseline

- Repozytorium: `uritime/urtlog`
- Base SHA: `78cdc0f539247518099b378fa3b28cf1fc11c328`
- Pakiet: `uritime-urtlog 0.4.3`, Python `>=3.11`, brak zależności runtime.

## Testy

- Baseline: **781 passed, 1 skipped**.
- Po ticketach: do **789 passed, 1 skipped** (zależnie od worktree; każdy
  ticket ma własny targeted test i pełny suite).
- Wszystkie ticketowe worktree: `./project/governance-check.sh --base main`
  → `GOV-PASS: passed (0 errors, 0 warnings)`.

## Benchmarki storage (ticket-273)

| Skala | Append p50/p95/p99 | Query p50/p95/p99 | Replay p50/p95/p99 | Cold start | Reopen | Max RSS | Dysk | Czas |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| 10k | 1.375/1.916/3.082 ms | 68.55/84.81/86.75 ms | 738.16/793.34/798.25 ms | 6.093 ms | 1.287 ms | 56236 KiB | 33,089,932 B | 17.63 s |
| 100k | 1.208/1.800/2.773 ms | 492.83/528.17/534.99 ms | 8661.53/9129.29/9170.86 ms | 3.940 ms | 1.079 ms | 60664 KiB | 331,228,063 B | 154.75 s |

Skala 1M pozostaje do uruchomienia w osobnym, dłuższym przebiegu.

## Mikrobenchmarki nowych modułów (worktree)

- 500-event projection rebuild: 1.220 ms; 500-record bounded agent context:
  7.638 ms (50 items, 3230 est. tokens).
- 500 span mappings: 5.613 ms; JSONL export/import 500 rekordów:
  3.413 / 2.648 ms.
- 500 historical v1→v2 upcasts: 18.368 ms.
- JSONL failure smoke: uszkodzona linia → kwarantanna (`imported=2,
  quarantined=1`, checkpoint zapisany).
- Backup/restore: `chain_verified=true`, tampered backup rejected.

## Shared golden contract (ticket-279)

- `models/test_shared_golden_contract.py` konsumuje wspólny fixture URT
  (`models/golden-contract-v1.json`) przez `URTIME_GOLDEN_CONTRACT`, sibling
  `urt/models` lub `urt/.worktrees/*/models` (skip, gdy fixture jest niedostępny).
- Walidacja: `DSL_KIND_PREFIXES`, dokładne zbiory statusów log/intent,
  przynależność do `VALID_STATUSES`, format i unikalność kodów błędów oraz
  bezstratny roundtrip `parse_dsl_line`/`to_dsl` z URI i czasem URT.
- Wynik: 2 passed; pełny suite: 781 passed, 1 skipped.

## Mapa ticketów

- 269 causality / bitemporal replay / append-only corrections
- 270 projections / bounded agent context
- 271 OTel span mapping / streaming JSONL quarantine
- 272 versioned schema upcast chain
- 273 storage benchmark harness
- 274 shared CQRS sink contract tests
- 275 verified backup/restore
- 276 Python 3.11/3.12/3.13 CI matrix
- 277 architecture and module ownership guide
- 278 verification summary (ten dokument)
- 279 shared golden contract validation (cross-repo fixture)

## Pozostałości

- Integracja ticketów przez protected delivery/Validator (WIP application 8/8).
- Skala 1M w benchmarku storage.
- Test z żywym PostgreSQL dla `PostgresEsSink` (opcjonalny adapter).
- Ewentualny eksport nowych modułów addytywnych w `urtlog/__init__.py` przez
  osobny ticket integracyjny.
- Ostrzeżenia środowiskowe `wellman`: validator scanner, deployment runtime
  drift; nie są błędami pakietu.
