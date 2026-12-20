# URTLog architecture and module ownership

Status: audit baseline 2026-12-19/20. Zakres: pakiet `urtlog` w repozytorium
`uritime/urtlog`.

## Zasada nadrzędna

URTLog jest niezależnym pakietem Python (stdlib + opcjonalne zależności
testowe). Nie importuje `uritime_urt` ani `uribus`; to `uribus` jest fasadą
nad URTLog. Każdy moduł ma jednego właściciela domenowego, a publiczne fasady
(`urtlog/__init__.py`, `urtlog/adapters.py`) tylko re-eksportują istniejące
implementacje.

## Właściciele modułów

| Warstwa | Moduły | Odpowiedzialność |
| --- | --- | --- |
| Kontrakt rekordu i DSL | `dsl.py`, `contracts.py`, `facts.py`, `values.py`, `upcast.py` | Zamknięty zapis `LOG/PLAN/TEMPLATE/TRIGGER/SENSOR/CONTRACT`, `UrtEventRecord`, walidacja DSL, mandaty kontraktów i fakty, łańcuch upcastów wersjonowanych rekordów. |
| Parser i projekcje rejestru | `dsl_registry.py`, `registry.py`, `polyglot_catalog.py`, `adapters.py`, `ingest_adapters.py` | Weryfikacja projekcji DSL, rejestr URI/POA i adaptery źródeł zewnętrznych. |
| Store i trwałość | `store.py`, `event_journal.py`, `sqlite_lifecycle.py`, `chain.py`, `settlements.py`, `retention.py`, `backup.py`, `sqlite_audit.py`, `cqrs_sink.py` | Transakcyjny store SQLite + dziennik JSONL, łańcuch SHA-256, rozliczenia plan→log, retencja/archiwum, backup/restore, audyt i replikacja CQRS. |
| Bezpieczeństwo i tożsamość | `security_acl.py` (`security.py` fasada), `vault.py`, `service_permissions.py`, `approval_receipts.py`, `delegation.py`, `delegation_runtime.py` | ACL fail-closed, `UrnVault`, uprawnienia usług, poświadczenia zatwierdzeń i delegacje. |
| Runtime URI Bus | `uribus.py`, `uribus_*.py`, `mesh_comm.py`, `http_bridge.py`, `bridge_kernel.py`, `chain.py` (integracja) | Rejestr handlerów, routing, idempotencja, transport in-process/loopback, kolejki priorytetów i sygnatury. |
| Egzekucja i orkiestracja | `executor.py`, `evaluation.py`, `decision.py`, `settlements.py`, `schedule_inventory.py`, `ticket_evidence.py` | Wykonywanie planów, oceny, decyzje, rozliczenia i inwentarz harmonogramów. |
| Interfejsy | `cli.py`, `cli_utils.py`, `server.py`, `shell.py`, `table_view.py`, `sdk.py` | CLI, REST/MCP, powłoka, widok tabelaryczny i klient SDK; wszystkie delegują do wspólnego rdzenia. |
| Obserwowalność i analityka | `instrument.py`, `benchmark.py`, `benchmark_readers.py`, `uribus_observability.py`, `uribus_fleet_observability.py`, `uribus_continuous_audit.py`, `uribus_autonomy_*.py`, `uribus_delivery.py` | Instrumentacja, benchmarki, telemetria i raporty tylko do odczytu/klasyfikacji. |
| Rozszerzenia addytywne | `causality.py`, `bitemporal.py`, `corrections.py`, `projections.py`, `agent_context.py`, `otel.py`, `jsonl_stream.py`, `storage_benchmark.py`, `backup.py` | Przyczynowość, replay bitemporalny, korekty append-only, checkpointy projekcji, ograniczony kontekst agenta, mapowanie OTel, strumienie JSONL z kwarantanną, benchmark storage i backup/restore; dodawane jako liście lub przez istniejące fasady bez zmiany istniejących sygnatur. |

## Kierunek zależności i fasady

1. `uribus` → `urtlog` (nie odwrotnie); `urtlog` nie zależy od `uritime_urt`.
2. `urtlog/__init__.py` i `urtlog/adapters.py` są fasadami kompatybilności:
   nowe eksporty są addytywne, a istniejące nazwy zachowują to samo
   zachowanie i tę samą implementację.
3. Parser DSL (`dsl.py`) nie importuje store, runtime ani executor; warstwy
   wyższe mogą importować kontrakt rekordu.
4. Store nie importuje CLI, serwera ani modułów UI; runtime i interfejsy
   korzystają z publicznego API store.
5. Bezpieczeństwo i uprawnienia są sprawdzane przed efektami; brak
   uprawnienia lub nieznany efekt kończy się fail-closed.
6. Graf importów pakietu ma pozostać acykliczny. Audyt AST baseline wykazał
   85 modułów, 0 cykli i 0 identycznych duplikatów ciał funkcji.

## Niezmienniki zmian

- Zdarzenia są append-only; korekta/supersesja to nowe rekordy powiązane
  `causation_id`, nigdy nadpisanie historii.
- Retencja najpierw archiwizuje usuwane zdarzenia i utrzymuje weryfikowalność
  łańcucha; restore/backup weryfikuje manifest SHA-256 i łańcuch.
- `uribus` i `urtlog` używają tego samego kontraktu schematu rekordu; zmiany
  schematu wymagają jawnego upcastu/migracji i testów historycznych fixtures.
- Nowy kod nie może duplikować implementacji innego modułu: jeśli zachowanie
  istnieje, należy dodać test/evidence lub rozszerzyć istniejący właściciel.
- Zmiana kierunku zależności lub przeniesienie odpowiedzialności wymaga ADR
  i ponownego audytu grafu importów.
