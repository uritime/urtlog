# `uritime/urtlog` — Temporal Event Database, Lineage Engine & Dual-Mode URT/URI/URN DSL

Lokalny projekt prototypowo-badawczy w organizacji `uritime/*` łączący:
- **`uritime/*`** (`urt` v1, `uritime`, `urt-records-proposal-0.1.0`, `autodo`, `autonom`),
- **`semcod/monag`** (obserwacje procesów agentów, worktree i historii sesji),
- **`semcod/diagit`** (niemutowalne zdarzenia audytu floty Git `diagit://` i projekcje CQRS),
- **`subactor/reflex`** (znormalizowane obserwacje `reflex.observation/v1`, fingerprinty awarii i propozycje `reflex.analysis/v1`),
- **`dockuri` / `paxlet` / `taskand`** (wielojezyczne adresowanie operacji `proc://`, `urn:paxlet:...`, `taskand://` pomiędzy plikami, językami i usługami),
- **`heyasa`** (asystent potrzebujący szybkiego, odpornego na szum kontekstu czasowo-przyczynowego).

## Jednolity format 4-krotki (Log ↔ DSL wykonania)

```text
LOG  URT(at=2026-11-20T17:00:00Z, range=2026-11-20T17:00:00Z/2026-11-20T17:00:12Z, step=PT0S) \
     URI(diagit://fleet/audit/dirty_worktree?repo=heyasa/willman) \
     URN_IN(urn:uritime:git:repo:heyasa/willman) \
     URN_OUT(urn:uritime:diagit:finding:f-001) \
     STATUS(failed)

PLAN URT(at=2026-11-20T19:00:00Z, range=2026-11-20T19:00:00Z/2026-11-20T19:05:00Z, step=PT300S) \
     URI(proc://heyasa/willman/retire_stale_observations) \
     URN_IN(urn:uritime:diagit:finding:f-001) \
     URN_OUT(urn:uritime:receipt:willman/retire-001) \
     STATUS(planned)
```

Ten sam kontrakt (`UrtEventRecord`) działa w **dwóch trybach równocześnie**:
1. **`LOG` (`kind="log"`)** — niemutowalne fakty z przeszłości/teraźniejszości (co, kiedy, jak długo, na jakich wejściowych URN, z jakim wyjściowym URN, skrótem `ni:///sha-256;...` i statusem).
2. **`PLAN` (`kind="intent"`)** — deklaratywny DSL przyszłych wykonań (kiedy / co jaki `step`, jaka operacja `URI`, planowane wejścia `URN_IN` i oczekiwane przyszłe wyjścia `URN_OUT` — automatycznie budujące graf zależności DAG i wykonywane przez `UrtExecutor`).

## Dwutrybowy wykonawca i wielojęzyczne adresowanie (`dockuri` / `paxlet` / `taskand`)

`UrtExecutor` (`src/urtlog/executor.py`) pobiera należne rekordy `PLAN` z tej samej bazy `UrtLogStore`, rozwiązuje `URI(...)` przez `PolyglotUriCatalog` (z prawdziwymi loaderami dla `paxlet/0.1` `registry/local.json`, rejestru `dockuri` `proc://...` oraz katalogu `taskand` `proc-catalog.json`), weryfikuje ACL (`SecurityPolicy` + `UrnVault`) oraz dozwolone efekty (`allowed_effects`, zero *ambient authority*), uruchamia krok, zapisuje wynik w `UrnVault` z `ni:///sha-256;...`, emituje przyczynowe rekordy `LOG` (`started` → `succeeded|failed|canceled` z `causation_id=plan.event_id`), a dla reguł cyklicznych (`step=PT300S`) automatycznie materializuje kolejne wystąpienie `PLAN`.

Obsługiwane schematy adresacji `URI(...)`:
- `proc://<service>/<process>/<action>[/<version>]` — rejestr procesów `dockuri` i `taskand` (`proc://taskand.dev/...`)
- `urn:paxlet:<ns>:<name>[:<action>]` oraz `paxlet://<ns>/<name>[/<action>]` — przenośne pakiety `dockuri/paxlet`
- `taskand://<domain>/<action>/<version>` — skrót do katalogu `taskand`
- `diagit://`, `monag://`, `reflex://`, `willman://`, `file:///path/to/file.py#func`

## Architektura magazynu i bezpieczeństwa

Pełna analiza badawcza, porównanie baz (JSONL + SQLite WAL/FTS5 vs DuckDB/Parquet vs PostgreSQL/ClickHouse), model ACL dla URI/URN oraz integracja z Heyasa: **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

## Szybki start i testy (Python 3.11+, zero zależności runtime)

```bash
PYTHONPATH=src pytest -v
PYTHONPATH=src python3 -m urtlog.cli --state /tmp/urtlog-demo vault-put urn:uritime:demo:in --json '{"name":"Heyasa"}'
PYTHONPATH=src python3 -m urtlog.cli --state /tmp/urtlog-demo append-dsl \
  "PLAN URT(at=2026-11-20T18:00:00Z, step=PT300S) URI(urn:paxlet:example:hello) URN_IN(urn:uritime:demo:in) URN_OUT(urn:uritime:demo:out) STATUS(planned)"
PYTHONPATH=src python3 -m urtlog.cli --state /tmp/urtlog-demo run-due --now 2026-11-20T18:01:00Z --paxlet-registry /path/to/paxlet/registry/local.json
PYTHONPATH=src python3 -m urtlog.cli --state /tmp/urtlog-demo brief
```
