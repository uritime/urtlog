# Runbooki błędów operacyjnych `uritime/urtlog`

Katalog `error/` dokumentuje diagnostykę błędów runtime dla magazynu `urtlog`, szyny `mesh_comm` oraz integracji z `oqllm`. W razie konfliktu obowiązuje kolejność: `wellmanifest/logs`, `src/urtlog/`, bieżąca diagnostyka uruchomienia, niniejsze procedury.

## `URTLOG-PAYLOAD-413` — przekroczony limit payloadu `64 KiB` (`PayloadTooLargeError`)

- **Situation**: Pub/sub `mesh_comm` lub zapis rekordu przekazuje surowy załącznik powyżej `64 KiB` (np. obraz ekranu ADB lub ramkę audio).
- **Meaning**: Naruszono inwariant małej magistrali z `src/urtlog/security.py` / `mesh_comm.py` wymagający odciążenia danych binarnych do `UrnVault`.
- **Safe resolution**: Zapisz payload w `UrnVault` i wyślij lekki rekord `DataRef` zawierający wyłącznie `ni:///sha-256;<b64url>` oraz metadane rozmiaru.
- **Verification**: Wywołaj test kontraktu `tests/test_security.py` oraz `tests/test_mesh_comm.py` i potwierdź brak wyjątków `PayloadTooLargeError`.
- **Do not**: Nie podnoś limitu inline w szynie magistrali ani nie koduj binariów jako wielomegowego JSON base64.
- **Related rules**: `URTLOG-VAULT-64K`, `WELLMANIFEST-LOGS-0.5`.

## `URTLOG-ACL-DENIED` — odmowa dostępu lub wykrycie przecieku filtra (`AccessDeniedError`)

- **Situation**: Zapytanie `UrtLogStore.query` lub zapis nie spełnia jawnej reguły `DENY > ALLOW` w konfiguracji ACL pryncypała.
- **Meaning**: Polityka fail-closed zablokowała nieautoryzowane zapytanie lub filtr ujawniający istnienie zastrzeżonych rekordów.
- **Safe resolution**: Zweryfikuj nadany `--principal`, zakres URI/URN w regule `ALLOW` oraz brak nadrzędnej reguły `DENY`.
- **Verification**: Uruchom `urtlog --principal <id> query` na danych testowych oraz `pytest tests/test_security.py`.
- **Do not**: Nie obchodź ACL przez bezpośredni odczyt plików SQLite z pominięciem bramki pryncypała.
- **Related rules**: `URTLOG-ACL-FAIL-CLOSED`.

## `URTLOG-CHAIN-BROKEN` — przerwana ciągłość łańcucha hash lub dziennika zdarzeń

- **Situation**: Polecenie `urtlog verify-chain` lub odzysk `event_journal.py` wykrywa rozbieżność skrótu SHA-256 między rekordami SQLite a archiwum `.jsonl.gz`.
- **Meaning**: Rekordy historyczne zostały naruszone albo proces zapisał niepełny wpis przed retencją.
- **Safe resolution**: Zachowaj uszkodzony segment w trybie tylko do odczytu, porównaj `settled_plan_statuses` i odtwórz brakujące wpisy z pierwotnego źródła z nowym identyfikatorem `run_id`.
- **Verification**: Wykonaj `urtlog verify-chain` oraz `pytest tests/test_store.py tests/test_retention.py` i potwierdź kod wyjścia `0`.
- **Do not**: Nie przeliczaj ręcznie skrótów `prev_hash` na istniejącym pliku archiwum, ukrywając utratę spójności.
- **Related rules**: `URTLOG-HASH-CHAIN`, `WELLMANIFEST-LOGS-0.5`.

## `URTLOG-CHAIN-RECORD-MISSING` — ogniwo łańcucha bez rekordu i bez archiwum

Pełny runbook z blokiem `log-error-dsl` (`wellmanifest/logs`): [URTLOG-CHAIN-RECORD-MISSING.md](URTLOG-CHAIN-RECORD-MISSING.md).

## `URTLOG-CONTRACT-SKEW` / `URTLOG-D1-GATEWAY` — rozjazd wersji kontraktu lub niedostępny doradca `D1`

- **Situation**: Węzeł `mesh_comm` zgłasza niezgodną wersję kontraktu w `MeshControlState` albo wywołanie `decision.py` / `benchmark.py` zawodzi przy starcie lub wywołaniu `oqllm`.
- **Meaning**: Producent wysyła zdarzenia niezgodne z zarejestrowaną definicją w `UnifiedRegistry` bądź `URTLOG_OQLLM_URL` / `URTLOG_D1_MODEL` wskazuje błędny cel.
- **Safe resolution**: Zweryfikuj zmienne `URTLOG_OQLLM_URL`, `URTLOG_OLLAMA_URL`, `URTLOG_D1_MODEL` i zsynchronizuj definicję w `UnifiedRegistry`.
- **Verification**: Sprawdź zdrowie proxy `/health` oraz uruchom `pytest tests/test_standards.py tests/test_decision.py`.
- **Do not**: Nie wpisuj na stałe adresów loopback ani nazw modeli z powrotem w kodzie źródłowym.
- **Related rules**: `URTLOG-ENV-CONFIG`, `NOHARDCODE-001`.
