---
{
  "schema": "wellmanifest.docs/document/v2",
  "id": "event-provenance",
  "kind": "information",
  "version": 1,
  "title": "Jak odtworzyć pochodzenie zdarzenia",
  "status": "implemented",
  "owner": "uritime/urtlog",
  "scope": "repository",
  "updated": "2026-11-28",
  "source_revision": "4e0c6de79ed02af795bd4f9d09d209e450f249ad",
  "priority": "P2",
  "evidence": [
    "https://github.com/uritime/urtlog/blob/4e0c6de79ed02af795bd4f9d09d209e450f249ad/src/urtlog/sdk.py",
    "https://github.com/wellmanifest/logs/blob/535a197852a4a4b023e3f796fa8f7874039a11eb/contracts/urtlog-bridge.profile.v1.json"
  ]
}
---

# Jak odtworzyć pochodzenie zdarzenia

<!-- docs:section summary -->
## Co można odtworzyć

Rekord URTLog opisuje czas, adres operacji oraz adresy jej wejść i wyjść. Gdy czujnik zarejestruje zdarzenie w trakcie pracy, odbiorca może odszukać producenta, przebieg procesu i dane, z których powstał wynik.

<!-- docs:section details -->
## Co zapisać

| Pole rekordu | Przykład i znaczenie |
| --- | --- |
| `source`, `actor` | `shipping` emituje zdarzenie, `demo` wykonał operację. |
| `uri.raw`, `urt` | `proc://shipping/parcel/weigh` oznacza ważenie. `urt.at` i przedział wykonania określają czas w UTC. |
| `inputs[]`, `outputs[]` | `urn:demo:parcel:17` wskazuje dane wejściowe, `urn:demo:weighing:17` wynik. Pole `digest` identyfikuje treść zapisaną przez SDK. |
| `event_id`, `run_id`, `parent_run_id` | Pierwsze pole identyfikuje zdarzenie, drugie łączy zdarzenia wykonania, trzecie wskazuje nadrzędny przebieg, jeśli producent go podał. |
| `kind`, `stage`, `status` | Natywny `kind=intent` oznacza plan. Wykonanie emituje `kind=log`. Wynik sprawdź w `stage=completed` i `status`. |

Jeśli kontrolujesz producenta, otocz operację przez `client.span(...)`, przekaż wejścia w `inputs`, a wynik zapisz przez `span.commit_output(...)`. Odczyt sensora w środku tej samej operacji możesz zapisać przez `span.emit_log("metric", {"weight_g": 750})`. SDK przypisuje mu ten sam `run_id` i osobny `log_urn`. Jeżeli pomiar ma własny adres, otwórz osobny span, np. z URI `proc://scales/sensor/read`, i przekaż `parent_run_id=span.run_id` procesu nadrzędnego. Dzięki temu odczyty różnych urządzeń da się odróżnić w historii.

Dla raportów TwinPilot i zgłoszeń SHS dostępne są adaptery `urtlog ingest --source twinpilot` oraz `--source shs`. Każdy wymaga pliku wejściowego.

<!-- docs:section validation -->
## Jak prześledzić wynik

Po wykonaniu [przykładu z README](../../README.md) użyj tego samego katalogu stanu i tożsamości odczytu.

```sh
urtlog --principal demo query --source shipping --input-urn urn:demo:parcel:17 --stage completed
urtlog --principal demo logic-tree --op-prefix op/proc/shipping/ --ascii
urtlog verify-chain
```

Pierwsze polecenie zwraca rekord z adresami wejścia i wyniku. Drugie pokazuje etapy operacji, trzecie sprawdza lokalny łańcuch. [Raport z testu dwóch producentów](../analysis/sdk-reuse.md) zawiera warunki i wynik pomiaru.

<!-- docs:section risks -->
## Granice interpretacji

Ciągłość łańcucha potwierdza spójność zarejestrowanych danych. Kompletność pomiarów wymaga porównania historii z niezależnym źródłem sensora. Surowa treść przekazana do SDK trafia do lokalnego magazynu danych, dlatego dostawca wybiera pola i usuwa sekrety przed zapisem. Identyfikatory procesów i URN powinny być stabilne i wolne od danych osobowych.

Profil mostu Wellmanifest opisuje wspólne pojęcia. Wymiana natywnego JSONL jako zdarzeń konkretnej wersji Wellmanifest Logs wymaga jawnego mapowania i sprawdzenia docelowego schematu. [Profil mostu](https://github.com/wellmanifest/logs/blob/535a197852a4a4b023e3f796fa8f7874039a11eb/contracts/urtlog-bridge.profile.v1.json)
