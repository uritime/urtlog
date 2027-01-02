---
{
  "schema": "wellmanifest.docs/document/v2",
  "id": "pilot-2n-reconciliation",
  "kind": "analysis",
  "version": 1,
  "title": "Jak URTLog potwierdza doręczenie po przerwaniu procesu nadawcy",
  "status": "proposed",
  "owner": "uritime/urtlog",
  "scope": "repository",
  "updated": "2027-01-02",
  "source_revision": "dc2c735d1fd64f42905d91f9770434b93fe67722",
  "priority": "P2",
  "evidence": [
    "https://github.com/uritime/urtlog/blob/6b744a58e59c20dd483d38922a9de9f7c4df73b3/tests/test_pilot_2n_reconciliation.py",
    "https://github.com/uritime/urtlog/blob/dc2c735d1fd64f42905d91f9770434b93fe67722/src/urtlog/pilot_reconciliation.py",
    "https://github.com/uritime/uribus/tree/e80853ff63406984b14c84ecf7d4e0938e186fd2",
    "https://github.com/uritime/urireactor/blob/3622fe693d172df777a0d182b55eb0fedca9101e/docs/information/pilot-2n-contract.md"
  ]
}
---

# Jak URTLog potwierdza doręczenie po przerwaniu procesu nadawcy

<!-- docs:section summary -->
## Cel i rezultat

Odbiorca zapisał potwierdzenie (ACK), po czym proces zakończył się z kodem 73, zanim nadawca zobaczył odpowiedź.
W tej chwili URTLog zwrócił `unknown`. Po wznowieniu dwie ponowne próby dały ten sam identyfikator ACK.
Licznik uruchomień funkcji odbiorcy pozostał równy 1.
Gdy przy kolejnej próbie odpowiedź zaginęła, wynik wrócił do `unknown`.

<!-- docs:section details -->
## Zakres i rozwiązanie

W [PLF-44700](https://github.com/uritime/urtlog/pull/373) sprawdziliśmy dwa oddzielne magazyny lokalne.
URI Bus 0.3.1 przekazywał dane funkcji odbiorczej bez sieci. Po restarcie zachowaliśmy bazę deduplikacji odbiorcy.
Widoki SQLite obu dzienników odtworzyliśmy z plików `events.jsonl`.

Funkcja [reconcile_delivery](../../src/urtlog/pilot_reconciliation.py) odczytuje zdarzenia widoczne zgodnie z uprawnieniami czytelnika.
Oba magazyny muszą pozostawać bez zapisów podczas odczytu.
Funkcja sprawdza parę węzłów, `request_id`, `correlation_id` i klucz idempotencji.
Wymaga jednego pierwotnego przyjęcia po stronie odbiorcy oraz zgodnych potwierdzeń ostatniej próby po obu stronach.
Sprzeczne identyfikatory ACK dają `conflict`. Brak widocznego potwierdzenia pozostawia wynik `unknown`.

<!-- docs:section validation -->
## Weryfikacja

Pomiar na zatwierdzonej rewizji `6b744a58` objął cztery kolejne odczyty tego samego żądania.
Liczby w tabeli oznaczają widoczne zdarzenia narastająco.

| Moment odczytu | Nadawca | Odbiorca | Wynik |
| --- | ---: | ---: | --- |
| Po przerwaniu procesu | 1 | 1 | `unknown` |
| Po pierwszym ponowieniu | 3 | 2 | `acknowledged` |
| Po drugim ponowieniu | 5 | 3 | `acknowledged` |
| Po utracie odpowiedzi | 7 | 4 | `unknown` |

W każdym kroku dwukrotnie odtworzyliśmy oba widoki. Skróty uporządkowanych zdarzeń i wynik uzgodnienia zgadzały się z oryginałami.
[Testy](../../tests/test_pilot_2n_reconciliation.py) sprawdzają też odrzucenie zmienionej treści pod tym samym `event_id`.
Przy zainstalowanym module `uribus.pilot_delivery` uruchomiono wszystkie 24 przypadki.

```bash
python -m pytest -q -rs tests/test_pilot_2n_reconciliation.py
```

<!-- docs:section risks -->
## Ryzyka i następny krok

ACK potwierdza doręczenie. W pomiarze `effect_verified=false`, `execution_authority=false`, a produkcja pozostaje w stanie `HOLD`.
[Odbiór pilotażu](https://github.com/uritime/urtlog/issues/362) wymaga osobnego pomiaru na dwóch fizycznych hostach,
dowodu efektu Reactora i niezależnej decyzji zgodnie z [kontraktem](https://github.com/uritime/urireactor/blob/3622fe693d172df777a0d182b55eb0fedca9101e/docs/information/pilot-2n-contract.md).
