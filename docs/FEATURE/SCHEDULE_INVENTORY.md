---
{
  "schema": "wellmanifest.docs/document/v2",
  "id": "schedule-inventory",
  "kind": "feature",
  "version": 1,
  "title": "Podgląd i zapis w uribus procesów cyklicznych i zaplanowanych",
  "status": "accepted",
  "owner": "uritime/urtlog",
  "scope": "repository",
  "updated": "2026-12-11",
  "source_revision": "dce45dc6e813f10a4c66672b5bdae89b31419832",
  "priority": "P2",
  "evidence": [
    "https://github.com/uritime/urtlog/pull/194",
    "https://github.com/uritime/urtlog/blob/b1d7a581fcb815764d271c682d54ab2c4d237251/tests/test_schedule_inventory.py"
  ]
}
---

# Podgląd i zapis w uribus procesów cyklicznych i zaplanowanych

<!-- docs:section summary -->
## Cel i rezultat

Brakowało jednego widoku wszystkich cyklicznych i zaplanowanych procesów
agentów oraz zapisu ich przebiegów w uribus. Istniejący handler
`proc://uribus/heyasa/schedule` filtruje timery regexem i niczego nie zapisuje.
Moduł `urtlog.schedule_inventory` (PR #194) pokazuje inwentarz i zapisuje
przebiegi bez modyfikowania żadnej z obserwowanych jednostek.

<!-- docs:section details -->
## Zakres i rozwiązanie

- `show [--agents-only] [--json]`:
  - timery systemd użytkownika i systemu: harmonogram, następny i ostatni
    przebieg, wynik, flaga agenta;
  - wpisy `crontab` i `/etc/cron.d`;
  - procesy agentów z RSS i swapem.
- `record --state DIR`: czyta od zapisanego kursora komunikaty systemd
  UNIT_STARTED, UNIT_FAILED („Failed to start”) i UNIT_RESOURCES. Dla każdej
  jednostki uruchamianej przez timer zapisuje jedno zdarzenie zbiorcze na okno:
  - URI `proc://systemd-<scope>/<unit>/runs`;
  - liczba przebiegów i błędów;
  - CPU, szczyt pamięci i swapu, zapis na dysk.
- Nieudane przebiegi dostają osobne zdarzenia `.../run`, najwyżej 3 na
  jednostkę i okno (pierwsze i ostatnie).
- Przy zmianie harmonogramu zapisywany jest snapshot
  `proc://schedule/inventory/snapshot`, z pełnym inwentarzem w vault.
- `units` wypisuje usługę i timer użytkownika, które uruchamiają `record`
  z `Nice=15` i `IOSchedulingClass=idle`.
- Dlaczego agregacja: host uruchamia około 2750 przebiegów timerów na godzinę
  (`onedev-urtlog-bridge` co 5 s). Zdarzenie na każdy przebieg dodałoby około
  20% do wolumenu szyny.

<!-- docs:section validation -->
## Weryfikacja

- `pytest`: 582 testy zaliczone, w tym 4 nowe z fałszywym systemd, journalem
  i `/proc`.
- Żywy host 2026-12-11: 126 timerów (82 agentowe), 14 wpisów cron,
  249 procesów agentów (16,7 GB RSS, 9 GB swapu).
- `record` na kopii stanu: 9 s i 38 MB przy pierwszym przebiegu, 1,5 s przy kolejnych.
- Wykryto `agent_send_state.service`, który zawodzi przy każdym przebiegu
  (206 razy na godzinę).
- Zainstalowany 2026-12-11 z wydania `dce45dc6-pr194`; timer co 15 min.
  Pierwszy przebieg: 128 timerów, 14 cron, 228 agentów, 91 zdarzeń, 1 s CPU, 58 MB.

<!-- docs:section risks -->
## Ryzyka i następny krok

- Jednostki to wynik `units` (plus `PYTHONNOUSERSITE=1`) w `~/.config/systemd/user`.
  Nowe wydanie wymaga ponownego wygenerowania jednostek.
- Ograniczenie: krótkie przebiegi nie dostają UNIT_RESOURCES; podsumowanie
  podaje wtedy „no resource report”.
- Odczyt journala systemowego wymaga grupy `adm`.
- Gdy kursor jest nieużywalny, `record` cofa się do okna
  `--window-minutes`, co może powtórzyć część danych.
- Wycofanie: wyłączyć timer `uritime-schedule-inventory`. Zapisane
  zdarzenia znikną z czasem przez retencję.
