---
{
  "schema": "wellmanifest.docs/document/v2",
  "id": "uribus-retention-archive-expiry",
  "kind": "feature",
  "version": 1,
  "title": "Retencja uribus co 12 h i wygasanie archiwów po 3 dniach",
  "status": "accepted",
  "owner": "uritime/urtlog",
  "scope": "repository",
  "updated": "2026-12-11",
  "source_revision": "dce45dc6e813f10a4c66672b5bdae89b31419832",
  "priority": "P1",
  "evidence": [
    "https://github.com/uritime/urtlog/pull/193",
    "https://github.com/uritime/urtlog/blob/5a78af746fb67f37f730af85ecd7fa9edda159ca/tests/test_retention_archive_expiry.py"
  ]
}
---

# Retencja uribus co 12 h i wygasanie archiwów po 3 dniach

<!-- docs:section summary -->
## Cel i rezultat

Szyna uribus (stan URTLog w `~/.local/state/urtlog`) urosła do 2,2 GB:
SQLite 1,4 GB, `events.jsonl` 332 MB, a codzienne archiwa (416 MB) nigdy nie
były usuwane. Teraz zdarzenia starsze niż 12 h są archiwizowane co 12 h, a
archiwa starsze niż 3 dni są kasowane, i łańcuch hashy dalej się weryfikuje.

<!-- docs:section details -->
## Zakres i rozwiązanie

- `python -m urtlog.retention --archive-keep-days N` (#193):
  - checkpointy starsze niż N dni przechodzą do `event_chain_expired`;
  - ich tombstone'y `archived_event_ids` są usuwane;
  - pliki są kasowane dopiero po commicie transakcji;
  - dla każdego wygasłego ogniwa, po którym następuje zachowane ogniwo,
    `event_chain_anchors` zapisuje hash; `verify` wznawia od niego
    (`anchored_gaps`).
- Zabezpieczenia:
  - checkpoint z głową łańcucha nigdy nie wygasa;
  - zmienione lub brakujące archiwum trafia do `archive_problems` i zostaje na dysku;
  - pliki spoza własnego `archive/` nie są usuwane.
- Istniejące bazy pomijają skrypt schematu, więc nowe tabele powstają
  w transakcji retencji.
- `archive_removed` zapisuje archiwum strumieniowo w kolejności łańcucha.
- Konfiguracja hosta: drop-iny jednostki `uritime-urtlog-retention` w
  `~/.config/systemd/user`:
  - `timer.d/50-ticket192-every-12h.conf`: `OnCalendar=*-*-* 00,12:00:00`;
  - `service.d/99z-ticket192-retention-12h.conf`: `--keep-days 0.5 --max-events 5000
    --preserve-source operation-evaluator`.
- Kompromis: ID zdarzenia starszego niż archiwum (ponad 3 dni) może zostać
  przyjęte ponownie, bo jego tombstone wygasł.

<!-- docs:section validation -->
## Weryfikacja

- `pytest`: 590 testów zaliczonych, w tym 10 w `tests/test_retention_archive_expiry.py`.
- Kopia żywego stanu (168 078 zdarzeń, 18 archiwów), pełna polityka:
  - rozmiar 2,3 GB → 639 MB (SQLite 1,59 GB → 450 MB, `events.jsonl` 392 MB → 11 MB);
  - szczytowe RSS 1,5 GB → 573 MB;
  - sama ekspiracja: 22 s, 46 MB.
- Żywy host, przebieg 2026-12-11 12:40 (stare wydanie, bez ekspiracji):
  stan 2,2 GB → 1,3 GB, SQLite 1,4 GB → 682 MB.
- Aktywacja 2026-12-11 17:52, wydanie `dce45dc6-pr194`:
  - `--dry-run`: 15 archiwów (297 MB) do wygaśnięcia, brak problemów, 88 MB RSS;
  - pierwszy przebieg: 64 470 zdarzeń zarchiwizowanych, 15 archiwów wygasłych;
  - stan 1,8 GB → 771 MB, z czego 195 MB to archiwa z 3 dni.

<!-- docs:section risks -->
## Ryzyka i następny krok

- Drop-iny usługi: `99zy-release-dce45dc6-pr194.conf` (wydanie) i
  `99zz-ticket192-archive-expiry.conf`. Ten drugi musi się sortować po
  `99z-ticket192-retention-12h.conf`, inaczej jego `ExecStart` zostanie nadpisany.
- VACUUM chwilowo powiększa WAL (stan przejściowo 2,2 GB, cgroup 2,35 GB z cache).
- Wycofanie: usunąć drop-iny `99zy-*`, `99zz-*`, `99z-ticket192-*` i
  `50-ticket192-every-12h.conf`, potem `systemctl --user daemon-reload`.
- Wygasłe archiwa są usuwane nieodwracalnie.
- Istniejący problem `URTLOG-CHAIN-RECORD-MISSING`: zobacz
  [runbook](../../error/URTLOG-CHAIN-RECORD-MISSING.md).
