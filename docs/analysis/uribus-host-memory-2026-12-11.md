---
{
  "schema": "wellmanifest.docs/document/v1",
  "id": "uribus-host-memory-2026-12-11",
  "kind": "analysis",
  "version": 1,
  "title": "Rozmiar szyny uribus i ochrona pamięci hosta po zawieszeniu 2026-12-11",
  "status": "accepted",
  "owner": "uritime/urtlog",
  "created": "2026-12-11",
  "updated": "2026-12-11",
  "review_after": "2027-01-11",
  "source_revision": "dce45dc6e813f10a4c66672b5bdae89b31419832",
  "scope": "repository",
  "affected_repositories": [
    "uritime/urtlog"
  ],
  "evidence": [
    "https://github.com/uritime/urtlog/pull/193",
    "https://github.com/uritime/urtlog/pull/194",
    "https://github.com/twinerd/hostguard/pull/27",
    "https://github.com/twinerd/hostguard/blob/0cbca097fde8b7dbac957cb099c3b631c046f0cc/docs/ANALYSIS/HOST_FREEZE_20261211.md"
  ]
}
---

# Rozmiar szyny uribus i ochrona pamięci hosta po zawieszeniu 2026-12-11

<!-- docs:section question -->
## Pytanie

Czy po zawieszeniu hosta 2026-12-11 (wyczerpany RAM i swap) można ograniczyć
rozmiar szyny uribus do danych z 12 h i archiwów z 3 dni oraz zabezpieczyć
host przed ponownym zawieszeniem, bez utraty weryfikowalnej historii?

<!-- docs:section scope -->
## Zakres

- Szyna uribus (stan URTLog `~/.local/state/urtlog`), retencja co 12 h,
  wygasanie archiwów (#193) i rejestrator procesów cyklicznych (#194).
- Kontekst zależny, należący do `twinerd/hostguard`: paczka hosta
  `infra/linux-host` (#27) z limitem journala, `ManagedOOMSwap=kill` i
  ograniczonym writebackiem. Jej wyniki są tu tylko odnotowane; manifest ich
  nie ocenia, bo należą do raportu właściciela.
- Poza zakresem: sygnały swap/PSI w hostguard (blokuje je ticket-025 innego
  aktora) i redukcja I/O w uncrash.

<!-- docs:section method -->
## Metoda

1. Pomiar żywego stanu: rozmiary plików, tabel SQLite i archiwów.
2. Zmiana kodu z testami (`pytest`), potem ta sama polityka na spójnej
   kopii żywego stanu (SQLite backup API) z `/usr/bin/time`.
3. Paczka hosta: `check.sh --offline` na prawdziwych drop-inach `/etc`, potem
   `vm-test.sh` w jednorazowej VM (Ubuntu 22.04, 2 GiB RAM, 1 GiB swapu),
   potem instalacja na hoście przez właściciela i odczyt `--live`.

<!-- docs:section evidence -->
## Dowody

- Raport retencji na kopii: `artifact:sha256:e4a26ef6…`, w manifeście.
- Weryfikacja łańcucha na spójnej kopii żywej bazy: `artifact:sha256:cd749ff7…`, w manifeście.
- Log testu VM paczki hosta (zależność): `sha256:3abdab06…`, poza manifestem.
- Testy: #193 (590 zaliczonych) i #194 (582 zaliczone).
- Wynik `apply.sh` na hoście: kopia zapasowa
  `/var/backups/hostguard-linux-host/20261211T130623Z`.

<!-- docs:section facts -->
## Fakty

- Przed zmianą stan miał 2,2 GB:
  - SQLite 1,4 GB, w tym `archived_event_ids` z indeksami około 350 MB;
  - `events.jsonl` 332 MB;
  - 18 archiwów 416 MB, nigdy nieusuwanych.
- Kopia z polityką `--keep-days 0.5 --max-events 5000 --archive-keep-days 3`:
  - rozmiar 2,3 GB → 639 MB;
  - szczytowe RSS 1,5 GB → 573 MB (zapis archiwum strumieniowo);
  - 206 s przy priorytecie I/O idle.
- Żywy host, retencja co 12 h aktywna od 12:40 (bez ekspiracji archiwów):
  stan 2,2 GB → 1,3 GB, szczyt pamięci przebiegu 1,9 GB (stare wydanie).
- Po aktywacji wydania `dce45dc6-pr194` (17:52): 15 archiwów wygasłych,
  stan 771 MB, w tym 195 MB archiwów; timer rejestratora działa co 15 min.
- VM: systemd-oomd zabił proces przy 90% swapu ("Killed
  /user.slice/hog.service … swap used … more than 90.00%"). VM odpowiadała,
  a rollback przywrócił `20 10 0 0`.
- Host po instalacji 13:06:
  - `vm.dirty_bytes` 1 GiB, `vm.dirty_background_bytes` 256 MiB;
  - oomd monitoruje swap na `/`;
  - journal trzyma 3 dni / 2 GB;
  - minutowy vacuum z maskservice wyłączony.
- Swap hosta po instalacji: 82% (32/39 GB).
- Inwentarz: 126 timerów, około 2750 przebiegów na godzinę, 249 procesów
  agentów (16,7 GB RSS i 9 GB swapu); `agent_send_state.service` zawodzi
  206 razy na godzinę.
- Istniejący problem: `verify-chain` żywej bazy kończy się na `chain_seq` 1,
  bo 216 922 ogniwa nie mają rekordu
  ([runbook](../../error/URTLOG-CHAIN-RECORD-MISSING.md)).

<!-- docs:section hypotheses -->
## Hipotezy

- Stały wzrost swapu wynika z około 250 długo żyjących procesów agentów
  i ponad 100 kontenerów, a nie z jednego wycieku. Potwierdzi to szereg
  rejestratora #194 oraz cgroup w ciągu doby.
- Retencja co 12 h z ekspiracją archiwów utrzyma stan uribus poniżej 1 GB.

<!-- docs:section limitations -->
## Ograniczenia

- Artefakty dowodowe leżą lokalnie w ignorowanych `.subactor/recovery/`
  i są identyfikowane tylko skrótem.
- VM używała systemd 249; host ma 257.
- Poprawki rollbacku paczki hosta (przywracanie `vm.dirty_*`, odporność na błędy
  `sysctl`) nie są zmergowane. Tickety 023 i 024 w hostguard pozostają IN_PROGRESS.
- Kopia zapasowa instalacji zawiera ręcznie utworzone wcześniej wersje dwóch plików
  paczki, więc `rollback.sh` ich nie usunie.

<!-- docs:section recommendations -->
## Rekomendacje

1. Wykonane 2026-12-11: wydanie `dce45dc6-pr194`, ekspiracja archiwów
   i timer rejestratora.
2. Wdrożyć uncrash z semcod/uncrash#63, który usuwa około 5,5 GiB odczytu
   co 30 min.
3. Przy 82% swapu zwolnić pamięć, zanim oomd zabije kartę terminala, na przykład
   stary kontener `subactor-planfile-central-494-20261208`.
4. Rozliczyć zmergowane tickety hostguard 023 i 024, potem zmergować poprawki
   z `.subactor/recovery/ticket-024-followup/`.
