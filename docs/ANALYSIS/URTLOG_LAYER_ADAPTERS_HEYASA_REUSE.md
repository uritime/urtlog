---
{
  "schema": "wellmanifest.docs/document/v2",
  "id": "urtlog-layer-adapters-heyasa-reuse",
  "kind": "analysis",
  "version": 1,
  "title": "Adaptery warstw urtlog (HTTP, CLI, funkcje) i reużycie w ekosystemie Heyasa",
  "status": "accepted",
  "owner": "uritime/urtlog",
  "scope": "repository",
  "updated": "2026-11-23",
  "source_revision": "01f78f9e9a67aaddbb3e4e4a7a332b7266f7e038",
  "priority": "P2",
  "evidence": [
    "github://uritime/urtlog/commit/01f78f9e9a67aaddbb3e4e4a7a332b7266f7e038",
    "repo://uritime/urtlog/src/urtlog/instrument.py",
    "repo://uritime/urtlog/tests/test_instrument.py",
    "github://heyasa/heyasa/commit/ca251f765a1067888f0ca89c5a6e1b1598df54f2"
  ]
}
---

# Adaptery warstw urtlog (HTTP, CLI, funkcje) i reużycie w ekosystemie Heyasa

<!-- docs:section summary -->
## Cel i rezultat

Krotka `LOG` (`URT`, `URI`, `URN_IN`, `URN_OUT`, `STATUS`) opisuje dowolną granicę wywołania. Ticket-018 dodał `src/urtlog/instrument.py` (jeden model `UrtRecorder`/`CallScope`) oraz `src/urtlog/bridge_kernel.py`. Testy: `73/73` (`61` dotychczasowych + `12` nowych), testy HTTP/CLI stabilne `20/20`.

| Warstwa | `URI` | `URN_IN` / `URN_OUT` | `STATUS` | Adapter |
| --- | --- | --- | --- | --- |
| Serwer HTTP | URL trasy bez query | digest body żądania / odpowiedzi | `<400` | `instrument_http_handler`, `UrtWsgiMiddleware` |
| Klient HTTP | URL docelowy | jw. | `<400` | `http_request` |
| CLI / shell | `cli://host/prog[/sub]` | digest argv+stdin / stdout | exit `0` | `run_command`, `python -m urtlog.instrument exec` |
| Funkcja / klasa | `py://moduł/Klasa/metoda` | opcjonalny digest argumentów / wyniku | brak wyjątku | `traced`, `trace_methods` |
| Inne języki | dowolny | `ni:///sha-256;...` | dowolny | linia DSL → `append-dsl` lub `POST /v1/events/dsl` |

<!-- docs:section details -->
## Zakres i rozwiązanie

Domyślnie zapisywane są tylko digesty RFC 6920; query, userinfo, nagłówki, treść wyjątków i argv poza tokenem podkomendy nie trafiają do rekordu. Treść trafia do `UrnVault` wyłącznie przy `capture_payloads=True`. Zagnieżdżone wywołania dziedziczą `parent_run_id` (`ContextVar`), więc żądanie HTTP → komenda → funkcja tworzą jedno drzewo. Błąd sinka nigdy nie przerywa hosta; `from_env` bez `URTLOG_STATE_DIR` jest no-op.

Ustalenia w `/home/tom/github/heyasa`:
- Cztery kopie `urtlog_bridge.py` (`heyasa`, `willcore`, `willgui`, `willmux`) powielają `resolve_state_dir`, `_load_urtlog`, `bridge_health_summary`, `_clamp_slice_budget`, `_json_utf8_size`; pętla `fetch_decision_slice` jest identyczna w trzech. Właścicielem staje się `bridge_kernel`.
- `heyasa/mesh_semcod.py` ręcznie deklaruje `uritime.urtlog.record/v2`, ale zapisuje `urt` jako tekst, bez `URN_IN/URN_OUT`; `jsonl_sink` daje zgodny rekord.
- Miejsca wywołań (bez testów i plików governance): `subprocess` — willman `198`, heyasa `100`, willmux `89`, forge `53`; `urlopen` — willmux `44`, heyasa `28`, willman `21`; serwery `BaseHTTPRequestHandler` — heyasa, willman, willgui, proxy-llm.

Kolejne użycia (osobne tickety w repozytoriach-właścicielach):
1. `heyasa`, `willman`, `willgui`, `proxy-llm`: owinąć handler REST (`instrument_http_handler` z szablonem trasy).
2. `heyasa` `use_cli`/`use_docker`, `willman`, `forge`, `taskand`: `run_command` zamiast surowego `subprocess.run`.
3. Klienci `urlopen` (heyasa → Planfile, proxy-llm → heyasa): `http_request`.
4. Mosty `urtlog_bridge.py`: import `urtlog.bridge_kernel`, zostaje tylko mapowanie domenowe.
5. `nl-dsl-sh`: wygenerowane skrypty z funkcją `urt_exec`; `shellmux`: start/exit procesu panelu PTY.
6. `willmux-extension`/`willmux-web` (JS), Rust w `willman`/`forge`, `heyesp` (C/ESP32): emisja linii DSL.

<!-- docs:section validation -->
## Weryfikacja

- `PYTHONPATH=src pytest -q`: `73 passed`; `./project/governance-check.sh` i `wellman check` bez błędów.
- Kanarek read-only: rzeczywisty handler `proxy-llm` owinięty bez zmiany kodu dał rekordy `GET /v1/models` (`200`), `POST /v1/chat/completions` (`200`, zagnieżdżone `proc://heyasa/commands/dispatch`), `POST /v1/unknown` (`404` → `failed`) i `cli://local/git`.
- Czysty bash (`sha256sum`, `base64`) wygenerował linie DSL przyjęte przez `parse_dsl_line`; digest `hello` zgodny z Pythonem.

<!-- docs:section risks -->
## Ryzyka i następny krok

- Kardynalność `op_path`: ścieżki z identyfikatorami wymagają szablonu trasy (`route`).
- Metoda HTTP jest w `metadata`, nie w indeksie `op_path`.
- Brak natywnego ASGI, SDK JS/Rust/C i mostu OpenTelemetry; wolumen wymaga próbkowania.
- `command_uri` pomija podkomendę po fladze (`git -C dir status` → `cli://local/git`).

Wycofanie: moduły są addytywne i opt-in. Następny krok: tickety migracji mostów (pkt 4) i owinięcia REST (pkt 1) w repozytoriach Heyasa.
