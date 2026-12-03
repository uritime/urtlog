---
{
  "schema": "wellmanifest.docs/document/v2",
  "id": "uribus-plan-log-autonomy-coverage",
  "kind": "analysis",
  "version": 1,
  "title": "UriBus PLAN/LOG a praca autonomii: co przechodzi przez magistralę, co ją omija i co poprawić",
  "status": "proposed",
  "owner": "uritime/urtlog",
  "scope": "repository",
  "updated": "2026-12-03",
  "source_revision": "3e1553dbf41333896536f2824a214380ff50ee17",
  "priority": "P1",
  "evidence": [
    "repo://uritime/urtlog/src/urtlog/uribus.py",
    "repo://uritime/urtlog/src/urtlog/server.py",
    "repo://heyasa/heyasa/heyasa/uribus_device_dispatcher.py",
    "repo://heyasa/heyasa/heyasa/uribus_cli.py"
  ]
}
---

# UriBus PLAN/LOG a praca autonomii: co przechodzi przez magistralę, co ją omija i co poprawić

<!-- docs:section summary -->
## Cel i rezultat

Pomiar 2026-12-03 ok. 12:40 CET, host `nvidia`, okno 24 h, magazyn `urilog.sqlite3` (837 MB). Czy UriBus działa i czy zadania autonomii mają PLAN i LOG na magistrali?

- **Magistrala działa.** `proc://uribus/metrics/plan-to-log`: 999/999 planów rozliczonych, mediana 15 ms, p95 6,0 s.
- **Praca dostawcza ją omija.** Kampanie willmana, `coding-agent` i Planfile nie używają `/v1/uribus/call`; zapisują tylko LOG, bez PLAN.
- **Większość ruchu to puste odpytywanie.** `heyasa-device-dispatcher` woła `device/queue/lease` 15 520 razy na dobę (13 urządzeń), a kolejka stoi od 2026-12-02 20:04.

<!-- docs:section details -->
## Zakres i rozwiązanie

| Źródło | PLAN | LOG | Uwagi |
| --- | --- | --- | --- |
| `uribus` | 30 131 | 60 124 | pełny cykl |
| `heyasa` | 254 | 1 895 | PLAN tylko dla decyzji D1, wszystkie rozliczone |
| `willman.rest` | 0 | 2 669 | 100 błędów `/v1/tasks/{id}` |
| `coding-agent` | 0 | 155 | 96 odmów `pr-index-refresh` |
| `validator-agent` | 0 | 741 | 711 powtórzeń `local-reconcile-blocked` (`ci_blocked`) |

Najczęstsze wywołania: `device/queue/lease` 15 520, `eval/record` (`shs`) 12 485, `metrics/plan-to-log` 346, `tellmesh/decisions/sync` 330, `decision/d1` 255, `task/plan` 22, `task/execute` 0. Plan zadania powstaje, ale wykonanie idzie poza magistralą.

Poprawki według zysku:
1. **Dispatcher:** przy pustej kolejce wydłużać przerwę z 5 s do 30 s, wracać do 5 s po poleceniu. Ok. 28 tys. zdarzeń mniej na dobę. Czeka na scalenie heyasa/heyasa#1346, które zmienia ten plik.
2. **Wykonanie przez `proc://uribus/task/execute`:** kampania i zadanie `coding-agent` zaczynają się od PLAN, kończą LOG z pokwitowaniem. Nierozliczony plan wykrywa wtedy zawieszoną pracę.
3. **`validator-agent`:** logować zmianę stanu, nie każdy przebieg.
4. **`willman.rest`:** wyjaśnić błędy `/v1/tasks/{id}` po restartach huba.

<!-- docs:section validation -->
## Weryfikacja

- `GET /health`, `GET /v1/uribus/status`: `ok`, 39 handlerów, puste pasy.
- `POST /v1/uribus/call` z `metrics/plan-to-log`.
- Zapytania `mode=ro` na `urilog.sqlite3` po `source`, `kind`, `status`, `uri_raw`; plany `heyasa` rozliczone przez `causation_id` (254/254).
- `ps`: `heyasa uribus dispatch --interval 5`; `device-queue.sqlite3` bez zmian od 2026-12-02.

<!-- docs:section risks -->
## Ryzyka i następny krok

- Dłuższa przerwa opóźni pierwsze polecenie do urządzenia o najwyżej 30 s.
- `task/execute` zmienia kontrakt huba willmana i `coding-agent`; wymaga zgody właścicieli.
- Pomiar przy przeciążonym hoście (load 45–70, pełny swap) może zawyżać błędy.
- Następny krok: punkt 1 po scaleniu #1346, potem ponowny pomiar.
