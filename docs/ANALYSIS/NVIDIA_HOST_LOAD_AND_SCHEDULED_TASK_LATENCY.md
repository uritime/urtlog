---
{
  "schema": "wellmanifest.docs/document/v2",
  "id": "nvidia-host-load-and-scheduled-task-latency",
  "kind": "analysis",
  "version": 1,
  "title": "Obciążenie hosta nvidia, procesy zombie i opóźnienia zaplanowanych zadań Heyasa",
  "status": "proposed",
  "owner": "uritime/urtlog",
  "scope": "repository",
  "updated": "2026-11-30",
  "source_revision": "267e7188234b3d52d8f3217dfb1c2b6eb640fa6a",
  "priority": "P1",
  "evidence": [
    "repo://uritime/urtlog/src/urtlog/server.py",
    "repo://heyasa/heyasa/heyasa/uritime_scheduler.py",
    "repo://heyasa/heyasa/heyasa/housekeeping_schedule.py",
    "repo://heyasa/heyasa/heyasa/use_registry.py"
  ]
}
---

# Obciążenie hosta nvidia, procesy zombie i opóźnienia zaplanowanych zadań Heyasa

<!-- docs:section summary -->
## Cel i rezultat

Audyt wykazał dwa poziomy zachowania zaplanowanych zadań Heyasa na hoście `nvidia` (`16` wątków CPU, `61 GiB` RAM, `34/39 GiB` swap, `RTX 4060` `28%` GPU). Jednostki URTLog `0.4.0` i bramek mesh działają poniżej `1 s`, natomiast główna pętla `heyasa.service` spowolniła z mediany `78.5 s` (`10Z`) do `205–241 s` (`16Z–18Z`, `p95: 433.4 s`) z powodu głodu CPU (`loadavg 105.04`, `PSI cpu avg10=82.46%`) i błędów `HTTP 503` Planfile. Bezpieczne zatrzymanie `22` osieroconych kontenerów testowych (`ticket-988`) obniżyło `loadavg` do `43.70` (`-58%`), a tor `plans` w `heyasa.service` przyspieszył z `243.2 s` do `63.5 s` (`-74%`).

<!-- docs:section details -->
## Zakres i rozwiązanie

Pomiar z `2026-11-30` (`18:26–18:45Z`) rozdziela opóźnienia pętli harmonogramu od źródeł blokad na hoście:

1. **Dwie warstwy wykonania zadań Heyasa**:
   - **Warstwa URTLog/Mesh (szybka)**: zadania `systemd` i wywołania REST `:18799` działają poniżej `2 s` (`heyasa-workstation-release-cache` `71 ms`, `heyasa-dockuri-receipts` `184 ms`, `uritime-urtlog-poa-refresh` `323 ms`, `heyasa-mesh-route` `593 ms`; cache rejestru `120 s` TTL).
   - **Główny dyspozytor `heyasa.service` (`daemon_ticks.jsonl`)**: tory `willman` (`120.5–291.7 s`) i `plans` (`44.5–418.9 s`) blokowały się na rywalizacji o CPU oraz niedostępności Planfile (`canonical_planfile_readiness_unverified: 80–85`, `planfile_source_unavailable: 64–65`, `urtlog_circuit_breaker_open: 5–7` z oknem `1800 s`). Po zatrzymaniu `22` kontenerów labu tor `plans` spadł do `63.5 s` (`tick 4`, `18:42:38Z`).
2. **Główne obciążenia komputera `nvidia`**:
   - **`22` kontenery porzuconego labu `ticket-988`** (`heyasa-uri-lab`, `heyasa-uri-mcp-lab`, `heyasa-uri-twin-lab`): healthcheck `python /lab/checks.py health` co `3 s` (`~440` procesów Python/min, `~3.5–4.0` rdzenia CPU i `19.3%` narzutu `dockerd`) przy wygasłej dzierżawie (`idle 230 min`, `0` PID-ów w worktree).
   - **Planfile `subactor-planfile-coding-recovery-v2-20261007`**: dwa workery Python `49.6%` (`2.72 GB`) i `36.4%` CPU (`920 MB`), zwracające `HTTP 503` (`ticket_index_stale`).
   - **Równoległe audyty i pętle**: `diagit audit --workers 16` (`70–81%` CPU), `ifuri-onedev-pr-executor-2` (`23–66%` CPU), pętle `koru` (`~31%` CPU), `200` timerów `systemd` i `8` sesji `agy` (`~7.7 GB` RSS, wypychających `34 GiB` na swap).
3. **Procesy i usługi zombie (`Z`)**:
   - `24–25` procesów `<defunct>` (`0%` CPU, nieodebrane przez rodziców bez `init`: `stacknet_twin` `5`, `gnome-session` `4`, `codex` `7`, `boardnet_twin` `3`, `chrome` `2`, `speech-dispatcher`/`shs`/`subactor_search` `3`).
   - Pętla restartów `safetytwin-agent.service` (`agent_send_state.sh` co `~1 s` pod `Restart=always`), niezdrowe `shs-router-1` i `subactor-platform-urirun-node-1` oraz `7` błędnych jednostek `--user` (po zresetowaniu zbędnego `validator-local-request@heyasa-self-healing-sandboxes.service`).

<!-- docs:section validation -->
## Weryfikacja

- Zatrzymano (`docker stop`, bez usuwania wolumenów) `22` kontenery labu `ticket-988`: liczba działających kontenerów spadła ze `125` do `102`, `loadavg` z `105.04` (`19:26 CET`) i `66.57` do `43.70` (`T+95s`), a `PSI cpu avg10` z `82.46%` do `53.31%`.
- W [docs/README.md](../README.md) wpis zindeksowano i zweryfikowano narzędziem `wellmanifest/docs` `check.py --complete`, `./project/governance-check.sh` (`GOV-PASS`), `wellman check` oraz zestawem testów `tests/`.

<!-- docs:section risks -->
## Ryzyka i następny krok

1. Zatrzymanie kontenerów labu jest w pełni odwracalne (`docker start`); nie dotykano pracujących kontenerów Planfile ani aktywnych dzierżaw innych agentów.
2. Właściciel lub administrator systemu powinien przełączyć `safetytwin-agent.service` na `Type=oneshot` + `.timer`, zdiagnozować zaległy indeks w kontenerze Planfile oraz przejrzeć stare sesje `agy`/`codex` utrzymujące `34 GiB` zajętości swapu.
