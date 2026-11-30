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
  "source_revision": "73789741ebc318b78e777f26fbdae626540eaf85",
  "priority": "P1",
  "evidence": [
    "repo://uritime/urtlog/src/urtlog/server.py",
    "repo://heyasa/heyasa/heyasa/uritime_scheduler.py",
    "repo://twinerd/hostguard/hostguard/classify.py",
    "repo://twinerd/hostguard/hostguard/probe.py"
  ]
}
---

# Obciążenie hosta nvidia, procesy zombie i opóźnienia zaplanowanych zadań Heyasa

<!-- docs:section summary -->
## Cel i rezultat

Audyt na hoście `nvidia` (`16` wątków CPU, `61 GiB` RAM, `34/39 GiB` swap, `RTX 4060` `28%`) wykazał dwie warstwy zadań Heyasa: jednostki URTLog `0.4.0` i mesh działają w `<1 s`, a główny dyspozytor `heyasa.service` spowolnił z mediany `78.5 s` (`10Z`) do `205–241 s` (`p95: 433.4 s`) przez głód CPU (`loadavg 105.04`, `PSI cpu avg10=82.46%`) i `HTTP 503` Planfile. Zatrzymanie `22` osieroconych kontenerów labu (`ticket-988`) obniżyło `loadavg` do `43.70` (`-58%`) i skróciło tor `plans` z `243.2 s` do `63.5 s` (`-74%`).

<!-- docs:section details -->
## Zakres i rozwiązanie

1. **Dwie warstwy wykonania Heyasa (`2026-11-30 18:26–18:45Z`)**:
   - **Warstwa URTLog/Mesh**: `systemd` i REST `:18799` działają `<2 s` (`heyasa-workstation-release-cache` `71 ms`, `heyasa-dockuri-receipts` `184 ms`, `uritime-urtlog-poa-refresh` `323 ms`, `heyasa-mesh-route` `593 ms`; TTL `120 s`).
   - **Dyspozytor `heyasa.service` (`daemon_ticks.jsonl`)**: tory `willman` (`120.5–291.7 s`) i `plans` (`44.5–418.9 s`) czekały na CPU oraz Planfile (`canonical_planfile_readiness_unverified: 80–85`, `planfile_source_unavailable: 64–65`, `urtlog_circuit_breaker_open: 5–7` / `1800 s`).
2. **Źródła obciążenia i procesów zombie**:
   - **`22` osierocone kontenery `ticket-988`**: `lab.py` wykonuje `finally: compose down` wyłącznie dla komponentu `recovery`, więc porzucone projekty (`heyasa-uri-lab`, `heyasa-uri-mcp-lab`, `heyasa-uri-twin-lab`) zostawały w root `dockerd` z `healthcheck` co `3 s` (`~440` wywołań Python/min, `3.5–4` rdzenie + `19.3%` `dockerd`).
   - **`24–25` procesów `<defunct>` (`0%` CPU)**: kontenery `stacknet_twin` (`5`) i `boardnet_twin` (`3`) mają `HostConfig.Init=null` (Python/`uvicorn` jako PID 1 nie odbiera `SIGCHLD`); na hoście długo żyjące `codex` (`7`), `gnome-session` (`4`), Chrome (`2`), `shs/process_logs.py` (`1`) i `subactor_search` (`1`) zostawiały potomków bez `.wait()`.
   - **`safetytwin-agent.service` w pętli**: jednorazowy skrypt `agent_send_state.sh` (`~255 ms`, `exit 0`) uruchomiono jako `Type=simple` z `Restart=always` i `RestartSec=5` bez `.timer`.
   - **Pozostałe obciążenia**: Planfile (`49.6%` + `36.4%` CPU, `ticket_index_stale`), `diagit audit --workers 16` (`70–81%`), `ifuri-onedev-pr-executor-2`, `koru` i `8` sesji `agy` (`~7.7 GB` RSS, `34 GiB` swap).
3. **Możliwości i granice `subactor/hostguard`**:
   - `subactor-hostguard.service` (timer co `5 min`, `ExecStopPost -> fixos-guard.service`) działa w trybie `observe-default` (`kill.granted=false`): poprawnie wykrywa presję zasobów (`hg-ticket-0001`: `resource_pressure cpu`), przypisuje rodziców `zombie_storm` przy `zombieCount >= 50` (`hg-ticket-0002`: `zombieCount=248` -> `"container_init_missing"` vs `"parent_not_reaping"`) i czyści dysk poniżej progu (`fixos auto` + `docker container prune -f`).
   - Nie usuwa jednak tych blokad sam: (a) jądrowego stanu `Z` nie da się zabić (`SIGKILL` jest bezskuteczne, `killStatus=not_applicable`), (b) cgroup `system.slice` jest na liście chronionej (`allowlist`), a usługa `--user` nie zatrzyma kontenerów `dockerd` ani `safetytwin-agent.service`, (c) `probe.py` ustawia per-PID `cpuPercent=0.0` (krótkie `healthcheck` znikają między cyklami `5 min`), (d) kontrola `docker.sock` należy do `subactor/guard-agent`.

<!-- docs:section validation -->
## Weryfikacja

- Po `docker stop` dla `22` kontenerów labu `ticket-988` liczba kontenerów spadła ze `125` do `102`, `loadavg` z `105.04` do `43.70`, `PSI cpu avg10` z `82.46%` do `53.31%`, a tor `plans` z `243.2 s` do `63.5 s`.
- W [docs/README.md](../README.md) zindeksowano i zweryfikowano `wellmanifest/docs` `check.py --complete`, `./project/governance-check.sh` (`GOV-PASS`), `wellman check` oraz `pytest`.

<!-- docs:section risks -->
## Ryzyka i następny krok

1. W `lab.py` dodać bezwarunkowe `finally: compose down` (chyba że `--keep-up`), wydłużyć `healthcheck` do `15–30 s` i etykietować kontenery ID dzierżawy do sprzątania po jej wygaśnięciu.
2. W `compose.yaml` włączyć `init: true`, w demonach Python (`Popen`) domykać potomków przez `.wait()`, a `safetytwin-agent.service` zamienić na `Type=oneshot` + `.timer`.
3. Zatrzymanie kontenerów labu jest odwracalne (`docker start`); nie ingerowano w Planfile ani aktywne dzierżawy.
