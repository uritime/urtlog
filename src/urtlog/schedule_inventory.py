"""Inventory of cyclic and scheduled processes, and a low-cost recorder of their runs in URTLog.

``show`` lists systemd timers (user and system), cron entries and running agent processes.
``record`` reads systemd's own per-run journal messages after a saved cursor:

* UNIT_STARTED (``39f53479...``): every successful start job, so every timer-driven run;
* UNIT_FAILED (``be02cf68...``): every failed start ("Failed to start ...");
* UNIT_RESOURCES (``ae8f7b86...``): CPU time, memory/swap peak and I/O of each finished run.

It appends one aggregate event per timer-activated unit and window, one event per failed run,
and an inventory snapshot whenever the schedule changes. Nothing is polled per unit, so the
cost is two ``journalctl`` reads and two ``systemctl`` calls per scope.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

JOB_DONE = "39f53479d3a045ac8e11786248231fbf"
UNIT_FAILED = "be02cf6855d2428ba40df7e9d022f03d"
UNIT_RESOURCES = "ae8f7b866b0347b9af31fe1c80b127c0"
SOURCE = "schedule-inventory"
CURSOR_FILE = "schedule-inventory.json"
MAX_FAILURE_EVENTS = 3  # per unit and window; the aggregate event carries the full count
FAILED_RESULTS = {"failed", "timeout", "dependency", "canceled"}
AGENT_RE = re.compile(
    r"(claude|codex|cline|opencode|gemini|aider|droid|cursor-agent|heyasa|willman|willmux|willpad|koru|"
    r"subactor|validator|planfile|onedev|coding-agent|dockuri|uribus|urtlog|oqllm|subllm|twinpilot|urirun|"
    r"reflex|monag|evops|tellmesh|hostguard|uncrash|ollama)",
    re.IGNORECASE,
)
Runner = Callable[[list[str]], str]


class CommandFailed(RuntimeError):
    pass


def _run(argv: list[str]) -> str:
    """Run a read-only probe; journalctl failures raise so a bad cursor can fall back."""
    proc = subprocess.run(argv, text=True, capture_output=True, timeout=30, check=False)
    if proc.returncode != 0 and argv[0] == "journalctl":
        raise CommandFailed(proc.stderr.strip()[:200])
    return proc.stdout


def _scope_args(scope: str) -> list[str]:
    return ["--user"] if scope == "user" else []


def _usec_iso(value: Any) -> str | None:
    try:
        usec = int(value)
    except (TypeError, ValueError):
        return None
    if usec <= 0:
        return None
    return datetime.fromtimestamp(usec / 1e6, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _show(run: Runner, scope: str, units: list[str], props: str) -> dict[str, dict[str, str]]:
    if not units:
        return {}
    out = run(["systemctl", *_scope_args(scope), "show", "--no-pager", "-p", props, "--", *units])
    result: dict[str, dict[str, str]] = {}
    for block in out.split("\n\n"):
        values = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if values.get("Id"):
            result[values["Id"]] = values
    return result


def timers(run: Runner, scope: str) -> list[dict[str, Any]]:
    """Timers of one systemd scope with schedule, next/last trigger and last result."""
    try:
        listed = json.loads(run(["systemctl", *_scope_args(scope), "list-timers", "--all", "--output=json", "--no-pager"]) or "[]")
    except json.JSONDecodeError:
        return []
    timer_props = _show(run, scope, [t["unit"] for t in listed], "Id,Description,TimersCalendar,TimersMonotonic")
    service_props = _show(run, scope, [t["activates"] for t in listed if t.get("activates")],
                          "Id,Description,Result,ExecMainStatus,ActiveState")
    rows = []
    for item in listed:
        timer, service = timer_props.get(item["unit"], {}), service_props.get(item.get("activates") or "", {})
        calendar = re.findall(r"OnCalendar=([^;]+?) ;", timer.get("TimersCalendar", ""))
        monotonic = re.findall(r"\{ (On\w+Sec)=([^;]+?) ;", timer.get("TimersMonotonic", ""))
        schedule = ", ".join(calendar + [f"{k}={v}" for k, v in monotonic]) or "-"
        description = service.get("Description") or timer.get("Description") or ""
        rows.append({
            "scope": scope, "timer": item["unit"], "unit": item.get("activates") or "",
            "schedule": schedule, "next": _usec_iso(item.get("next")), "last": _usec_iso(item.get("last")),
            "result": service.get("Result") or "-", "exit_status": service.get("ExecMainStatus"),
            "description": description,
            "agent": bool(AGENT_RE.search(item["unit"]) or AGENT_RE.search(description)),
        })
    return sorted(rows, key=lambda r: (r["scope"], r["timer"]))


def cron_entries(run: Runner, cron_dir: Path = Path("/etc/cron.d")) -> list[dict[str, Any]]:
    """User crontab and /etc/cron.d entries (schedule and command, command truncated)."""
    sources = [("crontab", run(["crontab", "-l"]), False)]
    if cron_dir.is_dir():
        for path in sorted(cron_dir.iterdir()):
            if path.is_file() and not path.name.startswith("."):
                try:
                    sources.append((str(path), path.read_text(encoding="utf-8", errors="replace"), True))
                except OSError:
                    continue
    rows = []
    for origin, text, has_user in sources:
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or re.match(r"^[A-Za-z_]+=", line):
                continue
            parts = line.split()
            width = 1 if parts[0].startswith("@") else 5
            if len(parts) <= width + int(has_user):
                continue
            command = " ".join(parts[width + int(has_user):])
            rows.append({"source": origin, "schedule": " ".join(parts[:width]),
                         "user": parts[width] if has_user else None, "command": command[:160],
                         "agent": bool(AGENT_RE.search(command))})
    return rows


def agent_processes(proc_root: Path = Path("/proc")) -> list[dict[str, Any]]:
    """Running agent CLIs and daemons with resident and swapped memory."""
    rows = []
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            argv = (entry / "cmdline").read_bytes().split(b"\0")
            status = (entry / "status").read_text()
        except OSError:
            continue
        head = [a.decode(errors="replace") for a in argv[:2] if a]
        words = [Path(a).name for a in head]
        # Full paths: node/python launchers carry the agent in the script path (node /opt/claude/cli.js).
        match = next((m for m in map(AGENT_RE.search, head) if m), None)
        if match is None:
            continue
        fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
        if fields.get("Kthread", "0").strip() == "1":
            continue
        def kib(key: str) -> int:
            return int(fields.get(key, "0 kB").split()[0])
        try:
            cwd = os.readlink(entry / "cwd")
        except OSError:
            cwd = None
        rows.append({"pid": int(entry.name), "agent": match.group(1).lower(), "command": " ".join(words)[:80],
                     "rss_mb": kib("VmRSS") // 1024, "swap_mb": kib("VmSwap") // 1024, "cwd": cwd})
    return sorted(rows, key=lambda r: (r["agent"], r["pid"]))


def inventory(run: Runner = _run, proc_root: Path = Path("/proc"), cron_dir: Path = Path("/etc/cron.d")) -> dict[str, Any]:
    all_timers = timers(run, "user") + timers(run, "system")
    schedule = [{k: t[k] for k in ("scope", "timer", "unit", "schedule")} for t in all_timers]
    crons = cron_entries(run, cron_dir)
    signature = hashlib.sha256(json.dumps([schedule, crons], sort_keys=True).encode()).hexdigest()
    return {"schema": "uritime.urtlog.schedule-inventory/v1", "signature": signature,
            "timers": all_timers, "cron": crons, "agents": agent_processes(proc_root)}


@dataclass
class UnitRuns:
    scope: str
    unit: str
    runs: int = 0
    failed: list[dict[str, Any]] = field(default_factory=list)
    cpu_nsec: int = 0
    memory_peak: int = 0
    swap_peak: int = 0
    io_write: int = 0
    measured: int = 0
    first_us: int = 0
    last_us: int = 0

    def add_time(self, usec: int) -> None:
        self.first_us = min(self.first_us or usec, usec)
        self.last_us = max(self.last_us, usec)


def collect_runs(run: Runner, scope: str, cursor: str | None, units: set[str], since: str) -> tuple[dict[str, UnitRuns], str | None]:
    """Aggregate run results and resources per timer-activated unit after ``cursor``."""
    base = ["journalctl", *_scope_args(scope), "-o", "json", "--no-pager"]
    base += [f"MESSAGE_ID={JOB_DONE}", f"MESSAGE_ID={UNIT_FAILED}", f"MESSAGE_ID={UNIT_RESOURCES}"] + ([] if scope == "user" else ["_PID=1"])
    try:
        out = run(base + [f"--after-cursor={cursor}"]) if cursor else None
    except CommandFailed:
        out = None  # unusable cursor (another boot's journal, corrupt state): fall back to the window
    if out is None:
        out = run(base + [f"--since={since}"])
    found: dict[str, UnitRuns] = {}
    last_cursor = cursor
    for line in out.splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        last_cursor = entry.get("__CURSOR", last_cursor)
        unit = entry.get("USER_UNIT") if scope == "user" else entry.get("UNIT")
        if not unit or unit not in units:
            continue
        stats = found.setdefault(unit, UnitRuns(scope, unit))
        usec = int(entry.get("__REALTIME_TIMESTAMP", "0"))
        stats.add_time(usec)
        message_id = entry.get("MESSAGE_ID")
        if message_id in (JOB_DONE, UNIT_FAILED) and entry.get("JOB_TYPE", "start") == "start":
            stats.runs += 1
            if message_id == UNIT_FAILED or entry.get("JOB_RESULT") in FAILED_RESULTS:
                stats.failed.append({"at_us": usec, "result": entry.get("JOB_RESULT") or "failed",
                                     "message": str(entry.get("MESSAGE", ""))[:200], "cursor": entry.get("__CURSOR")})
        elif message_id == UNIT_RESOURCES:
            stats.measured += 1
            stats.cpu_nsec += int(entry.get("CPU_USAGE_NSEC") or 0)
            stats.memory_peak = max(stats.memory_peak, int(entry.get("MEMORY_PEAK") or 0))
            stats.swap_peak = max(stats.swap_peak, int(entry.get("MEMORY_SWAP_PEAK") or 0))
            stats.io_write += int(entry.get("IO_WRITE_BYTES") or 0)
    return found, last_cursor


def _uri(scope: str, unit: str, action: str) -> str:
    return f"proc://systemd-{scope}/{re.sub(r'[^A-Za-z0-9_.@-]', '-', unit)}/{action}"


def _event_id(*parts: Any) -> str:
    return "sched-" + hashlib.sha256("\0".join(map(str, parts)).encode()).hexdigest()[:32]


def run_events(found: Iterable[UnitRuns]) -> list[dict[str, Any]]:
    """Plain event specs: one aggregate per unit plus up to MAX_FAILURE_EVENTS failed runs (first and last)."""
    events = []
    for s in found:
        mib = 1024 * 1024
        usage = (f"cpu {s.cpu_nsec / 1e9:.1f} s, peak {s.memory_peak // mib} MB, swap peak {s.swap_peak // mib} MB, "
                 f"wrote {s.io_write // mib} MB over {s.measured} measured runs") if s.measured else "no resource report"
        summary = f"{s.unit}: {s.runs} runs, {len(s.failed)} failed, {usage}"
        events.append({"event_id": _event_id(s.scope, s.unit, s.first_us, s.last_us, s.runs),
                       "uri": _uri(s.scope, s.unit, "runs"), "status": "failed" if s.failed else "succeeded",
                       "start_us": s.first_us, "end_us": s.last_us, "summary": summary})
        shown = s.failed if len(s.failed) <= MAX_FAILURE_EVENTS else s.failed[:MAX_FAILURE_EVENTS - 1] + s.failed[-1:]
        for failure in shown:
            events.append({"event_id": _event_id(s.scope, s.unit, failure["cursor"]),
                           "uri": _uri(s.scope, s.unit, "run"), "status": "failed",
                           "start_us": failure["at_us"], "end_us": failure["at_us"],
                           "summary": f"{s.unit}: run {failure['result']}: {failure['message']}"})
    return events


def _load_state(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def _save_state(path: Path, state: dict[str, Any]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, sort_keys=True))
    os.replace(tmp, path)


def record(state_dir: Path, *, window_minutes: int = 15, run: Runner = _run, proc_root: Path = Path("/proc"),
           cron_dir: Path = Path("/etc/cron.d"), append: Callable[[dict[str, Any]], bool] | None = None) -> dict[str, Any]:
    """Append run aggregates, failures and (on change) an inventory snapshot. Returns a report."""
    state_path = state_dir / CURSOR_FILE
    state = _load_state(state_path)
    inv = inventory(run, proc_root, cron_dir)
    events: list[dict[str, Any]] = []
    for scope in ("user", "system"):
        units = {t["unit"] for t in inv["timers"] if t["scope"] == scope and t["unit"]}
        found, cursor = collect_runs(run, scope, state.get(f"{scope}_cursor"), units, f"-{window_minutes}min")
        events += run_events(found.values())
        if cursor:
            state[f"{scope}_cursor"] = cursor
    now_us = int(datetime.now(timezone.utc).timestamp() * 1e6)
    if inv["signature"] != state.get("signature"):
        agents = sum(t["agent"] for t in inv["timers"])
        events.append({"event_id": _event_id("snapshot", inv["signature"]), "uri": "proc://schedule/inventory/snapshot",
                       "status": "succeeded", "start_us": now_us, "end_us": now_us, "inventory": inv,
                       "summary": f"{len(inv['timers'])} timers ({agents} agent), {len(inv['cron'])} cron entries, "
                                  f"{len(inv['agents'])} agent processes; schedule {inv['signature'][:12]}"})
    if append is None:
        from .store import UrtLogStore
        with UrtLogStore(state_dir, wire_audit_sink=False) as store:
            inserted = sum(bool(_append_to(store, state_dir, event)) for event in events)
    else:
        inserted = sum(bool(append(event)) for event in events)
    state["signature"] = inv["signature"]
    _save_state(state_path, state)
    return {"schema": "uritime.urtlog.schedule-record/v1", "events": len(events), "inserted": inserted,
            "timers": len(inv["timers"]), "cron": len(inv["cron"]), "agents": len(inv["agents"])}


def _append_to(store: Any, state_dir: Path, event: dict[str, Any]) -> bool:
    from .dsl import OperationUri, UrtEventRecord, UrtTime
    from .vault import UrnVault

    inputs = ()
    if "inventory" in event:
        vault = UrnVault(state_dir / "vault", policy=store.policy)
        inputs = (vault.put(f"urn:schedule:inventory:{event['inventory']['signature'][:16]}", event["inventory"]),)
    start, end = event["start_us"], event["end_us"]
    urt = UrtTime(at_us=end) if start == end else UrtTime(at_us=end, start_us=start, end_us=end)
    return store.append(UrtEventRecord(
        event_id=event["event_id"], kind="log", source=SOURCE, urt=urt, inputs=inputs,
        uri=OperationUri.parse(event["uri"]), status=event["status"], summary=event["summary"],
        actor="system:schedule-inventory",
    ))


def render(inv: dict[str, Any], *, agents_only: bool = False) -> str:
    lines = []
    rows = [t for t in inv["timers"] if t["agent"] or not agents_only]
    lines.append(f"TIMERS ({len(rows)} of {len(inv['timers'])})")
    for t in rows:
        lines.append(f"  {t['scope']:<6} {'A' if t['agent'] else ' '} {t['timer'][:46]:<46} {t['schedule'][:34]:<34} "
                     f"next {t['next'] or '-':<20} last {t['last'] or '-':<20} {t['result']}")
    crons = [c for c in inv["cron"] if c["agent"] or not agents_only]
    lines.append(f"CRON ({len(crons)} of {len(inv['cron'])})")
    lines += [f"  {c['schedule']:<16} {c['source'][:24]:<24} {c['command'][:90]}" for c in crons]
    lines.append(f"AGENT PROCESSES ({len(inv['agents'])})")
    lines += [f"  {a['pid']:>8} {a['agent']:<12} rss {a['rss_mb']:>6} MB swap {a['swap_mb']:>6} MB  {a['cwd'] or '-'}"
              for a in inv["agents"]]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m urtlog.schedule_inventory", description="Inventory and URTLog recorder of cyclic and scheduled processes")
    sub = parser.add_subparsers(dest="cmd", required=True)
    show = sub.add_parser("show", help="List timers, cron entries and agent processes")
    show.add_argument("--agents-only", action="store_true")
    show.add_argument("--json", action="store_true")
    rec = sub.add_parser("record", help="Append run aggregates, failures and schedule changes to URTLog")
    rec.add_argument("--state", type=Path, required=True)
    rec.add_argument("--window-minutes", type=int, default=15, help="Lookback when no cursor is saved")
    units = sub.add_parser("units", help="Print a systemd user service and timer that run 'record'")
    units.add_argument("--state", required=True)
    units.add_argument("--python", required=True)
    units.add_argument("--pythonpath", required=True)
    units.add_argument("--interval-minutes", type=int, default=15)
    args = parser.parse_args(argv)
    if args.cmd == "show":
        inv = inventory()
        print(json.dumps(inv, indent=2) if args.json else render(inv, agents_only=args.agents_only))
    elif args.cmd == "record":
        print(json.dumps(record(args.state, window_minutes=args.window_minutes), sort_keys=True))
    else:
        print(f"""# uritime-schedule-inventory.service
[Unit]
Description=Record cyclic and scheduled process runs in URTLog (uribus)

[Service]
Type=oneshot
Nice=15
IOSchedulingClass=idle
Environment=PYTHONPATH={args.pythonpath}
ExecStart={args.python} -B -m urtlog.schedule_inventory record --state {args.state} --window-minutes {args.interval_minutes}

# uritime-schedule-inventory.timer
[Unit]
Description=Record cyclic and scheduled process runs every {args.interval_minutes} minutes

[Timer]
OnCalendar=*:0/{args.interval_minutes}
RandomizedDelaySec=60
Persistent=true

[Install]
WantedBy=timers.target""")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
