"""Inventory of cyclic/scheduled processes and the URTLog run recorder (no real systemd needed)."""
from __future__ import annotations

import json

import pytest

from urtlog import schedule_inventory as si
from urtlog.store import UrtLogStore

T = 1_796_990_000_000_000


def _timer_list(scope):
    units = [("heyasa-sweep.timer", "heyasa-sweep.service"), ("backup.timer", "backup.service")]
    if scope == "system":
        units = [("sysstat-collect.timer", "sysstat-collect.service")]
    return json.dumps([{"unit": t, "activates": s, "next": T + 60_000_000, "last": T} for t, s in units])


def _journal(scope, cursor_after=None):
    if scope == "system":
        return [] if cursor_after == "sys-1" else [{"__CURSOR": "sys-1", "__REALTIME_TIMESTAMP": str(T), "MESSAGE_ID": si.JOB_DONE,
                 "JOB_TYPE": "start", "JOB_RESULT": "done", "UNIT": "sysstat-collect.service"}]
    rows = [
        {"__CURSOR": "u-1", "__REALTIME_TIMESTAMP": str(T), "MESSAGE_ID": si.JOB_DONE, "JOB_TYPE": "start",
         "JOB_RESULT": "done", "USER_UNIT": "heyasa-sweep.service"},
        {"__CURSOR": "u-2", "__REALTIME_TIMESTAMP": str(T + 1), "MESSAGE_ID": si.UNIT_RESOURCES,
         "USER_UNIT": "heyasa-sweep.service", "CPU_USAGE_NSEC": "2000000000", "MEMORY_PEAK": str(300 << 20),
         "MEMORY_SWAP_PEAK": str(10 << 20), "IO_WRITE_BYTES": str(5 << 20)},
        {"__CURSOR": "u-3", "__REALTIME_TIMESTAMP": str(T + 2), "MESSAGE_ID": si.JOB_DONE, "JOB_TYPE": "start",
         "JOB_RESULT": "done", "USER_UNIT": "app-gnome-terminal.scope"},  # not timer-driven
    ] + [
        {"__CURSOR": f"u-f{i}", "__REALTIME_TIMESTAMP": str(T + 10 + i), "MESSAGE_ID": si.UNIT_FAILED,
         "USER_UNIT": "backup.service", "MESSAGE": f"Failed to start backup.service ({i})"}
        for i in range(5)
    ]
    if cursor_after:
        index = next(i for i, r in enumerate(rows) if r["__CURSOR"] == cursor_after)
        rows = rows[index + 1:]
    return rows


class FakeHost:
    def __init__(self):
        self.calls = []
        self.bad_cursor = False

    def __call__(self, argv):
        self.calls.append(argv)
        scope = "user" if "--user" in argv else "system"
        if argv[0] == "systemctl" and "list-timers" in argv:
            return _timer_list(scope)
        if argv[0] == "systemctl" and "show" in argv:
            units = argv[argv.index("--") + 1:]
            return "\n\n".join(
                f"Id={u}\nDescription={u} job\nTimersCalendar={{ OnCalendar=*-*-* *:00/5:00 ; next_elapse=x }}\n"
                f"TimersMonotonic=\nResult=success\nExecMainStatus=0\nActiveState=inactive" for u in units)
        if argv[0] == "crontab":
            return "# comment\nMAILTO=x\n*/10 * * * * /usr/bin/koru sweep --all\n@reboot /usr/bin/true\n"
        if argv[0] == "journalctl":
            after = next((a.split("=", 1)[1] for a in argv if a.startswith("--after-cursor=")), None)
            if after and self.bad_cursor:
                raise si.CommandFailed("Failed to seek to cursor")
            return "\n".join(json.dumps(r) for r in _journal(scope, after))
        raise AssertionError(argv)


@pytest.fixture()
def proc_root(tmp_path):
    root = tmp_path / "proc"
    for pid, argv, rss, swap in ((101, [b"/usr/bin/node", b"/opt/claude/cli.js"], 512_000, 1024),
                                 (102, [b"/usr/bin/bash"], 4_000, 0)):
        d = root / str(pid)
        d.mkdir(parents=True)
        (d / "cmdline").write_bytes(b"\0".join(argv) + b"\0")
        (d / "status").write_text(f"Name:\tx\nVmRSS:\t{rss} kB\nVmSwap:\t{swap} kB\n")
        (d / "cwd").symlink_to(tmp_path)
    return root


def test_inventory_lists_timers_cron_and_agents(proc_root, tmp_path):
    inv = si.inventory(FakeHost(), proc_root, tmp_path / "no-cron-dir")
    by_timer = {t["timer"]: t for t in inv["timers"]}
    assert set(by_timer) == {"heyasa-sweep.timer", "backup.timer", "sysstat-collect.timer"}
    assert by_timer["heyasa-sweep.timer"]["agent"] and not by_timer["backup.timer"]["agent"]
    assert by_timer["backup.timer"]["schedule"] == "*-*-* *:00/5:00"
    assert [c["schedule"] for c in inv["cron"]] == ["*/10 * * * *", "@reboot"]
    assert inv["cron"][0]["agent"]
    assert [(a["pid"], a["agent"], a["rss_mb"], a["swap_mb"]) for a in inv["agents"]] == [(101, "claude", 500, 1)]
    text = si.render(inv, agents_only=True)
    assert "heyasa-sweep.timer" in text and "backup.timer" not in text


def test_record_aggregates_runs_caps_failures_and_is_incremental(proc_root, tmp_path):
    host = FakeHost()
    store_dir = tmp_path / "state"
    first = si.record(store_dir, run=host, proc_root=proc_root, cron_dir=tmp_path / "none")

    with UrtLogStore(store_dir, wire_audit_sink=False) as store:
        rows = store.conn.execute(
            "SELECT uri_raw, status, summary FROM events WHERE source='schedule-inventory'").fetchall()
    uris = [r[0] for r in rows]
    assert "proc://systemd-user/heyasa-sweep.service/runs" in uris
    assert "proc://systemd-system/sysstat-collect.service/runs" in uris
    assert not any("gnome-terminal" in u for u in uris)
    sweep = next(r for r in rows if r[0].endswith("heyasa-sweep.service/runs"))
    assert sweep[1] == "succeeded" and "1 runs" in sweep[2] and "cpu 2.0 s, peak 300 MB, swap peak 10 MB" in sweep[2]
    backup = next(r for r in rows if r[0].endswith("backup.service/runs"))
    assert backup[1] == "failed" and "5 runs, 5 failed, no resource report" in backup[2]
    assert uris.count("proc://systemd-user/backup.service/run") == si.MAX_FAILURE_EVENTS
    assert uris.count("proc://schedule/inventory/snapshot") == 1
    assert first["inserted"] == len(rows)

    state = json.loads((store_dir / si.CURSOR_FILE).read_text())
    assert state["user_cursor"] == "u-f4" and state["system_cursor"] == "sys-1"
    second = si.record(store_dir, run=host, proc_root=proc_root, cron_dir=tmp_path / "none")
    assert second["events"] == 0  # nothing new after the cursor, schedule unchanged


def test_unusable_cursor_falls_back_to_window(proc_root, tmp_path):
    host = FakeHost()
    store_dir = tmp_path / "state"
    store_dir.mkdir()
    (store_dir / si.CURSOR_FILE).write_text(json.dumps({"user_cursor": "u-1", "system_cursor": "sys-1"}))
    host.bad_cursor = True
    report = si.record(store_dir, run=host, proc_root=proc_root, cron_dir=tmp_path / "none", window_minutes=30)
    assert report["events"] > 0
    assert any("--since=-30min" in argv for argv in host.calls if argv[0] == "journalctl")


def test_units_command_prints_service_and_timer(capsys):
    assert si.main(["units", "--state", "/s", "--python", "/py", "--pythonpath", "/src", "--interval-minutes", "10"]) == 0
    out = capsys.readouterr().out
    assert "ExecStart=/py -B -m urtlog.schedule_inventory record --state /s --window-minutes 10" in out
    assert "OnCalendar=*:0/10" in out and "IOSchedulingClass=idle" in out
