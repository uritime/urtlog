"""Activate one URTLog release through a single systemd drop-in.

Earlier activations each added a drop-in with its own ``PYTHONPATH``, so the
active release depended on how the file names sorted. This module owns one
marker, ``~current-release.conf``. ``~`` sorts after every letter and digit, so
the marker overrides the older files without deleting them.

Every command reports by default. ``--apply`` also needs ``--expect-active`` with
the release shown in that report. The command does not issue a deployment grant;
the caller obtains the approval required for the host first.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import time
from typing import Any
import urllib.request

from .release import verify_release

UNIT = "uritime-urtlog-api.service"
MARKER = "~current-release.conf"
HEALTH_URL = "http://127.0.0.1:18799/health"
_PREVIOUS = re.compile(r"^# Previous-release: (/.+)$", re.MULTILINE)


class ActivationError(ValueError):
    """The release could not be activated safely."""


class Systemd:
    """The user service manager and the health endpoint of one unit."""

    def __init__(self, unit: str = UNIT, health_url: str = HEALTH_URL, wait_seconds: float = 60.0):
        self.unit, self.health_url, self.wait_seconds = unit, health_url, wait_seconds

    def _show(self, name: str) -> str:
        return subprocess.check_output(
            ["systemctl", "--user", "show", self.unit, f"--property={name}", "--value"], text=True, timeout=30,
        ).strip()

    def configured(self) -> str:
        paths = re.findall(r"(?:^|\s)PYTHONPATH=(\S+)", self._show("Environment"))
        return paths[-1] if paths else ""

    def running(self) -> str:
        """Read the path from the process itself; the unit may have changed since it started."""
        pid = int(self._show("MainPID") or 0)
        if pid <= 0:
            return ""
        for entry in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0"):
            if entry.startswith(b"PYTHONPATH="):
                return os.fsdecode(entry.partition(b"=")[2])
        return ""

    def reload(self) -> None:
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=True, timeout=120)

    def restart(self) -> None:
        subprocess.run(["systemctl", "--user", "restart", self.unit], check=True, timeout=180)

    def healthy(self) -> bool:
        deadline = time.monotonic() + self.wait_seconds
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(self.health_url, timeout=5) as response:
                    if response.status == 200 and json.load(response).get("status") == "ok":
                        return True
            except (OSError, ValueError, AttributeError):
                pass
            time.sleep(1)
        return False


def _import_path(release: Path) -> str:
    source = release / "src"
    if not release.is_absolute() or release.is_symlink() or not (source / "urtlog" / "cli.py").is_file():
        raise ActivationError("Release directory does not contain URTLog")
    if not re.fullmatch(r"[A-Za-z0-9/._+-]+", str(source)):
        raise ActivationError("Release path cannot be written to a unit file")
    return str(source)


def _write(marker: Path, content: str | None) -> None:
    if content is None:
        marker.unlink(missing_ok=True)
        return
    temporary = marker.with_name(f".{marker.name}.{os.getpid()}")
    try:
        with temporary.open("x", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(marker)
    finally:
        temporary.unlink(missing_ok=True)


def status(dropins: Path, manager: Any) -> dict[str, Any]:
    """Describe the active release and the files that try to choose one."""
    choosing = [
        path.name for path in sorted(dropins.glob("*.conf"))
        if "PYTHONPATH=" in path.read_text(encoding="utf-8")
    ]
    configured, running = manager.configured(), manager.running()
    return {
        "configured": configured,
        "running": running,
        "restartPending": configured != running,
        "marker": (dropins / MARKER).is_file(),
        "dropInsSettingRelease": len(choosing),
        "decidedBy": choosing[-1] if choosing else None,
    }


def switch(dropins: Path, manager: Any, release: Path, *, expect_active: str | None, apply: bool) -> dict[str, Any]:
    """Point the marker at ``release``; restore the previous state if it does not become healthy."""
    target = _import_path(release)
    before = manager.running()
    report = {"active": before, "target": target, "applied": False, "execution_authorized": False}
    if target == before == manager.configured():
        return {**report, "status": "already-active"}
    if not apply:
        return {**report, "status": "planned"}
    if not before or expect_active != before:
        raise ActivationError("Active release differs from --expect-active")

    marker = dropins / MARKER
    if marker.is_symlink():
        raise ActivationError("Release marker must be a regular file")
    previous = marker.read_text(encoding="utf-8") if marker.exists() else None
    _write(marker, f'# Managed by urtlog.release_activation\n# Previous-release: {before}\n'
                   f'[Service]\nEnvironment="PYTHONPATH={target}"\n')
    restarted = False
    try:
        manager.reload()
        if manager.configured() != target:
            raise ActivationError("Another drop-in overrides the release marker")
        restarted = True
        manager.restart()
        if not manager.healthy() or manager.running() != target:
            raise ActivationError("Release did not become healthy")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return {**report, "reason": str(error), "status": _restore(marker, previous, manager, before, restarted)}
    return {**report, "status": "active", "applied": True}


def _restore(marker: Path, previous: str | None, manager: Any, before: str, restarted: bool) -> str:
    try:
        _write(marker, previous)
        manager.reload()
        if restarted:
            manager.restart()
            if not manager.healthy():
                return "rollback-failed"
        return "rolled-back" if manager.running() == before else "rollback-failed"
    except (OSError, ValueError, subprocess.SubprocessError):
        return "rollback-failed"


def previous_release(dropins: Path) -> Path:
    """Return the release that the marker replaced."""
    marker = dropins / MARKER
    match = _PREVIOUS.search(marker.read_text(encoding="utf-8")) if marker.is_file() else None
    if match is None:
        raise ActivationError("No previous release is recorded")
    return Path(match[1]).parent


def main(argv: list[str] | None = None, manager: Any = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--drop-ins", type=Path, default=Path.home() / f".config/systemd/user/{UNIT}.d")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status", help="Show the active release and what selects it")
    activate = commands.add_parser("activate", help="Verify a staged release against Git and activate it")
    activate.add_argument("--repository", required=True, type=Path)
    activate.add_argument("--revision", required=True, help="Commit SHA reachable from origin/main")
    activate.add_argument("--release", required=True, type=Path, help="Directory staged by urtlog.release")
    rollback = commands.add_parser("rollback", help="Return to the release recorded in the marker")
    for command in (activate, rollback):
        command.add_argument("--expect-active", help="Running PYTHONPATH from the report")
        command.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    manager = manager or Systemd()
    try:
        if args.command == "status":
            report = status(args.drop_ins, manager)
        else:
            if args.command == "activate":
                digest = verify_release(args.repository, args.revision, args.release)
                release = args.release
            else:
                digest, release = None, previous_release(args.drop_ins)
            report = switch(args.drop_ins, manager, release, expect_active=args.expect_active, apply=args.apply)
            report["releaseDigest"] = digest
    except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as error:
        parser.exit(1, f"Release activation refused: {error}\n")
    print(json.dumps(report, sort_keys=True, indent=2))
    return 1 if report.get("status") in {"rolled-back", "rollback-failed"} else 0


if __name__ == "__main__":
    raise SystemExit(main())
