"""Activation through one marker, with systemd replaced by a file-reading fake."""

import json
import re

import pytest

from urtlog.release_activation import MARKER, ActivationError, main, previous_release, status, switch


class FakeSystemd:
    """Resolve drop-ins by name as systemd does and remember what was started."""

    def __init__(self, dropins, broken=()):
        self.dropins, self.broken, self.restarts = dropins, set(broken), 0
        self.loaded = self.process = None
        self.reload()
        self.process = self.loaded

    def reload(self):
        found = [re.findall(r'PYTHONPATH=([^"\n]+)', p.read_text()) for p in sorted(self.dropins.glob("*.conf"))]
        self.loaded = [value for values in found for value in values][-1]

    def configured(self):
        return self.loaded

    def running(self):
        return self.process

    def restart(self):
        self.restarts += 1
        self.process = self.loaded

    def healthy(self):
        return self.process not in self.broken


@pytest.fixture
def host(tmp_path):
    dropins = tmp_path / "unit.d"
    dropins.mkdir()
    releases = {}
    for name in ("old", "new", "next"):
        package = tmp_path / "releases" / name / "src" / "urtlog"
        package.mkdir(parents=True)
        (package / "cli.py").touch()
        releases[name] = package.parents[1]
    for prefix in ("99-release", "z" * 90 + "-release"):
        (dropins / f"{prefix}.conf").write_text(f'[Service]\nEnvironment="PYTHONPATH={releases["old"]}/src"\n')
    return dropins, releases


def test_marker_wins_over_every_legacy_name_and_rolls_back(host):
    dropins, releases = host
    manager, old, new = FakeSystemd(dropins), f"{releases['old']}/src", f"{releases['new']}/src"
    assert status(dropins, manager)["dropInsSettingRelease"] == 2

    planned = switch(dropins, manager, releases["new"], expect_active=None, apply=False)
    assert planned["status"] == "planned" and not (dropins / MARKER).exists() and manager.restarts == 0

    assert switch(dropins, manager, releases["new"], expect_active=old, apply=True)["status"] == "active"
    current = status(dropins, manager)
    assert current["running"] == current["configured"] == new and current["decidedBy"] == MARKER
    assert switch(dropins, manager, releases["new"], expect_active=new, apply=True)["status"] == "already-active"
    assert manager.restarts == 1

    assert previous_release(dropins) == releases["old"]
    assert switch(dropins, manager, previous_release(dropins), expect_active=new, apply=True)["status"] == "active"
    assert manager.running() == old and len(list(dropins.iterdir())) == 3


@pytest.mark.parametrize("with_marker", [False, True])
def test_unhealthy_release_restores_the_exact_previous_state(host, with_marker):
    dropins, releases = host
    manager = FakeSystemd(dropins, broken={f"{releases['next']}/src"})
    if with_marker:
        switch(dropins, manager, releases["new"], expect_active=manager.running(), apply=True)
    before = {path.name: path.read_bytes() for path in dropins.iterdir()}
    active = manager.running()
    result = switch(dropins, manager, releases["next"], expect_active=active, apply=True)
    assert result["status"] == "rolled-back" and not result["applied"]
    assert manager.running() == active
    assert {path.name: path.read_bytes() for path in dropins.iterdir()} == before


def test_overridden_marker_is_removed_without_a_restart(host):
    dropins, releases = host
    (dropins / "~~later.conf").write_text(f'Environment="PYTHONPATH={releases["old"]}/src"\n')
    manager = FakeSystemd(dropins)
    result = switch(dropins, manager, releases["new"], expect_active=manager.running(), apply=True)
    assert result["status"] == "rolled-back" and manager.restarts == 0
    assert not (dropins / MARKER).exists()


def test_stale_expectation_and_wrong_directory_are_refused(host, tmp_path):
    dropins, releases = host
    manager = FakeSystemd(dropins)
    for expected in (None, f"{releases['next']}/src"):
        with pytest.raises(ActivationError, match="--expect-active"):
            switch(dropins, manager, releases["new"], expect_active=expected, apply=True)
    with pytest.raises(ActivationError, match="does not contain"):
        switch(dropins, manager, tmp_path, expect_active=manager.running(), apply=True)
    assert not (dropins / MARKER).exists() and manager.restarts == 0


def test_cli_reports_status_and_refuses_an_unverified_release(host, capsys):
    dropins, releases = host
    manager = FakeSystemd(dropins)
    assert main(["--drop-ins", str(dropins), "status"], manager) == 0
    assert json.loads(capsys.readouterr().out)["marker"] is False
    with pytest.raises(SystemExit) as refused:
        main(["--drop-ins", str(dropins), "activate", "--repository", str(dropins), "--revision", "a" * 40,
              "--release", str(releases["new"]), "--apply", "--expect-active", manager.running()], manager)
    assert refused.value.code == 1 and manager.restarts == 0
    with pytest.raises(SystemExit):
        main(["--drop-ins", str(dropins), "rollback"], manager)
