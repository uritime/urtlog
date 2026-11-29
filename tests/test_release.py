from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from urtlog.release import main, stage_release


def _git(repository, *args):
    return subprocess.check_output(["git", "-C", str(repository), *args], text=True).strip()


def _commit(repository):
    _git(repository, "add", "src", "pyproject.toml", "VERSION", "README.md", "LICENSE")
    _git(repository, "-c", "user.name=Release Test", "-c", "user.email=release@example.com", "commit", "-qm", "source")
    return _git(repository, "rev-parse", "HEAD")


@pytest.fixture
def source(tmp_path):
    repository = tmp_path / "source"
    _git(tmp_path, "init", "-q", "-b", "main", repository.name)
    package = repository / "src" / "urtlog"
    package.mkdir(parents=True)
    (package / "cli.py").write_bytes(b"value = 'committed'\n")
    (repository / "pyproject.toml").write_text("[project]\nname = 'uritime-urtlog'\n")
    (repository / "VERSION").write_text("0.4.0\n")
    (repository / "README.md").write_text("Fixture package\n")
    (repository / "LICENSE").write_text("fixture\n")
    revision = _commit(repository)
    _git(repository, "update-ref", "refs/remotes/origin/main", revision)
    return repository, revision


def test_stages_committed_bytes_and_reuses_existing_release(source, tmp_path):
    repository, revision = source
    relative = "src/urtlog/cli.py"
    (repository / relative).write_bytes(b"value = 'uncommitted'\n")
    target = tmp_path / "release"

    staged = stage_release(repository, revision, target)
    assert staged.pop("state") == "staged"
    expected = b"value = 'committed'\n"
    assert (target / relative).read_bytes() == expected
    assert (target / "VERSION").read_text() == "0.4.0\n"
    assert staged["files"][relative] == hashlib.sha256(expected).hexdigest()
    assert json.loads((target / "release.json").read_bytes()) == staged

    before = (target / relative).stat().st_ino
    assert stage_release(repository, revision, target) == {**staged, "state": "verified"}
    assert (target / relative).stat().st_ino == before


@pytest.mark.parametrize("damage", ["modified", "missing", "extra", "symlink", "mode", "receipt"])
def test_rejects_contaminated_existing_release_without_replacing_it(source, tmp_path, damage):
    repository, revision = source
    target = tmp_path / "release"
    stage_release(repository, revision, target)
    module = target / "src" / "urtlog" / "cli.py"
    if damage == "modified":
        module.write_bytes(b"value = 'modified!'\n")
    elif damage == "missing":
        module.unlink()
    elif damage == "extra":
        module.with_name("extra.py").write_text("value = 'untracked'\n")
    elif damage == "symlink":
        module.unlink()
        module.symlink_to(repository / "src" / "urtlog" / "cli.py")
    elif damage == "mode":
        module.chmod(0o755)
    else:
        (target / "release.json").write_text("{}\n")

    before = target.stat().st_ino
    with pytest.raises(ValueError, match="Unexpected release path|differs from Git|missing expected files"):
        stage_release(repository, revision, target)
    assert target.stat().st_ino == before


def test_rejects_commit_outside_published_main(source, tmp_path):
    repository, _ = source
    (repository / "src" / "urtlog" / "cli.py").write_text("unmerged = True\n")
    unpublished = _commit(repository)
    target = tmp_path / "release"

    with pytest.raises(subprocess.CalledProcessError):
        stage_release(repository, unpublished, target)
    assert not target.exists()


def test_rejects_symlink_in_committed_source(source, tmp_path):
    repository, _ = source
    (repository / "src" / "urtlog" / "shadow.py").symlink_to("cli.py")
    revision = _commit(repository)
    _git(repository, "update-ref", "refs/remotes/origin/main", revision)

    with pytest.raises(ValueError, match="Unsupported source tree entry"):
        stage_release(repository, revision, tmp_path / "release")
    assert not (tmp_path / "release").exists()


def test_concurrent_staging_serves_one_complete_release(source, tmp_path):
    repository, revision = source
    target = tmp_path / "release"

    with ThreadPoolExecutor(max_workers=2) as executor:
        attempts = [executor.submit(stage_release, repository, revision, target) for _ in range(2)]
    assert {attempt.result()["state"] for attempt in attempts} == {"staged", "verified"}
    assert stage_release(repository, revision, target)["state"] == "verified"


def test_canary_imports_staged_source_and_returns_terminal_readback(source, tmp_path, capsys):
    repository, _ = source
    shutil.copytree(
        Path(__file__).resolve().parents[1] / "src" / "urtlog", repository / "src" / "urtlog",
        dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__"),
    )
    revision = _commit(repository)
    _git(repository, "update-ref", "refs/remotes/origin/main", revision)
    target = tmp_path / "release"
    args = ["--repository", str(repository), "--revision", revision, "--destination", str(target), "--smoke"]

    assert main(args) == 0
    staged = json.loads(capsys.readouterr().out)
    assert staged["state"] == "staged"
    assert staged["smoke"] == {
        "revision": revision, "version": "0.4.0", "health": 200, "event_id": staged["smoke"]["event_id"],
    }
    assert staged["smoke"]["event_id"].endswith("-done")
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["state"] == "verified"
    assert not list(tmp_path.glob(".urtlog-smoke-*"))


def test_canary_fails_if_staged_package_cannot_start(source, tmp_path, capsys):
    repository, revision = source
    target = tmp_path / "release"

    with pytest.raises(SystemExit) as exc:
        main(["--repository", str(repository), "--revision", revision, "--destination", str(target), "--smoke"])

    assert exc.value.code == 1
    assert capsys.readouterr().out == ""
    assert not list(tmp_path.glob(".urtlog-smoke-*"))
