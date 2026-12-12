"""Stage a source release from an exact URTLog commit and verify its contents."""

from __future__ import annotations

import argparse
import errno
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory


PACKAGE_FILES = ("pyproject.toml", "VERSION", "README.md", "LICENSE")
SOURCE_PATHS = ("src/urtlog", *PACKAGE_FILES)
RECEIPT = "release.json"


def _git(repository: Path, *args: str) -> bytes:
    return subprocess.check_output(["git", "-C", str(repository), *args])


def _source_files(repository: Path, revision: str) -> dict[str, tuple[bytes, int]]:
    if not re.fullmatch(r"[0-9a-f]{40}", revision) or _git(repository, "cat-file", "-t", revision).strip() != b"commit":
        raise ValueError("Expected a full commit SHA")
    _git(repository, "merge-base", "--is-ancestor", revision, "refs/remotes/origin/main")
    tree = _git(repository, "ls-tree", "-rz", "--full-tree", revision, "--", *SOURCE_PATHS)
    expected = {}
    for row in tree.split(b"\0")[:-1]:
        info, raw_name = row.split(b"\t", 1)
        mode, kind, blob = info.split()
        name = raw_name.decode("utf-8")
        path = PurePosixPath(name)
        if (kind != b"blob" or mode not in (b"100644", b"100755") or path.is_absolute()
                or ".." in path.parts or str(path) != name):
            raise ValueError(f"Unsupported source tree entry {name!r}")
        expected[name] = (blob, int(mode[-3:], 8))
    if not {"src/urtlog/cli.py", *PACKAGE_FILES} <= expected.keys():
        raise ValueError("URTLog source tree is incomplete")

    files = {}
    archive = _git(repository, "archive", "--format=tar", revision, "--", *SOURCE_PATHS)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as source:
        for member in source:
            if member.isdir():
                continue
            name = member.name
            if not member.isfile() or name not in expected or name in files:
                raise ValueError(f"Unexpected archive entry {name!r}")
            with source.extractfile(member) as stream:
                content = stream.read()
            blob, mode = expected[name]
            header = f"blob {len(content)}\0".encode("ascii")
            if hashlib.sha1(header + content, usedforsecurity=False).hexdigest().encode("ascii") != blob:
                raise ValueError(f"Archive content differs from Git for {name!r}")
            files[name] = (content, mode)
    if files.keys() != expected.keys():
        raise ValueError("Archive is missing files from the Git source tree")
    return files


def _verify(directory: Path, files: dict[str, tuple[bytes, int]]) -> None:
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Release destination must be a real directory")
    directories = {str(parent) for name in files for parent in PurePosixPath(name).parents} - {"."}
    found = set()
    for path in directory.rglob("*"):
        name = path.relative_to(directory).as_posix()
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode) and name in directories:
            continue
        if not stat.S_ISREG(mode) or name not in files:
            raise ValueError(f"Unexpected release path {name!r}")
        content, expected_mode = files[name]
        if stat.S_IMODE(mode) != expected_mode or path.read_bytes() != content:
            raise ValueError(f"Release file differs from Git or its receipt {name!r}")
        found.add(name)
    if found != files.keys():
        raise ValueError("Release is missing expected files")


def _release_contents(repository: Path, revision: str) -> tuple[dict, dict[str, tuple[bytes, int]]]:
    files = _source_files(repository, revision)
    receipt = {
        "schema": "uritime.urtlog.source-release/v1",
        "revision": revision,
        "files": {name: hashlib.sha256(content).hexdigest() for name, (content, _) in files.items()},
    }
    files[RECEIPT] = ((json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode(), 0o644)
    return receipt, files


def verify_release(repository: Path, revision: str, directory: Path) -> str:
    """Verify an existing release against Git and return its manifest digest without writing."""
    _, files = _release_contents(repository, revision)
    _verify(directory, files)
    return "sha256:" + hashlib.sha256(files[RECEIPT][0]).hexdigest()


def stage_release(repository: Path, revision: str, destination: Path) -> dict:
    """Publish a complete staging directory or verify the existing identical release."""
    receipt, files = _release_contents(repository, revision)
    if destination.exists() or destination.is_symlink():
        _verify(destination, files)
        return {**receipt, "state": "verified"}

    with TemporaryDirectory(prefix=".urtlog-release-", dir=destination.parent) as staging:
        candidate = Path(staging) / "release"
        for name, (content, mode) in files.items():
            path = candidate / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            path.chmod(mode)
        _verify(candidate, files)
        try:
            candidate.rename(destination)
        except OSError as exc:
            if exc.errno not in (errno.EEXIST, errno.ENOTEMPTY):
                raise
            _verify(destination, files)
            return {**receipt, "state": "verified"}
    return {**receipt, "state": "staged"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True, type=Path)
    parser.add_argument("--revision", required=True, help="Commit SHA reachable from origin/main")
    parser.add_argument("--destination", required=True, type=Path)
    parser.add_argument("--smoke", action="store_true", help="Verify an isolated SDK write and REST readback from staged source")
    args = parser.parse_args(argv)
    try:
        receipt = stage_release(args.repository, args.revision, args.destination)
        if args.smoke:
            probe = Path(__file__).resolve().with_name("release_smoke.py")
            with TemporaryDirectory(prefix=".urtlog-smoke-", dir=args.destination.parent) as state:
                proof = subprocess.check_output(
                    [sys.executable, "-I", "-B", str(probe), str(args.destination.resolve()), args.revision, state],
                    env={}, text=True, timeout=30,
                )
            receipt["smoke"] = json.loads(proof)
    except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as exc:
        parser.exit(1, f"Release verification failed: {exc}\n")
    print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
