"""Guard the suite against markers that need a plugin the CI runner does not load.

The deployed verification command for this repository runs pytest as

    python -I -B -c "import sys; sys.path.insert(0,'src'); import pytest; raise SystemExit(pytest.main(sys.argv[1:]))"
    ... --rootdir . -c pyproject.toml -o addopts= -q -p no:cacheprovider tests

with `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`. A test that depends on a third-party marker
therefore fails **only** in CI, which is how two asyncio tests stayed red for days while
passing on any developer host that had the plugin installed. These checks keep that class of
regression out of the suite without requiring the plugin in CI.
"""
from __future__ import annotations

from pathlib import Path
import re

TESTS_DIR = Path(__file__).resolve().parent

# Markers provided by pytest itself; anything else implies an installed plugin.
BUILTIN_MARKERS = frozenset({"parametrize", "skip", "skipif", "xfail", "usefixtures", "filterwarnings"})
MARKER = re.compile(r"pytest\.mark\.([A-Za-z_][A-Za-z0-9_]*)")
ASYNC_TEST = re.compile(r"^\s*async\s+def\s+test_", re.MULTILINE)


def _test_sources() -> list[Path]:
    return sorted(p for p in TESTS_DIR.glob("*.py") if p.name != Path(__file__).name)


def test_only_builtin_pytest_markers_are_used() -> None:
    offenders: dict[str, set[str]] = {}
    for path in _test_sources():
        for name in MARKER.findall(path.read_text(encoding="utf-8")):
            if name not in BUILTIN_MARKERS:
                offenders.setdefault(path.name, set()).add(name)

    assert offenders == {}, (
        "non-builtin pytest markers need a plugin that the verification runner does not "
        f"autoload: {offenders}"
    )


def test_no_async_test_functions_without_an_asyncio_plugin() -> None:
    offenders = [path.name for path in _test_sources() if ASYNC_TEST.search(path.read_text(encoding="utf-8"))]

    assert offenders == [], (
        "async test functions need pytest-asyncio, which this project does not declare; "
        f"drive the coroutine with asyncio.run instead: {offenders}"
    )
