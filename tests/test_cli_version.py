"""Tests for `urtlog --version` CLI introspection (PYTHON-DIST-002)."""

from __future__ import annotations

import pytest

from urtlog.cli import main


def test_cli_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert captured.out.startswith("urtlog ")
    assert len(captured.out.strip().split()) == 2
