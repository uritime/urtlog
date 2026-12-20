"""Tests for optional ApiFit CLI preview profile and offline wheel contract."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from urtlog import apifit_ask

REPO_ROOT = Path(__file__).resolve().parents[1]
EXPECTED_ENDPOINTS = {
    "urtlog.version",
    "urtlog.verify_chain",
    "urtlog.brief",
    "urtlog.query",
}
FORBIDDEN_COMMANDS = (
    "append-dsl",
    "ingest",
    "vault-put",
    "run-due",
    "serve-rest",
    "serve-mcp",
    "decide-d1",
    "chain-anchor-orphans",
    "--apply",
)


def test_registry_exposes_only_read_only_cli_endpoints() -> None:
    doc = apifit_ask.registry()
    assert doc["schema"] == "wellmanifest.api-registry/v1"
    endpoints = doc["endpoints"]
    assert {ep["id"] for ep in endpoints} == EXPECTED_ENDPOINTS
    for ep in endpoints:
        assert ep["service"] == "urtlog"
        assert ep["protocol"] == "cli"
        assert ep["readOnly"] is True
        assert ep["effects"] == ["read"]
        assert ep["requiresConfirmation"] is False
        assert ep["cli"]["binary"] == "urtlog"
        template = ep["cli"]["commandTemplate"]
        for forbidden in FORBIDDEN_COMMANDS:
            assert forbidden not in template


def test_apifit_requirements_pins_private_wheel_offline() -> None:
    req = (REPO_ROOT / "tests" / "apifit" / "requirements.txt").read_text(encoding="utf-8")
    lines = [line.strip() for line in req.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    assert "--no-index" in lines
    assert "apifit==0.4.1" in lines


def test_missing_apifit_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def _missing(_name: str):
        raise ModuleNotFoundError("No module named 'apifit.ask'", name="apifit.ask")

    monkeypatch.setattr(apifit_ask, "import_module", _missing)
    with pytest.raises(ValueError, match="tests/apifit/requirements\\.txt"):
        apifit_ask.preview("show urtlog version")
    assert apifit_ask.main(["show urtlog version"]) == 2
    assert "tests/apifit/requirements.txt" in capsys.readouterr().err


@pytest.mark.parametrize(
    "fake_result",
    [
        {"schema": "apifit/ask/v1", "operation": "urtlog.version", "argv": ["urtlog", "--version"], "executed": True},
        {"schema": "apifit/ask/v2", "operation": "urtlog.version", "argv": ["urtlog", "--version"], "executed": False},
        {"schema": "apifit/ask/v1", "operation": "urtlog.ingest", "argv": ["urtlog", "ingest"], "executed": False},
        {
            "schema": "apifit/ask/v1",
            "operation": "urtlog.verify_chain",
            "argv": ["urtlog", "--state", "../secret", "verify-chain"],
            "executed": False,
        },
        {
            "schema": "apifit/ask/v1",
            "operation": "urtlog.verify_chain",
            "argv": ["urtlog", "--state", "state/dev", "chain-anchor-orphans", "--apply"],
            "executed": False,
        },
        {
            "schema": "apifit/ask/v1",
            "operation": "urtlog.brief",
            "argv": ["urtlog", "--state", "state/dev", "brief", "--repo", "invalid_repo_slug"],
            "executed": False,
        },
        {
            "schema": "apifit/ask/v1",
            "operation": "urtlog.query",
            "argv": ["urtlog", "--state", "state/dev", "query", "--source", "reflex", "--limit", "0"],
            "executed": False,
        },
        {
            "schema": "apifit/ask/v1",
            "operation": "urtlog.query",
            "argv": ["urtlog", "--state", "state/dev", "query", "--source", "reflex", "--limit", "9999"],
            "executed": False,
        },
        {"schema": "apifit/ask/v1", "operation": "urtlog.version", "argv": ["rm", "-rf", "/"], "executed": False},
    ],
)
def test_preview_rejects_tampered_results(monkeypatch: pytest.MonkeyPatch, fake_result: dict) -> None:
    monkeypatch.setattr(apifit_ask, "_load_apifit_ask", lambda: SimpleNamespace(ask=lambda prompt, reg: fake_result))
    with pytest.raises(ValueError, match="Invalid ApiFit query preview"):
        apifit_ask.preview("show urtlog version")


def test_live_apifit_preview_round_trip(capsys: pytest.CaptureFixture[str]) -> None:
    pytest.importorskip("apifit.ask")
    from apifit.mapping import Incompatible

    cases = [
        ("show urtlog version", "urtlog.version", ["urtlog", "--version"]),
        ("pokaż wersję urtlog", "urtlog.version", ["urtlog", "--version"]),
        ("verify urtlog chain in state/dev", "urtlog.verify_chain", ["urtlog", "--state", "state/dev", "verify-chain"]),
        ("zweryfikuj łańcuch urtlog w state/dev", "urtlog.verify_chain", ["urtlog", "--state", "state/dev", "verify-chain"]),
        (
            "show urtlog brief in state/dev for uritime/urtlog",
            "urtlog.brief",
            ["urtlog", "--state", "state/dev", "brief", "--repo", "uritime/urtlog"],
        ),
        (
            "pokaż skrót urtlog w state/dev dla uritime/urtlog",
            "urtlog.brief",
            ["urtlog", "--state", "state/dev", "brief", "--repo", "uritime/urtlog"],
        ),
        (
            "query urtlog in state/dev source reflex limit 20",
            "urtlog.query",
            ["urtlog", "--state", "state/dev", "query", "--source", "reflex", "--limit", "20"],
        ),
        (
            "odpytaj urtlog w state/dev źródło reflex limit 20",
            "urtlog.query",
            ["urtlog", "--state", "state/dev", "query", "--source", "reflex", "--limit", "20"],
        ),
    ]
    for prompt, expected_op, expected_argv in cases:
        out = apifit_ask.preview(prompt)
        assert out == {
            "schema": "urtlog.ask/v1",
            "operation": expected_op,
            "argv": expected_argv,
            "executed": False,
        }

    with pytest.raises(Incompatible):
        apifit_ask.preview("append-dsl something")

    assert apifit_ask.main(["show urtlog version"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["operation"] == "urtlog.version"
    assert payload["executed"] is False
