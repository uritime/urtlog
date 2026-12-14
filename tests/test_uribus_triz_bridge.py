"""Tests for proc://uribus/triz/bridge teacher calibration sample recording."""
from __future__ import annotations

import json
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from tests.support import access_context
from urtlog import ServicePermissionEngine, UnifiedRegistry, UrtLogStore, UrtServiceFacade, UrnVault
from urtlog.uribus_ticket_preprocess import TRIZ_BRIDGE


def _facade(tmp_path: Path, store: UrtLogStore, reg: UnifiedRegistry) -> UrtServiceFacade:
    return UrtServiceFacade(
        store,
        UrnVault(tmp_path / "vault"),
        reg,
        permission_engine=ServicePermissionEngine([], store=store),
    )


def test_triz_bridge_records_deepseek_teacher_calibration_sample(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope_uri = "scope://github/acme/triz-teacher"
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = access_context()

        def _fake_deepseek(origin: str, path: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
            return {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {"selected_option": "10", "rationale": "Pre-normalize before dispatch."}
                            )
                        }
                    }
                ]
            }

        monkeypatch.setattr("urtlog.decision._post_loopback_json", _fake_deepseek)

        res = facade.uribus_call(
            ctx,
            {
                "uri": TRIZ_BRIDGE,
                "arguments": {
                    "code": "QUALIFICATION_DRIFT",
                    "scope_uri": scope_uri,
                    "probabilities": {"10": 0.82, "24": 0.72},
                    "escalate_to_llm": True,
                },
            },
        )["result"]
        assert res["conformal"]["escalate"] is True
        assert res["llm_escalation"]["status"] == "escalated"
        assert res["calibration_sample"] is not None
        assert res["calibration_sample"]["source"] == "deepseek_teacher"
        assert res["calibration_sample"]["resolved_option"] == "10"

        row = store.conn.execute(
            "SELECT source, resolved_option, escalated FROM conformal_calibration_samples WHERE scope_uri = ?",
            (scope_uri,),
        ).fetchone()
        assert row is not None
        assert tuple(row) == ("deepseek_teacher", "10", 1)


def test_triz_bridge_respects_teacher_opt_out_and_explicit_outcome(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope_uri = "scope://github/acme/triz-outcome"
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = access_context()

        def _fake_deepseek(origin: str, path: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
            return {
                "choices": [
                    {"message": {"content": json.dumps({"selected_option": "24", "rationale": "Use intermediary."})}}
                ]
            }

        monkeypatch.setattr("urtlog.decision._post_loopback_json", _fake_deepseek)

        opted_out = facade.uribus_call(
            ctx,
            {
                "uri": TRIZ_BRIDGE,
                "arguments": {
                    "code": "SCHEMA_DRIFT",
                    "scope_uri": scope_uri,
                    "probabilities": {"24": 0.80, "1": 0.74},
                    "escalate_to_llm": True,
                    "auto_record_teacher_sample": False,
                },
            },
        )["result"]
        assert opted_out["llm_escalation"]["status"] == "escalated"
        assert opted_out["calibration_sample"] is None

        explicit = facade.uribus_call(
            ctx,
            {
                "uri": TRIZ_BRIDGE,
                "arguments": {
                    "code": "SCHEMA_DRIFT",
                    "scope_uri": scope_uri,
                    "probabilities": {"24": 0.90, "1": 0.10},
                    "record_calibration_outcome": {"resolved_option": "24"},
                },
            },
        )["result"]
        assert explicit["calibration_sample"] is not None
        assert explicit["calibration_sample"]["source"] == "decision_cascade"
        assert explicit["calibration_sample"]["resolved_option"] == "24"
