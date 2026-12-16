"""Tests for conformal set-size calibration and DeepSeek escalation in UriBus drift triage."""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from tests.support import access_context
from urtlog import (
    ServicePermissionEngine,
    UnifiedRegistry,
    UrnVault,
    UrtLogStore,
    UrtServiceFacade,
)
from urtlog.uribus_conformal_cascade import (
    build_conformal_set,
    escalate_drift_to_deepseek,
    split_conformal_quantile,
)
from urtlog.uribus_ticket_preprocess import advise_drift_with_d1


def _facade(tmp_path: Path, store: UrtLogStore, reg: UnifiedRegistry) -> UrtServiceFacade:
    return UrtServiceFacade(
        store,
        UrnVault(tmp_path / "vault"),
        reg,
        permission_engine=ServicePermissionEngine([], store=store),
    )


def _d1_reply(drift_action: dict[str, float]) -> dict[str, Any]:
    return {
        "model": "d1:2b",
        "probabilities": {
            "drift_action": drift_action,
            "confidence_tier": {"1": 0.02, "2": 0.03, "3": 0.15, "4": 0.65, "5": 0.15},
        },
    }


def test_split_conformal_quantile_baseline_and_finite_sample() -> None:
    assert split_conformal_quantile(None) == 0.35
    assert split_conformal_quantile([]) == 0.35
    scores = [0.1, 0.2, 0.3, 0.4]
    # n=4: ceil(5 * 0.8) = 4 -> 4th smallest score
    assert split_conformal_quantile(scores, alpha=0.2) == 0.4
    # n=4: ceil(5 * 0.9) = 5 > n -> saturates at 1.0
    assert split_conformal_quantile(scores, alpha=0.1) == 1.0
    # Clamped to [0, 1] even for out-of-range calibration scores.
    assert split_conformal_quantile([-2.0, 5.0], alpha=0.5) == 1.0


def test_build_conformal_set_singleton_is_confident_accept() -> None:
    probs = {
        "upcast_with_preserved_ext": 0.9,
        "propose_scope_alias_update": 0.06,
        "CLARIFY": 0.04,
    }
    conformal = build_conformal_set(probs, 0.2)
    assert conformal["prediction_set"] == ["upcast_with_preserved_ext"]
    assert conformal["set_size"] == 1
    assert conformal["escalate"] is False
    assert conformal["cascade_route"] == "d1_singleton"


def test_build_conformal_set_abstention_label_triggers_escalation() -> None:
    probs = {"CLARIFY": 0.9, "upcast_with_preserved_ext": 0.06, "NO_MATCH": 0.04}
    conformal = build_conformal_set(probs, 0.2)
    assert conformal["prediction_set"] == ["CLARIFY"]
    assert conformal["escalate"] is True
    assert conformal["cascade_route"] == "escalate_deepseek_1017"


def test_build_conformal_set_multi_element_is_ambiguous() -> None:
    probs = {
        "upcast_with_preserved_ext": 0.45,
        "propose_scope_alias_update": 0.40,
        "quarantine_and_draft_rule": 0.15,
    }
    conformal = build_conformal_set(probs, 0.6)
    assert conformal["prediction_set"] == ["upcast_with_preserved_ext", "propose_scope_alias_update"]
    assert conformal["set_size"] == 2
    assert conformal["escalate"] is True


def test_singleton_accept_does_not_call_deepseek(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "urtlog.decision._post_loopback_json",
        lambda *_a: _d1_reply(
            {
                "upcast_with_preserved_ext": 0.82,
                "propose_scope_alias_update": 0.08,
                "quarantine_and_draft_rule": 0.03,
                "halt_environment_defect": 0.02,
                "CLARIFY": 0.03,
                "NO_MATCH": 0.02,
            }
        ),
    )
    escalate_calls: list[dict[str, Any]] = []
    monkeypatch.setattr(
        "urtlog.uribus_ticket_preprocess.escalate_drift_to_deepseek",
        lambda **kwargs: escalate_calls.append(kwargs) or {"status": "escalated"},
    )

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        advice = advise_drift_with_d1(
            facade,
            access_context(),
            scope_uri="scope://github/acme/app",
            drift_signals=[{"code": "UNKNOWN_STATE"}],
            context_summary={"anomaly_class": "contract_or_schema_drift", "raw_state": "wut"},
            effective_profile={},
            escalate_to_llm=True,
        )

    assert advice["status"] == "d1_advised"
    assert advice["conformal"]["set_size"] == 1
    assert advice["conformal"]["escalate"] is False
    assert advice["conformal"]["cascade_route"] == "d1_singleton"
    assert "llm_escalation" not in advice
    assert escalate_calls == []


def test_ambiguous_set_escalates_with_narrowed_options(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "urtlog.decision._post_loopback_json",
        lambda *_a: _d1_reply(
            {
                "upcast_with_preserved_ext": 0.45,
                "propose_scope_alias_update": 0.40,
                "quarantine_and_draft_rule": 0.15,
                "halt_environment_defect": 0.0,
                "CLARIFY": 0.0,
                "NO_MATCH": 0.0,
            }
        ),
    )
    escalate_calls: list[dict[str, Any]] = []

    def _fake_escalate(**kwargs: Any) -> dict[str, Any]:
        escalate_calls.append(kwargs)
        return {
            "status": "escalated",
            "model": kwargs.get("model", "deepseek-v4.1-flash-1017"),
            "selected_option": kwargs["candidate_options"][0],
            "rationale": "mocked",
            "max_tokens": 512,
            "advisory_only": True,
            "grants_authority": False,
        }

    monkeypatch.setattr("urtlog.uribus_ticket_preprocess.escalate_drift_to_deepseek", _fake_escalate)

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        advice = advise_drift_with_d1(
            facade,
            access_context(),
            scope_uri="scope://github/acme/app",
            drift_signals=[{"code": "UNMAPPED_FIELDS"}],
            context_summary={"anomaly_class": "contract_or_schema_drift"},
            effective_profile={},
            escalate_to_llm=True,
            calibration_scores=[0.4, 0.6, 0.8],
            alpha=0.5,
        )

    assert advice["conformal"]["set_size"] == 2
    assert advice["conformal"]["escalate"] is True
    assert advice["conformal"]["cascade_route"] == "escalate_deepseek_1017"
    assert len(escalate_calls) == 1
    assert escalate_calls[0]["candidate_options"] == ["upcast_with_preserved_ext", "propose_scope_alias_update"]
    assert advice["llm_escalation"]["advisory_only"] is True
    assert advice["llm_escalation"]["grants_authority"] is False


def test_abstention_prediction_set_escalates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "urtlog.decision._post_loopback_json",
        lambda *_a: _d1_reply(
            {
                "upcast_with_preserved_ext": 0.08,
                "propose_scope_alias_update": 0.05,
                "quarantine_and_draft_rule": 0.03,
                "halt_environment_defect": 0.02,
                "CLARIFY": 0.8,
                "NO_MATCH": 0.02,
            }
        ),
    )
    escalate_calls: list[dict[str, Any]] = []
    monkeypatch.setattr(
        "urtlog.uribus_ticket_preprocess.escalate_drift_to_deepseek",
        lambda **kwargs: escalate_calls.append(kwargs) or {"status": "escalated"},
    )

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        advice = advise_drift_with_d1(
            facade,
            access_context(),
            scope_uri="scope://github/acme/app",
            drift_signals=[{"code": "MISSING_TICKET_ID"}],
            context_summary={"anomaly_class": "contract_or_schema_drift"},
            effective_profile={},
            escalate_to_llm=True,
        )

    assert advice["conformal"]["prediction_set"] == ["CLARIFY"]
    assert advice["conformal"]["escalate"] is True
    assert len(escalate_calls) == 1
    assert escalate_calls[0]["candidate_options"] == ["CLARIFY"]


def test_escalation_payload_forces_max_tokens_and_only_narrow_options() -> None:
    captured: dict[str, Any] = {}

    def _post(origin: str, path: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        captured.update({"origin": origin, "path": path, "payload": payload, "timeout": timeout})
        return {
            "choices": [
                {"message": {"content": '{"selected_option": "propose_scope_alias_update", "rationale": "small drift"}'}}
            ]
        }

    result = escalate_drift_to_deepseek(
        scope_uri="scope://github/acme/app",
        drift_signals=[{"code": "UNMAPPED_FIELDS"}],
        candidate_options=["upcast_with_preserved_ext", "propose_scope_alias_update"],
        max_tokens=64,
        post_json=_post,
    )

    assert captured["path"] == "/v1/chat/completions"
    assert captured["origin"] == "http://127.0.0.1:11437"
    assert captured["payload"]["max_tokens"] >= 512
    user_content = captured["payload"]["messages"][-1]["content"]
    assert "upcast_with_preserved_ext" in user_content
    assert "propose_scope_alias_update" in user_content
    assert "quarantine_and_draft_rule" not in user_content
    assert result["status"] == "escalated"
    assert result["model"] == "deepseek-v4.1-flash-1017"
    assert result["selected_option"] == "propose_scope_alias_update"
    assert result["max_tokens"] >= 512
    assert result["advisory_only"] is True
    assert result["grants_authority"] is False


def test_escalation_timeout_fails_open() -> None:
    def _timeout(*_a: Any) -> dict[str, Any]:
        raise TimeoutError("gateway timed out")

    result = escalate_drift_to_deepseek(
        scope_uri="scope://github/acme/app",
        drift_signals=[{"code": "UNKNOWN_STATE"}],
        candidate_options=["quarantine_and_draft_rule", "propose_scope_alias_update"],
        post_json=_timeout,
    )
    assert result["status"] == "fallback"
    assert result["selected_option"] == "quarantine_and_draft_rule"
    assert result["advisory_only"] is True
    assert result["grants_authority"] is False


def test_escalation_connection_error_fails_open_without_candidates() -> None:
    def _connection(*_a: Any) -> dict[str, Any]:
        raise OSError("connection refused")

    result = escalate_drift_to_deepseek(
        scope_uri="scope://github/acme/app",
        drift_signals=[],
        candidate_options=[],
        post_json=_connection,
    )
    assert result["status"] == "fallback"
    assert result["selected_option"] == "CLARIFY"
    assert result["advisory_only"] is True
    assert result["grants_authority"] is False


@pytest.mark.parametrize(
    "base_url",
    [
        "http://10.0.0.5:11437",
        "https://127.0.0.1:11437",
        "http://user:pass@127.0.0.1:11437",
        "http://127.0.0.1:11437/some/path",
    ],
)
def test_escalation_rejects_non_loopback_origin(base_url: str) -> None:
    with pytest.raises(ValueError):
        escalate_drift_to_deepseek(
            scope_uri="scope://github/acme/app",
            drift_signals=[],
            candidate_options=["CLARIFY"],
            base_url=base_url,
            post_json=lambda *_a: {},
        )


def test_escalation_rejects_secret_bearing_signals() -> None:
    with pytest.raises(ValueError):
        escalate_drift_to_deepseek(
            scope_uri="scope://github/acme/app",
            drift_signals=[{"code": "UNKNOWN_STATE", "api_key": "sk-live-xxx"}],
            candidate_options=["CLARIFY"],
            post_json=lambda *_a: {},
        )


def test_advise_drift_with_d1_uses_single_question_by_default_and_derives_fit_score(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen_questions: list[list[str]] = []

    def _post(_origin: str, _path: str, payload: dict[str, Any], _timeout: float) -> dict[str, Any]:
        qids = [str(q["id"]) for q in (payload.get("questions") or ())]
        seen_questions.append(qids)
        probs: dict[str, dict[str, float]] = {
            "drift_action": {
                "upcast_with_preserved_ext": 0.90,
                "propose_scope_alias_update": 0.04,
                "quarantine_and_draft_rule": 0.02,
                "halt_environment_defect": 0.01,
                "CLARIFY": 0.02,
                "NO_MATCH": 0.01,
            }
        }
        if "confidence_tier" in qids:
            probs["confidence_tier"] = {"1": 0.02, "2": 0.03, "3": 0.15, "4": 0.65, "5": 0.15}
        return {"model": "d1:2b", "probabilities": probs}

    monkeypatch.setattr("urtlog.decision._post_loopback_json", _post)
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = access_context()
        fast = advise_drift_with_d1(
            facade,
            ctx,
            scope_uri="scope://github/acme/app",
            drift_signals=[{"code": "UNMAPPED_FIELDS"}],
            context_summary={"anomaly_class": "contract_or_schema_drift"},
            effective_profile={},
        )
        two_q = advise_drift_with_d1(
            facade,
            ctx,
            scope_uri="scope://github/acme/app",
            drift_signals=[{"code": "UNMAPPED_FIELDS"}],
            context_summary={"anomaly_class": "contract_or_schema_drift"},
            effective_profile={},
            include_confidence_tier=True,
        )

    assert seen_questions == [["drift_action"], ["drift_action", "confidence_tier"]]
    assert fast["selected_option"] == "upcast_with_preserved_ext"
    assert fast["fit_score"] == "5"
    assert two_q["selected_option"] == "upcast_with_preserved_ext"


def test_preprocess_ticket_auto_records_deepseek_teacher_sample_and_honors_opt_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "urtlog.decision._post_loopback_json",
        lambda *_a: _d1_reply(
            {
                "upcast_with_preserved_ext": 0.45,
                "propose_scope_alias_update": 0.40,
                "quarantine_and_draft_rule": 0.15,
                "halt_environment_defect": 0.0,
                "CLARIFY": 0.0,
                "NO_MATCH": 0.0,
            }
        ),
    )
    monkeypatch.setattr(
        "urtlog.uribus_ticket_preprocess.escalate_drift_to_deepseek",
        lambda **_kw: {"status": "escalated", "selected_option": "propose_scope_alias_update"},
    )
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = access_context()
        scope_uri = "scope://github/acme/pre-cal"

        opted_out = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/ticket/preprocess",
                "arguments": {
                    "scope_uri": scope_uri,
                    "ticket": {"issue_id": "CAL-1", "lane_state": "weird_state"},
                    "consult_d1": True,
                    "escalate_to_llm": True,
                    "auto_record_teacher_sample": False,
                },
            },
        )["result"]
        assert opted_out["d1_advice"]["llm_escalation"]["status"] == "escalated"
        assert "calibration_sample" not in opted_out["d1_advice"]

        recorded = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/ticket/preprocess",
                "arguments": {
                    "scope_uri": scope_uri,
                    "ticket": {"issue_id": "CAL-2", "lane_state": "weird_state"},
                    "consult_d1": True,
                    "escalate_to_llm": True,
                },
            },
        )["result"]
        sample = recorded["d1_advice"]["calibration_sample"]
        assert sample["source"] == "deepseek_teacher"
        assert sample["resolved_option"] == "propose_scope_alias_update"
        cnt = store.conn.execute(
            "SELECT COUNT(*) FROM conformal_calibration_samples WHERE scope_uri = ?",
            (scope_uri,),
        ).fetchone()[0]
        assert cnt == 1
