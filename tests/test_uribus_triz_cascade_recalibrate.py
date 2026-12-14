"""Tests for proc://uribus/triz/bridge, proc://uribus/decision/cascade, and closed-loop conformal recalibration."""
from __future__ import annotations

import json
import time
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from tests.support import access_context
from urtlog import OperationUri, ServicePermissionEngine, UnifiedRegistry, UrtEventRecord, UrtLogStore, UrtServiceFacade, UrtTime, UrnVault
from urtlog.uribus_scope_standards import (
    CONFORMAL_RECALIBRATION_SCHEMA,
    resolve_conformal_calibration,
    resolve_effective_scope_standards,
)
from urtlog.uribus_ticket_preprocess import (
    AUDIT_FLUCTUATIONS,
    CONFORMAL_RECALIBRATE,
    DECISION_CASCADE,
    SCOPE_PREPROCESS_URIBUS_HANDLERS,
    TRIZ_BRIDGE,
)
from urtlog.uribus_triz_bridge import DECISION_CASCADE_SCHEMA, TRIZ_BRIDGE_SCHEMA


def _facade(tmp_path: Path, store: UrtLogStore, reg: UnifiedRegistry) -> UrtServiceFacade:
    return UrtServiceFacade(
        store,
        UrnVault(tmp_path / "vault"),
        reg,
        permission_engine=ServicePermissionEngine([], store=store),
    )


def test_triz_bridge_known_fallback_conformal_and_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = access_context()
        assert {TRIZ_BRIDGE, DECISION_CASCADE, CONFORMAL_RECALIBRATE} <= set(SCOPE_PREPROCESS_URIBUS_HANDLERS)
        assert {TRIZ_BRIDGE, DECISION_CASCADE, CONFORMAL_RECALIBRATE} <= set(facade.uribus_status(ctx)["handlers"])

        res = facade.uribus_call(
            ctx,
            {
                "uri": TRIZ_BRIDGE,
                "arguments": {"code": "QUALIFICATION_DRIFT", "scope_uri": "scope://github/acme/new-repo"},
            },
        )
        assert res["ok"] is True
        body = res["result"]
        assert body["schema"] == TRIZ_BRIDGE_SCHEMA
        assert body["recommended_paradigm"] == "concept_twin_triz"
        assert [p["id"] for p in body["principles"]] == [10, 24, 15]
        assert body["authority"] == "ADVISORY"
        assert body["advisory_only"] is True
        assert body["grants_authority"] is False

        # Unknown signal safely falls back without failing
        fallback = facade.uribus_call(
            ctx,
            {
                "uri": TRIZ_BRIDGE,
                "arguments": {"code": "CUSTOM_UNSEEN_SIGNAL"},
            },
        )["result"]
        assert len(fallback["principles"]) >= 1
        assert fallback["grants_authority"] is False

        # Ambiguous conformal set with escalate_to_llm=True calls loopback DeepSeek (>=512 tokens)
        deepseek_payloads: list[dict[str, Any]] = []

        def _fake_deepseek(origin: str, path: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
            deepseek_payloads.append(payload)
            return {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps({"selected_option": "24", "rationale": "Route via intermediary."})
                        }
                    }
                ]
            }

        monkeypatch.setattr("urtlog.decision._post_loopback_json", _fake_deepseek)
        escalated = facade.uribus_call(
            ctx,
            {
                "uri": TRIZ_BRIDGE,
                "arguments": {
                    "code": "SCHEMA_DRIFT",
                    "probabilities": {"24": 0.66, "1": 0.66, "10": 0.1},
                    "escalate_to_llm": True,
                },
            },
        )["result"]
        assert escalated["conformal"]["escalate"] is True
        assert escalated["llm_escalation"]["status"] == "escalated"
        assert escalated["llm_escalation"]["selected_option"] == "24"
        assert deepseek_payloads and deepseek_payloads[0]["max_tokens"] >= 512

        # Fail-closed rejections: blank code and secret field names
        assert facade.uribus_call(ctx, {"uri": TRIZ_BRIDGE, "arguments": {"code": "  "}})["ok"] is False
        assert facade.uribus_call(
            ctx,
            {"uri": TRIZ_BRIDGE, "arguments": {"code": "SCHEMA_DRIFT", "api_key": "ext_key"}},
        )["ok"] is False


def test_decision_cascade_singleton_escalation_and_sample_recording(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = access_context()
        deepseek_calls: list[dict[str, Any]] = []

        def _fake_deepseek(origin: str, path: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
            deepseek_calls.append(payload)
            return {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {"selected_option": "propose_scope_alias_update", "rationale": "Alias foreign state."}
                            )
                        }
                    }
                ]
            }

        monkeypatch.setattr("urtlog.decision._post_loopback_json", _fake_deepseek)

        # Singleton high-confidence D1 prediction accepts locally without invoking DeepSeek
        singleton = facade.uribus_call(
            ctx,
            {
                "uri": DECISION_CASCADE,
                "arguments": {
                    "scope_uri": "scope://github/acme/repo/ws-1",
                    "probabilities": {"upcast_with_preserved_ext": 0.92, "CLARIFY": 0.08},
                    "record_calibration_outcome": {"resolved_option": "upcast_with_preserved_ext"},
                },
            },
        )["result"]
        assert singleton["schema"] == DECISION_CASCADE_SCHEMA
        assert singleton["conformal"]["cascade_route"] == "d1_singleton"
        assert singleton["conformal"]["escalate"] is False
        assert singleton["llm_escalation"] is None
        assert len(deepseek_calls) == 0
        assert singleton["recorded_sample"]["nonconformity"] == pytest.approx(0.08)
        assert singleton["authority"] == "ADVISORY"
        assert singleton["grants_authority"] is False

        # Ambiguous distribution escalates to DeepSeek with bounded max_tokens >= 512
        ambiguous = facade.uribus_call(
            ctx,
            {
                "uri": DECISION_CASCADE,
                "arguments": {
                    "scope_uri": "scope://github/acme/repo/ws-1",
                    "drift_signals": [{"code": "UNKNOWN_STATE"}],
                    "probabilities": {"propose_scope_alias_update": 0.67, "quarantine_and_draft_rule": 0.66},
                },
            },
        )["result"]
        assert ambiguous["conformal"]["escalate"] is True
        assert ambiguous["conformal"]["cascade_route"] == "escalate_deepseek_1017"
        assert ambiguous["llm_escalation"]["status"] == "escalated"
        assert ambiguous["llm_escalation"]["selected_option"] == "propose_scope_alias_update"
        assert ambiguous["recorded_sample"] is not None
        assert ambiguous["recorded_sample"]["source"] == "deepseek_teacher"
        assert ambiguous["recorded_sample"]["nonconformity"] == pytest.approx(0.33)
        assert len(deepseek_calls) == 1
        assert deepseek_calls[0]["max_tokens"] >= 512

        # Validation fail-closed: invalid alpha and secret payload
        assert (
            facade.uribus_call(ctx, {"uri": DECISION_CASCADE, "arguments": {"alpha": 1.0, "probabilities": {"a": 0.9}}})[
                "ok"
            ]
            is False
        )
        assert (
            facade.uribus_call(ctx, {"uri": DECISION_CASCADE, "arguments": {"api_key": "ext_key"}})["ok"] is False
        )


def test_closed_loop_conformal_recalibration_sqlite_org_inheritance_and_replay_reduction(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = access_context()
        org_scope = "scope://github/acme"
        ws_scope = "scope://github/acme/new-repo/ws-recal"

        # Persist 32 tight nonconformity samples into org SQLite calibration store; org stays pending_ratification
        org_samples = [0.05 + (i % 6) * 0.02 for i in range(32)]
        recal_org = facade.uribus_call(
            ctx,
            {
                "uri": CONFORMAL_RECALIBRATE,
                "arguments": {
                    "scope_uri": org_scope,
                    "samples": org_samples,
                    "apply": True,
                },
            },
        )["result"]
        assert recal_org["schema"] == CONFORMAL_RECALIBRATION_SCHEMA
        assert recal_org["status"] == "pending_ratification"
        assert recal_org["proposal"]["status"] == "pending_ratification"
        assert recal_org["ingested_samples"] == 32
        assert recal_org["calibration"]["cold_start"] is False
        assert recal_org["calibrated_q_hat"] <= 0.16

        # Workspace automatically inherits org calibration from SQLite without explicit calibration_scores_by_scope
        ws_cal = resolve_conformal_calibration(store.conn, ws_scope)
        assert ws_cal["cold_start"] is False
        assert ws_cal["inherited_from_org"] is True
        assert ws_cal["source_scope_uri"] == org_scope
        assert ws_cal["sample_count"] == 32

        # Replay cases: baseline q_hat=0.35 includes runner-up (p=0.72 -> 1-p=0.28 <= 0.35 -> set_size=2 -> escalate),
        # while calibrated q_hat<=0.16 keeps top option (p=0.88 -> 1-p=0.12 <= q_hat -> singleton -> >=30% reduction)
        replay = [{"upcast_with_preserved_ext": 0.88, "CLARIFY": 0.72} for _ in range(10)]
        recal_ws = facade.uribus_call(
            ctx,
            {
                "uri": CONFORMAL_RECALIBRATE,
                "arguments": {
                    "scope_uri": ws_scope,
                    "replay_probabilities": replay,
                    "apply": True,
                },
            },
        )["result"]
        assert recal_ws["status"] == "recalibrated_applied"
        assert recal_ws["applied_sha256"]
        assert recal_ws["replay_summary"]["baseline_escalations"] == 10
        assert recal_ws["replay_summary"]["calibrated_escalations"] == 0
        assert recal_ws["replay_summary"]["escalation_reduction_ratio"] >= 0.30
        assert recal_ws["grants_authority"] is False

        eff_ws = resolve_effective_scope_standards(store.conn, ws_scope)
        assert eff_ws["conformal_policy"]["cold_start_q_hat"] == recal_ws["calibrated_q_hat"]


def test_teacher_escalation_distillation_exits_cold_start_and_respects_opt_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = access_context()
        ws_scope = "scope://github/acme/new-repo/ws-distill"

        def _fake_deepseek(origin: str, path: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
            return {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {"selected_option": "upcast_with_preserved_ext", "rationale": "Lossless upcast."}
                            )
                        }
                    }
                ]
            }

        monkeypatch.setattr("urtlog.decision._post_loopback_json", _fake_deepseek)

        opted_out = facade.uribus_call(
            ctx,
            {
                "uri": DECISION_CASCADE,
                "arguments": {
                    "scope_uri": ws_scope,
                    "auto_record_teacher_sample": False,
                    "probabilities": {"upcast_with_preserved_ext": 0.84, "CLARIFY": 0.72},
                },
            },
        )["result"]
        assert opted_out["llm_escalation"]["status"] == "escalated"
        assert opted_out["recorded_sample"] is None

        # 30 teacher-resolved escalations automatically exit cold start without manual samples
        for idx in range(30):
            p_win = 0.82 + (idx % 5) * 0.02
            res = facade.uribus_call(
                ctx,
                {
                    "uri": DECISION_CASCADE,
                    "arguments": {
                        "scope_uri": ws_scope,
                        "probabilities": {"upcast_with_preserved_ext": p_win, "CLARIFY": 0.72},
                    },
                },
            )["result"]
            assert res["recorded_sample"]["source"] == "deepseek_teacher"
            assert res["recorded_sample"]["resolved_option"] == "upcast_with_preserved_ext"

        recal = facade.uribus_call(
            ctx,
            {"uri": CONFORMAL_RECALIBRATE, "arguments": {"scope_uri": ws_scope, "apply": True}},
        )["result"]
        assert recal["status"] == "recalibrated_applied"
        assert recal["calibration"]["cold_start"] is False
        assert recal["calibration"]["sample_count"] == 30
        assert recal["grants_authority"] is False


def test_per_uri_failure_cluster_concentration_and_triz_bridge(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = access_context()
        now_us = int(time.time() * 1_000_000)

        # 520 events in 60m: 185 approval/register (35.58%, < 50% storm_share_alert),
        # 26 failing evaluate-operation (cluster >= 25), and 309 healthy worker events -> diluted error rate ~5.0%
        for i in range(185):
            store.append(
                UrtEventRecord(
                    event_id=f"conc-{i}",
                    kind="log",
                    source="heyasa",
                    urt=UrtTime(at_us=now_us - (i % 50 + 1) * 60 * 1_000_000),
                    uri=OperationUri.parse("proc://uribus/delegation/approval/register"),
                    status="succeeded",
                    actor="heyasa-orchestrator",
                    summary="ok",
                )
            )
        for i in range(26):
            store.append(
                UrtEventRecord(
                    event_id=f"fail-cluster-{i}",
                    kind="log",
                    source="reflex",
                    urt=UrtTime(at_us=now_us - (i % 40 + 1) * 60 * 1_000_000),
                    uri=OperationUri.parse("proc://uritime/urtlog/evaluate-operation"),
                    status="failed",
                    actor="service:reflex",
                    summary="failed score=0 next=retry",
                )
            )
        for i in range(309):
            store.append(
                UrtEventRecord(
                    event_id=f"healthy-{i}",
                    kind="log",
                    source="shs",
                    urt=UrtTime(at_us=now_us - (i % 55 + 1) * 60 * 1_000_000),
                    uri=OperationUri.parse(f"proc://shs/worker/heartbeat-{i % 3}"),
                    status="succeeded",
                    actor="shs",
                    summary="ok",
                )
            )
        # Also inject older 24h failures on the same URI so long_count > short_count
        for i in range(10):
            store.append(
                UrtEventRecord(
                    event_id=f"old-fail-{i}",
                    kind="log",
                    source="reflex",
                    urt=UrtTime(at_us=now_us - (4 + i) * 3600 * 1_000_000),
                    uri=OperationUri.parse("proc://uritime/urtlog/evaluate-operation"),
                    status="failed",
                    actor="service:reflex",
                    summary="failed score=0 next=retry",
                )
            )

        audit = facade.uribus_call(
            ctx,
            {"uri": AUDIT_FLUCTUATIONS, "arguments": {"scope_uri": "default", "now_us": now_us, "consult_d1": False}},
        )["result"]
        by_code = {a["code"]: a for a in audit["anomalies"]}
        assert "TRAFFIC_STORM_SURGE" not in by_code
        assert "ERROR_RATE_SPIKE" not in by_code
        assert "PERSISTENT_URI_FAILURE_CLUSTER" in by_code
        assert by_code["PERSISTENT_URI_FAILURE_CLUSTER"]["uri"] == "proc://uritime/urtlog/evaluate-operation"
        assert by_code["PERSISTENT_URI_FAILURE_CLUSTER"]["short_count"] == 26
        assert by_code["PERSISTENT_URI_FAILURE_CLUSTER"]["long_count"] == 36
        assert "ELEVATED_URI_CONCENTRATION" in by_code
        assert by_code["ELEVATED_URI_CONCENTRATION"]["uri"] == "proc://uribus/delegation/approval/register"
        assert by_code["ELEVATED_URI_CONCENTRATION"]["share"] >= 0.30

        # Resolve both new anomaly codes via TRIZ bridge
        for code, expected_paradigm in (
            ("PERSISTENT_URI_FAILURE_CLUSTER", "pain_5why_rootcause"),
            ("ELEVATED_URI_CONCENTRATION", "twinstudio_antifixation"),
        ):
            bridged = facade.uribus_call(ctx, {"uri": TRIZ_BRIDGE, "arguments": {"code": code}})["result"]
            assert bridged["source"] == "builtin_matrix"
            assert bridged["recommended_paradigm"] == expected_paradigm
            assert bridged["grants_authority"] is False
