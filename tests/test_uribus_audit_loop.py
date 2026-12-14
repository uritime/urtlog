"""Tests for periodic loopback UriBus fluctuation audit and conformal recalibration runner."""
from __future__ import annotations

import json
import time
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from tests.support import access_context
from urtlog import ServicePermissionEngine, UnifiedRegistry, UrtLogStore, UrtServiceFacade, UrnVault
from urtlog.uribus_audit_loop import (
    AUDIT_TICK_SCHEMA,
    main,
    run_audit_tick,
    validate_loopback_api_url,
)
from urtlog.uribus_ticket_preprocess import (
    AUDIT_FLUCTUATIONS,
    CONFORMAL_RECALIBRATE,
    SCOPE_STANDARDS_PROPOSE,
)


def _facade(tmp_path: Path, store: UrtLogStore, reg: UnifiedRegistry) -> UrtServiceFacade:
    return UrtServiceFacade(
        store,
        UrnVault(tmp_path / "vault"),
        reg,
        permission_engine=ServicePermissionEngine([], store=store),
    )


def test_validate_loopback_api_url_allows_loopback_and_refuses_remote() -> None:
    assert validate_loopback_api_url("http://127.0.0.1:18799") == "http://127.0.0.1:18799"
    assert validate_loopback_api_url("http://localhost:18799/") == "http://127.0.0.1:18799"
    assert validate_loopback_api_url("http://[::1]:18799") == "http://[::1]:18799"

    for bad_url in (
        "http://0.0.0.0:18799",
        "https://example.com:18799",
        "http://10.0.0.5:18799",
        "https://127.0.0.1:18799",
        "",
    ):
        with pytest.raises(ValueError):
            validate_loopback_api_url(bad_url)


def test_run_audit_tick_deduplicates_proposals_writes_jsonl_and_skips_low_drift(tmp_path: Path) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    patch = {"scope_uri": "scope://github/acme/demo", "state_aliases": {"OPEN_PR": "review_or_open"}, "safety_floor": {"x": 1}}

    def _mock_caller(uri: str, payload: dict[str, Any]) -> dict[str, Any]:
        calls.append((uri, payload))
        if uri == AUDIT_FLUCTUATIONS:
            return {
                "ok": True,
                "result": {
                    "drift_events": 4,
                    "anomalies": [{"code": "SCHEMA_DRIFT_CLUSTERING", "drift_events": 4}],
                    "suggested_scope_adaptations": [
                        {"kind": "state_alias_candidate", "occurrences": 4, "suggested_patch": dict(patch)},
                        {"kind": "state_alias_candidate", "occurrences": 4, "suggested_patch": dict(patch)},
                    ],
                },
            }
        if uri == SCOPE_STANDARDS_PROPOSE:
            return {"ok": True, "result": {"status": "pending_ratification", "patch": payload["patch"]}}
        if uri == CONFORMAL_RECALIBRATE:
            return {"ok": True, "result": {"status": "cold_start_insufficient_samples"}}
        raise AssertionError(f"unexpected URI: {uri}")

    log_path = tmp_path / "logs" / "audit-history.jsonl"
    res = run_audit_tick(
        scope_uris=("scope://github/acme/demo",),
        log_file=log_path,
        caller=_mock_caller,
    )
    assert res["schema"] == AUDIT_TICK_SCHEMA
    assert res["ok"] is True
    assert res["authority"] == "ADVISORY"
    assert res["advisory_only"] is True
    assert res["grants_authority"] is False
    assert res["grants_merge_authority"] is False
    assert res["grants_lease_authority"] is False
    assert res["proposals_submitted"] == 1
    assert res["anomalies_total"] == 1

    prop_calls = [c for c in calls if c[0] == SCOPE_STANDARDS_PROPOSE]
    assert len(prop_calls) == 1
    assert "safety_floor" not in prop_calls[0][1]["patch"]
    assert "scope_uri" not in prop_calls[0][1]["patch"]
    assert [c[0] for c in calls] == [AUDIT_FLUCTUATIONS, SCOPE_STANDARDS_PROPOSE, CONFORMAL_RECALIBRATE]

    lines = log_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["proposals_submitted"] == 1

    # Drift below threshold (< 3) must NOT emit scope proposal calls.
    calls.clear()
    low_res = run_audit_tick(
        scope_uris=("default",),
        min_drift_events=3,
        caller=lambda uri, payload: (
            calls.append((uri, payload))
            or (
                {
                    "ok": True,
                    "result": {
                        "drift_events": 2,
                        "anomalies": [],
                        "suggested_scope_adaptations": [{"kind": "state_alias_candidate", "occurrences": 2, "suggested_patch": {"state_aliases": {"X": "open"}}}],
                    },
                }
                if uri == AUDIT_FLUCTUATIONS
                else {"ok": True, "result": {"status": "recalibrated_advisory"}}
            )
        ),
    )
    assert low_res["proposals_submitted"] == 0
    assert [c[0] for c in calls] == [AUDIT_FLUCTUATIONS, CONFORMAL_RECALIBRATE]


def test_run_audit_tick_fail_open_on_scope_error(tmp_path: Path) -> None:
    def _flaky_caller(uri: str, payload: dict[str, Any]) -> dict[str, Any]:
        if payload.get("scope_uri") == "scope://github/broken/repo":
            raise OSError("connection refused")
        return {"ok": True, "result": {"drift_events": 0, "anomalies": [], "suggested_scope_adaptations": []}}

    res = run_audit_tick(
        scope_uris=("scope://github/broken/repo", "default"),
        caller=_flaky_caller,
    )
    assert res["ok"] is False
    assert len(res["errors"]) == 1
    assert res["errors"][0]["scope_uri"] == "scope://github/broken/repo"
    assert res["scopes"][0]["ok"] is False
    assert res["scopes"][1]["ok"] is True


def test_run_audit_tick_end_to_end_with_inprocess_uribus(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    scope_uri = "scope://github/wellmanifest/demo"
    now_us = int(time.time() * 1_000_000)
    drift_blob = json.dumps([{"code": "UNKNOWN_STATE", "raw_state": "WAITING_QA"}])
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = access_context()
        with store.conn:
            for idx in range(3):
                store.conn.execute(
                    """
                    INSERT INTO schema_quarantine
                        (quarantine_id, scope_uri, repository, schema_family, reason_code, drift_json, d1_advice_json, created_at_us)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"q-demo-{idx}",
                        scope_uri,
                        "wellmanifest/demo",
                        "foreign.v0",
                        "UNKNOWN_STATE",
                        drift_blob,
                        None,
                        now_us - idx * 1000,
                    ),
                )

        res = run_audit_tick(
            scope_uris=(scope_uri,),
            min_drift_events=3,
            caller=lambda uri, payload: facade.uribus_call(ctx, {"uri": uri, "arguments": payload}),
        )
        assert res["ok"] is True
        assert res["authority"] == "ADVISORY"
        assert res["grants_authority"] is False
        assert res["proposals_submitted"] == 1
        scope_out = res["scopes"][0]
        assert scope_out["drift_events"] == 3
        assert scope_out["proposals"][0]["status"] == "pending_ratification"
        assert scope_out["recalibration"]["calibration"]["cold_start"] is True
        assert scope_out["recalibration"]["status"] == "cold_start_insufficient_samples"

        # Verify proposal is persisted in SQLite and immutable safety_floor holds on effective scope.
        row = store.conn.execute(
            "SELECT status, occurrences FROM scope_standard_proposals WHERE scope_uri = ?",
            (scope_uri,),
        ).fetchone()
        assert row is not None
        assert row[0] == "pending_ratification"
        assert row[1] == 3

        eff = facade.uribus_call(ctx, {"uri": "proc://uribus/scope/standards/get", "arguments": {"scope_uri": scope_uri}})["result"]
        assert eff["safety_floor"]["bus_grants_authority"] is False
        assert eff["safety_floor"]["grants_merge_authority"] is False
        assert eff["safety_floor"]["grants_lease_authority"] is False

    # Verify CLI --help / invalid loopback URL fails cleanly before network
    with pytest.raises(ValueError):
        main(["--api-url", "https://remote.invalid", "--no-recalibrate"])
    _ = capsys.readouterr()


def test_run_audit_tick_optional_bridge_triz_deduplicates_codes(tmp_path: Path) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    def _mock_caller(uri: str, payload: dict[str, Any]) -> dict[str, Any]:
        calls.append((uri, payload))
        if uri == "proc://uribus/audit/fluctuations":
            return {
                "ok": True,
                "result": {
                    "drift_events": 0,
                    "anomalies": [
                        {"code": "PERSISTENT_URI_FAILURE_CLUSTER", "uri": "proc://uritime/urtlog/evaluate-operation"},
                        {"code": "PERSISTENT_URI_FAILURE_CLUSTER", "uri": "proc://subactor/onedev-agent/local_verify"},
                        {"code": "ELEVATED_URI_CONCENTRATION", "uri": "proc://uribus/delegation/approval/register"},
                    ],
                    "suggested_scope_adaptations": [],
                },
            }
        if uri == "proc://uribus/triz/bridge":
            return {
                "ok": True,
                "result": {
                    "source": "builtin_matrix",
                    "recommended_paradigm": "pain_5why_rootcause",
                    "principles": [{"id": 1, "name": "Segmentation"}],
                },
            }
        if uri == CONFORMAL_RECALIBRATE:
            return {"ok": True, "result": {"status": "cold_start_insufficient_samples"}}
        raise AssertionError(f"unexpected URI: {uri}")

    # Default bridge_triz=False makes zero TRIZ bridge calls
    off_res = run_audit_tick(scope_uris=("default",), bridge_triz=False, caller=_mock_caller)
    assert off_res["scopes"][0]["triz_guidance"] == []
    assert [c[0] for c in calls] == [AUDIT_FLUCTUATIONS, CONFORMAL_RECALIBRATE]

    # bridge_triz=True calls proc://uribus/triz/bridge once per distinct anomaly code
    calls.clear()
    on_res = run_audit_tick(scope_uris=("default",), bridge_triz=True, caller=_mock_caller)
    triz_calls = [c for c in calls if c[0] == "proc://uribus/triz/bridge"]
    assert [c[1]["code"] for c in triz_calls] == [
        "PERSISTENT_URI_FAILURE_CLUSTER",
        "ELEVATED_URI_CONCENTRATION",
    ]
    assert [g["code"] for g in on_res["scopes"][0]["triz_guidance"]] == [
        "PERSISTENT_URI_FAILURE_CLUSTER",
        "ELEVATED_URI_CONCENTRATION",
    ]


def test_run_audit_tick_triz_consult_d1_and_escalate_llm_forwarding(tmp_path: Path) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    def _mock_caller(uri: str, payload: dict[str, Any]) -> dict[str, Any]:
        calls.append((uri, payload))
        if uri == AUDIT_FLUCTUATIONS:
            return {
                "ok": True,
                "result": {
                    "drift_events": 0,
                    "anomalies": [{"code": "SCHEMA_DRIFT"}],
                    "suggested_scope_adaptations": [],
                },
            }
        if uri == "proc://uribus/triz/bridge":
            return {
                "ok": True,
                "result": {
                    "source": "builtin_matrix",
                    "recommended_paradigm": "concept_twin_triz",
                    "principles": [{"id": 24, "name": "Intermediary"}],
                    "conformal": {"prediction_set": ["24", "1"], "escalate": True},
                    "d1_advice": {"status": "d1_advised", "selected_option": "24"},
                    "llm_escalation": {"status": "escalated", "selected_option": "24"},
                    "calibration_sample": {"source": "deepseek_teacher", "resolved_option": "24"},
                },
            }
        if uri == CONFORMAL_RECALIBRATE:
            return {"ok": True, "result": {"status": "cold_start_insufficient_samples"}}
        raise AssertionError(f"unexpected URI: {uri}")

    res = run_audit_tick(
        scope_uris=("default",),
        bridge_triz=True,
        triz_consult_d1=True,
        triz_escalate_llm=True,
        caller=_mock_caller,
    )
    triz_calls = [c for c in calls if c[0] == "proc://uribus/triz/bridge"]
    assert len(triz_calls) == 1
    assert triz_calls[0][1]["consult_d1"] is True
    assert triz_calls[0][1]["escalate_to_llm"] is True
    guidance = res["scopes"][0]["triz_guidance"][0]
    assert guidance["conformal"]["escalate"] is True
    assert guidance["calibration_sample"]["source"] == "deepseek_teacher"

