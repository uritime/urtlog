"""Tests for scope-configurable ticket preprocessing, continuous fluctuation audit, and Liquid d1:3b advisor."""
from __future__ import annotations

import json
import time
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from tests.support import access_context
from urtlog import (
    AccessContext,
    OperationUri,
    ServicePermissionEngine,
    UnifiedRegistry,
    UrtEventRecord,
    UrtLogStore,
    UrtServiceFacade,
    UrtTime,
    UrnVault,
)
from urtlog.uribus_ticket_preprocess import (
    AUDIT_FLUCTUATIONS,
    SCOPE_PREPROCESS_URIBUS_HANDLERS,
    SCOPE_STANDARDS_GET,
    SCOPE_STANDARDS_SET,
    SCOPE_SUMMARY,
    TICKET_BRIEF_GET,
    TICKET_PREPROCESS,
)


def _facade(tmp_path: Path, store: UrtLogStore, reg: UnifiedRegistry) -> UrtServiceFacade:
    return UrtServiceFacade(
        store,
        UrnVault(tmp_path / "vault"),
        reg,
        permission_engine=ServicePermissionEngine([], store=store),
    )


def test_hierarchical_scope_standards_and_safety_floor(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = access_context()
        assert set(SCOPE_PREPROCESS_URIBUS_HANDLERS) <= set(facade.uribus_status(ctx)["handlers"])

        # Org-level default + project-level alias override + workspace-level threshold override
        facade.uribus_call(
            ctx,
            {
                "uri": SCOPE_STANDARDS_SET,
                "arguments": {
                    "scope_uri": "scope://github/acme",
                    "field_aliases": {"issue_key": "ticket_id", "workflow_status": "state"},
                    "state_aliases": {"backlog": "open"},
                },
            },
        )
        facade.uribus_call(
            ctx,
            {
                "uri": SCOPE_STANDARDS_SET,
                "arguments": {
                    "scope_uri": "scope://github/acme/foreign-repo",
                    "state_aliases": {"wontfix": "canceled"},
                    "anomaly_thresholds": {"min_samples": 3},
                },
            },
        )
        eff = facade.uribus_call(
            ctx,
            {
                "uri": SCOPE_STANDARDS_GET,
                "arguments": {"scope_uri": "scope://github/acme/foreign-repo/ws-1/alice"},
            },
        )["result"]
        assert eff["applied_layers"] == ["default", "scope://github/acme", "scope://github/acme/foreign-repo"]
        assert eff["field_aliases"] == {"issue_key": "ticket_id", "workflow_status": "state"}
        assert eff["state_aliases"]["backlog"] == "open"
        assert eff["state_aliases"]["wontfix"] == "canceled"
        assert eff["anomaly_thresholds"]["min_samples"] == 3
        assert eff["safety_floor"]["grants_merge_authority"] is False

        # Immutable safety floor & secret rejection (fail-closed)
        bad_merge = facade.uribus_call(
            ctx,
            {
                "uri": SCOPE_STANDARDS_SET,
                "arguments": {
                    "scope_uri": "scope://github/acme/foreign-repo",
                    "grants_merge_authority": True,
                },
            },
        )
        assert bad_merge["ok"] is False

        bad_secret = facade.uribus_call(
            ctx,
            {
                "uri": SCOPE_STANDARDS_SET,
                "arguments": {
                    "scope_uri": "scope://github/acme/foreign-repo",
                    "field_aliases": {"api_key": "ext_key"},
                },
            },
        )
        assert bad_secret["ok"] is False


def test_lossless_matryoshka_upcast_and_d1_advisor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    d1_calls: list[dict[str, Any]] = []

    def _fake_d1(origin: str, path: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        d1_calls.append(payload)
        return {
            "model": "d1:3b",
            "probabilities": {
                "drift_action": {
                    "upcast_with_preserved_ext": 0.12,
                    "propose_scope_alias_update": 0.76,
                    "quarantine_and_draft_rule": 0.05,
                    "halt_environment_defect": 0.03,
                    "CLARIFY": 0.02,
                    "NO_MATCH": 0.02,
                },
                "confidence_tier": {"1": 0.02, "2": 0.03, "3": 0.15, "4": 0.65, "5": 0.15},
            },
        }

    monkeypatch.setattr("urtlog.decision._post_loopback_json", _fake_d1)

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = access_context()
        facade.uribus_call(
            ctx,
            {
                "uri": SCOPE_STANDARDS_SET,
                "arguments": {
                    "scope_uri": "scope://github/acme/custom-app",
                    "field_aliases": {"ext_key": "ticket_id", "summary_pl": "title"},
                },
            },
        )

        # Foreign schema with unmapped fields, unknown state, and >4KB attachment
        big_log = "traceback line\n" * 400
        res = facade.uribus_call(
            ctx,
            {
                "uri": TICKET_PREPROCESS,
                "arguments": {
                    "scope_uri": "scope://github/acme/custom-app",
                    "ticket": {
                        "schema": "jira.export/v0",
                        "ext_key": "CUSTOM-42",
                        "repository": "acme/custom-app",
                        "status": "needs_triage_custom",
                        "summary_pl": "Strict schema mismatch on strict_v1 api_body",
                        "custom_priority": "urgent-99",
                        "attachments": [{"name": "runner.log", "content": big_log}],
                    },
                },
            },
        )
        assert res["ok"] is True
        brief = res["result"]
        assert brief["ticket_urn"] == "urn:ticket:acme.custom-app:CUSTOM-42"
        assert brief["canonical"]["state"] == "unknown"
        assert brief["quarantined"] is False
        assert brief["preserved_extensions"]["custom_priority"] == "urgent-99"
        assert brief["canonical"]["attachments"][0]["pinned_to_vault"] is True
        assert brief["anomaly"]["anomaly_class"] == "contract_or_schema_drift"
        assert brief["d1_advice"]["status"] == "d1_advised"
        assert brief["d1_advice"]["selected_option"] == "propose_scope_alias_update"
        assert brief["grants_authority"] is False
        assert len(d1_calls) == 1

        # Immutable D1 decision LOG must exist in store
        d1_rows = store.conn.execute("SELECT COUNT(*) FROM events WHERE source = 'decision-d1'").fetchone()[0]
        assert d1_rows == 1

        # Read back via proc://uribus/ticket/brief/get
        fetched = facade.uribus_call(
            ctx,
            {"uri": TICKET_BRIEF_GET, "arguments": {"ticket_urn": "urn:ticket:acme.custom-app:CUSTOM-42"}},
        )["result"]
        assert fetched["found"] is True
        assert fetched["canonical"]["title"] == "Strict schema mismatch on strict_v1 api_body"

        # Planfile strict_v1 + Subactor envelope-v2 + strict_quarantine mode
        facade.uribus_call(
            ctx,
            {
                "uri": SCOPE_STANDARDS_SET,
                "arguments": {"scope_uri": "scope://github/acme/strict-app", "validation_mode": "strict_quarantine"},
            },
        )
        q_res = facade.uribus_call(
            ctx,
            {
                "uri": TICKET_PREPROCESS,
                "arguments": {
                    "scope_uri": "scope://github/acme/strict-app",
                    "consult_d1": False,
                    "ticket": {
                        "id": "PLF-999",
                        "repository": "acme/strict-app",
                        "api_body": {"status": "mysterious_state"},
                        "executor": {"handler": "coding-agent"},
                        "execution": {"assigned_to": "heyasa", "queue": "coding-agent"},
                    },
                },
            },
        )["result"]
        assert q_res["quarantined"] is True
        assert q_res["advisory_only"] is True


def test_d1_fail_open_and_continuous_fluctuation_audit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def _down_d1(origin: str, path: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        raise OSError("connection refused")

    monkeypatch.setattr("urtlog.decision._post_loopback_json", _down_d1)

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = access_context()
        now_us = int(time.time() * 1_000_000)

        # Configure min_samples=3 and emit repeated drift via preprocess (fail-open when d1 offline)
        facade.uribus_call(
            ctx,
            {
                "uri": SCOPE_STANDARDS_SET,
                "arguments": {
                    "scope_uri": "scope://github/acme/noisy",
                    "anomaly_thresholds": {"min_samples": 3, "storm_share_alert": 0.4},
                },
            },
        )
        for idx in range(2):
            out = facade.uribus_call(
                ctx,
                {
                    "uri": TICKET_PREPROCESS,
                    "arguments": {
                        "scope_uri": "scope://github/acme/noisy",
                        "ticket": {
                            "ticket_id": f"N-{idx}",
                            "repository": "acme/noisy",
                            "state": "needs_qa_custom",
                            "custom_tag": "x",
                        },
                    },
                },
            )["result"]
            assert out["d1_advice"]["status"] == "fallback"
            assert out["d1_advice"]["selected_option"] == "propose_scope_alias_update"

        # Inject 24h healthy baseline (40 events) + 1h spike/storm (10 events, 6 failed)
        for i in range(40):
            store.append(
                UrtEventRecord(
                    event_id=f"base-{i}",
                    kind="log",
                    source="ci-runner",
                    urt=UrtTime(at_us=now_us - (3 + i % 18) * 3600 * 1_000_000),
                    uri=OperationUri.parse("proc://acme/noisy/test"),
                    status="succeeded",
                    repository="acme/noisy",
                    actor="service:ci",
                    summary="ok",
                )
            )
        for i in range(10):
            store.append(
                UrtEventRecord(
                    event_id=f"storm-{i}",
                    kind="log",
                    source="ci-runner",
                    urt=UrtTime(at_us=now_us - (i + 1) * 60 * 1_000_000),
                    uri=OperationUri.parse("proc://acme/noisy/approval/register"),
                    status="failed" if i < 6 else "succeeded",
                    repository="acme/noisy",
                    actor="service:ci",
                    summary="HTTP 503 Planfile lock",
                )
            )

        audit = facade.uribus_call(
            ctx,
            {
                "uri": AUDIT_FLUCTUATIONS,
                "arguments": {"scope_uri": "scope://github/acme/noisy", "now_us": now_us, "consult_d1": True},
            },
        )["result"]
        codes = {a["code"] for a in audit["anomalies"]}
        assert "ERROR_RATE_SPIKE" in codes
        assert "TRAFFIC_STORM_SURGE" in codes
        assert "SCHEMA_DRIFT_CLUSTERING" in codes
        assert audit["short_window"]["http_503_count"] == 10
        assert any(s["kind"] == "state_alias_candidate" and s["raw_state"] == "needs_qa_custom" for s in audit["suggested_scope_adaptations"])
        assert audit["d1_advice"]["status"] == "fallback"

        summary = facade.uribus_call(
            ctx,
            {"uri": SCOPE_SUMMARY, "arguments": {"scope_uri": "scope://github/acme/noisy"}},
        )["result"]
        assert summary["ticket_counts_by_state"]["unknown"] == 2
        assert summary["grants_authority"] is False
