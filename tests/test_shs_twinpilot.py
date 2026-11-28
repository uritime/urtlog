"""Tests for fail-closed SHS and TwinPilot observation ingestion adapters."""
from __future__ import annotations

import json

import pytest

from urtlog.cli import main
from urtlog.security import AccessContext
from urtlog.shs_twinpilot import adapt_shs_incidents, adapt_twinpilot_observations
from urtlog.store import UrtLogStore


def _live_shs_incidents_payload() -> dict:
    return {
        "incidents": [
            {
                "id": "a97a70ce5a51",
                "target": "sandbox-a",
                "reporter": "sandbox-b",
                "symptom": "unresponsive",
                "opened": 1795845328.874,
                "status": "resolved",
                "signature": "liveness:unresponsive",
                "order_id": "a97a70ce5a51",
                "owner": "local-operator",
                "last_event": "56ad73d498fe4aaa9ea6d3a9527a5f7e",
                "start_tier": 0,
                "fixed_by_tier": 0,
                "closed": 1795845340.759,
                "attempts": [
                    {
                        "tier": 0,
                        "service": "forge-repair",
                        "release": "urn:uuid:9bd27ae2-41ca-5c3c-8b2d-7b453397e796",
                        "source": "proc://shs/repairs/restart/v1",
                        "diagnosis": "liveness:unresponsive",
                        "applied_version": "d347678e2883d81fb9ee5412cf281b5a0dee270914f1791ea8ebd223b6847bdf",
                        "outcome": "fixed",
                        "elapsed_ms": 9242,
                        "cost_units": 0,
                    }
                ],
            },
            {
                "id": "inc-deferred-1",
                "target": "sandbox-b",
                "reporter": "router",
                "symptom": "http_503",
                "opened": "2026-11-28T06:00:00Z",
                "status": "deferred",
                "signature": "config:invalid",
                "attempts": [],
            },
        ]
    }


def _twinpilot_export_payload(*, parent: str | None = None) -> dict:
    return {
        "schema": "twinpilot.observations/v1",
        "next": 2,
        "more": False,
        "events": [
            {
                "event_id": "tp-egress-0123456789abcdef",
                "run": "task-tp-99",
                "parent": parent,
                "cause": "b" * 32 if parent else None,
                "at_us": 1_795_850_000_000_000,
                "source": "proc://twinpilot/egress/observe",
                "target": "https://alice@example.invalid:8443/ci/panel?view=compact#frag",
                "executor": "urn:twinpilot:service:egress",
                "status": "succeeded",
                "sensor": {"method": "GET", "http_status": 200, "duration_ms": 14, "ignored": "extra-field"},
                "inputs": [{"urn": "urn:twinpilot:task:task-tp-99", "digest": "a" * 64}],
                "outputs": [],
                "record_sha256": "c" * 64,
            },
            {
                "event_id": "tp-recorder-fedcba9876543210",
                "run": "task-tp-99",
                "parent": parent,
                "cause": "tp-egress-0123456789abcdef",
                "at_us": 1_795_850_000_500_000,
                "source": "proc://twinpilot/verifier/observe",
                "target": "proc://twinpilot/verify/golden?mode=strict#check",
                "executor": "urn:twinpilot:service:verifier",
                "status": "failed",
                "sensor": {"status": "failed"},
                "inputs": [],
                "outputs": [],
                "record_sha256": "d" * 64,
            },
        ],
    }


def test_adapt_shs_incidents_and_attempts() -> None:
    records = adapt_shs_incidents(_live_shs_incidents_payload(), principal="heyasa")
    assert len(records) == 3
    parent, attempt, deferred = records
    assert parent.event_id == "shs-inc-a97a70ce5a51"
    assert parent.source == "shs"
    assert parent.repository == "heyasa/self-healing-sandboxes"
    assert parent.status == "succeeded"
    assert parent.urt.urt_kind == "interval"
    assert attempt.event_id == "shs-inc-a97a70ce5a51-a0"
    assert attempt.causation_id == parent.event_id
    assert attempt.uri.raw == "proc://shs/repairs/restart/v1"
    assert attempt.outputs[0].urn == "urn:uuid:9bd27ae2-41ca-5c3c-8b2d-7b453397e796"
    assert attempt.outputs[0].digest == "ni:///sha-256;d347678e2883d81fb9ee5412cf281b5a0dee270914f1791ea8ebd223b6847bdf"
    assert deferred.status == "failed"
    assert deferred.log_type == "error"


def test_adapt_shs_watchdog_healthy_and_unhealthy() -> None:
    healthy = adapt_shs_incidents({"healthy": True, "checked_at": 1795845400, "unresolved": [], "jobs": {}})
    assert len(healthy) == 1
    assert healthy[0].status == "succeeded"
    assert healthy[0].uri.raw == "proc://shs/watchdog/cycle/v1"

    unhealthy = adapt_shs_incidents({
        "healthy": False,
        "checked_at": "2026-11-28T06:20:00Z",
        "unresolved": ["compose/router/unhealthy", "worker/inactive"],
        "jobs": {"repo_test": 1},
    })
    assert len(unhealthy) == 3
    assert unhealthy[0].status == "failed"
    assert all(child.causation_id == unhealthy[0].event_id and child.status == "failed" for child in unhealthy[1:])

    delivery_blocked = adapt_shs_incidents({
        "healthy": True,
        "process_healthy": True,
        "checked_at": "2026-11-28T07:00:00Z",
        "unresolved": [],
        "blocked": {"needs_delivery_profile": 2, "unhandled": 1},
        "delivery": {"status": "blocked", "making_progress": False},
        "jobs": {},
    })
    assert len(delivery_blocked) == 3
    assert delivery_blocked[0].status == "failed"
    assert delivery_blocked[0].metadata["process_healthy"] is True
    assert delivery_blocked[0].metadata["blocked_count"] == 3
    assert delivery_blocked[0].metadata["delivery_status"] == "blocked"
    assert [r.metadata["reason_code"] for r in delivery_blocked[1:]] == [
        "shs_blocked:needs_delivery_profile",
        "shs_blocked:unhandled",
    ]
    assert all(r.status == "failed" and r.causation_id == delivery_blocked[0].event_id for r in delivery_blocked[1:])

    delivery_stalled = adapt_shs_incidents({
        "healthy": True,
        "checked_at": "2026-11-28T07:05:00Z",
        "unresolved": [],
        "delivery": {"status": "stalled", "making_progress": False},
    })
    assert len(delivery_stalled) == 2
    assert delivery_stalled[0].status == "failed"
    assert delivery_stalled[1].metadata["reason_code"] == "shs_delivery:stalled"


def test_adapt_twinpilot_observations_redacts_secrets_and_verifies_fail_closed() -> None:
    parent = "shs-tp-" + "1" * 32
    records = adapt_twinpilot_observations(_twinpilot_export_payload(parent=parent))
    assert len(records) == 2
    first, second = records
    assert first.parent_run_id == parent
    assert first.call_path == f"/{parent}/task-tp-99/completed"
    assert first.metadata["target"] == "https://example.invalid:8443/ci/panel"
    assert "alice" not in first.summary and "view=compact" not in first.summary and "view=compact" not in json.dumps(first.metadata)
    assert "ignored" not in first.metadata["sensor"]
    assert first.inputs[0].digest == "ni:///sha-256;" + "a" * 64
    assert first.outputs[-1].urn == "urn:uritime:twinpilot:receipt:tp-egress-0123456789abcdef"
    assert first.outputs[-1].digest == "ni:///sha-256;" + "c" * 64
    assert second.metadata["target"] == "proc://twinpilot/verify/golden"
    assert second.status == "failed"
    assert second.log_type == "error"

    base_event = _twinpilot_export_payload()["events"][0]
    bad_cases = [
        {"schema": "other/v1", "events": []},
        {"schema": "twinpilot.observations/v1", "events": "not-list"},
        {"schema": "twinpilot.observations/v1", "events": [{**base_event, "record_sha256": "bad"}]},
        {"schema": "twinpilot.observations/v1", "events": [{**base_event, "parent": "bad-parent"}]},
        {"schema": "twinpilot.observations/v1", "events": [{**base_event, "event_id": "bad-id"}]},
        {"schema": "twinpilot.observations/v1", "events": [{**base_event, "at_us": True}]},
        {"schema": "twinpilot.observations/v1", "events": [{**base_event, "at_us": -1}]},
        {"schema": "twinpilot.observations/v1", "events": [{**base_event, "source": "http://bad"}]},
    ]
    for bad in bad_cases:
        with pytest.raises(ValueError):
            adapt_twinpilot_observations(bad)

    for bad_shs in (
        {"unexpected": True},
        {"incidents": [{"id": "", "target": "sandbox-a", "opened": 100}]},
        {"incidents": [{"id": "i1", "target": "sandbox-a", "opened": True}]},
        {"healthy": "yes", "checked_at": 100, "unresolved": []},
        {"healthy": False, "checked_at": 100, "unresolved": [""]},
        {"healthy": True, "process_healthy": "yes", "checked_at": 100, "unresolved": []},
        {"healthy": True, "checked_at": 100, "unresolved": [], "blocked": "bad"},
        {"healthy": True, "checked_at": 100, "unresolved": [], "blocked": {"unhandled": True}},
        {"healthy": True, "checked_at": 100, "unresolved": [], "blocked": {"unhandled": -1}},
        {"healthy": True, "checked_at": 100, "unresolved": [], "delivery": "blocked"},
    ):
        with pytest.raises(ValueError):
            adapt_shs_incidents(bad_shs)


def test_cli_ingest_shs_and_twinpilot_logic_tree_and_brief(tmp_path, capsys) -> None:
    shs_file = tmp_path / "shs.json"
    shs_file.write_text(json.dumps(_live_shs_incidents_payload()), encoding="utf-8")
    parent = "shs-tp-" + "2" * 32
    tp_file = tmp_path / "twinpilot.json"
    tp_file.write_text(json.dumps(_twinpilot_export_payload(parent=parent)), encoding="utf-8")
    state = tmp_path / "journal"

    assert main(["--state", str(state), "--principal", "heyasa", "ingest", "--source", "shs", "--file", str(shs_file)]) == 0
    assert json.loads(capsys.readouterr().out) == {"source": "shs", "inserted": 3}
    # Idempotent replay inserts 0 duplicate rows.
    assert main(["--state", str(state), "--principal", "heyasa", "ingest", "--source", "shs", "--file", str(shs_file)]) == 0
    assert json.loads(capsys.readouterr().out) == {"source": "shs", "inserted": 0}

    assert main(["--state", str(state), "--principal", "heyasa", "ingest", "--source", "twinpilot", "--file", str(tp_file)]) == 0
    assert json.loads(capsys.readouterr().out) == {"source": "twinpilot", "inserted": 2}
    assert main(["--state", str(state), "--principal", "heyasa", "ingest", "--source", "twinpilot", "--file", str(tp_file)]) == 0
    assert json.loads(capsys.readouterr().out) == {"source": "twinpilot", "inserted": 0}

    ctx = AccessContext(principal="heyasa", roles=frozenset({"assistant"}), groups=frozenset({"ops"}), max_sensitivity="internal")
    with UrtLogStore(state) as store:
        shs_rows = store.query(ctx, source="shs")
        assert len(shs_rows) == 3
        tree = store.logic_tree(ctx, call_prefix=f"/{parent}")
        assert tree["total_events"] == 2
        assert len(tree["branches"][f"/{parent}"]) == 2
        brief = store.heyasa_brief(ctx, now_us=1_795_850_100_000_000, window_seconds=86400)
        assert brief["recent_log_count"] >= 4
        assert brief["failure_count"] >= 2
