"""Tests for read-only UriBus autonomy diagnostic handlers."""
from __future__ import annotations

import json
import sqlite3
import subprocess
import time
from contextlib import closing
from pathlib import Path

from urtlog import (
    AccessContext,
    CapabilityGrant,
    ServicePermissionEngine,
    UnifiedRegistry,
    UrtLogStore,
    UrtServiceFacade,
    UrnVault,
)
from urtlog.resource_access import export_resource_access_catalog
from urtlog.uribus_autonomy_diagnostics import AUTONOMY_DIAGNOSTICS_HANDLERS, _CACHE


def _ctx(role: str = "assistant") -> AccessContext:
    return AccessContext(
        principal="heyasa-orchestrator",
        roles=frozenset({role}),
        groups=frozenset({"ops"}),
        max_sensitivity="internal",
    )


def _facade(tmp_path: Path, store: UrtLogStore, reg: UnifiedRegistry) -> UrtServiceFacade:
    grants = (
        CapabilityGrant(
            grant_id="grant-autonomy-diag",
            subject_kind="service",
            uri_pattern="proc://**",
            allowed_effects=frozenset({"read", "write", "exec"}),
            allowed_roles=frozenset({"ops", "admin", "system", "assistant", "node"}),
        ),
    )
    engine = ServicePermissionEngine(grants, store=store)
    return UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, permission_engine=engine)


def test_diagnostics_handlers_registered_concurrent_and_exported(tmp_path: Path) -> None:
    _CACHE.clear()
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = _ctx()
        assert set(AUTONOMY_DIAGNOSTICS_HANDLERS) <= set(facade.uribus_status(ctx)["handlers"])
        concurrent = {h["pattern"] for h in facade.uribus._handlers if h.get("concurrent_io")}
        assert set(AUTONOMY_DIAGNOSTICS_HANDLERS) <= concurrent

        doc = export_resource_access_catalog(reg, ctx, uribus=facade.uribus)
        by_addr = {item["address"]: item for item in doc["resources"]}
        for uri in AUTONOMY_DIAGNOSTICS_HANDLERS:
            assert by_addr[uri]["effects"] == ["observe"]
            assert by_addr[uri]["invocable"] is True


def test_willman_blockers_and_eval_blockers(tmp_path: Path, monkeypatch) -> None:
    _CACHE.clear()
    fleet_dir = tmp_path / "fleet"
    fleet_dir.mkdir(parents=True)
    db_file = fleet_dir / "projects.sqlite"
    now = time.time()
    with closing(sqlite3.connect(db_file)) as conn:
        conn.execute("CREATE TABLE jobs (id TEXT, campaign TEXT, project_key TEXT, phase TEXT, request TEXT, result TEXT, message TEXT, created REAL, budget_reserved INTEGER, progress TEXT)")
        req = json.dumps({"work_selector": {"repository": "heyasa/forge", "issue_number": 340}})
        conn.execute("INSERT INTO jobs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", ("job-1", "camp-1", "k1", "blocked", req, "", "Project plan adapter exited 1; diagnostic: project_plan_refusal:delivery_acceptance_unresolved; reconcile", now - 30, 0, ""))
        conn.execute("INSERT INTO jobs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", ("job-2", "camp-2", "k1", "blocked", req, "", "diagnostic: urtlog_circuit_breaker_open:state_corruption", now - 20, 0, ""))
        conn.commit()
    monkeypatch.setenv("WILLMAN_PROJECT_STATE", str(fleet_dir))

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        facade.uribus_call(
            _ctx("ops"),
            {
                "uri": "proc://uribus/eval/record",
                "arguments": {
                    "subject_event_id": "subj-test1",
                    "target_urn": "urn:uritime:willman:subactor/subllm:issue-172",
                    "outcome": "failed",
                    "executor": "test",
                    "state_clean": False,
                    "failure_class": "state_corruption",
                    "reason_code": "state_corruption",
                    "detail": "run_deterministic_repair state_corruption",
                    "repository": "subactor/subllm",
                },
            },
        )
        ctx = _ctx("assistant")

        wb = facade.uribus_call(ctx, {"uri": "proc://willman/blockers/summary", "arguments": {"bypass_cache": True}})["result"]
        assert wb["available"] is True and wb["total_blocked"] == 2
        assert wb["by_repository"] == [{"repository": "heyasa/forge", "count": 2}]

        eb = facade.uribus_call(ctx, {"uri": "proc://uribus/eval/blockers", "arguments": {"bypass_cache": True}})["result"]
        assert eb["total_failed"] >= 1
        assert eb["by_failure_class"][0]["failure_class"] == "state_corruption"
        assert eb["by_repository"][0]["repository"] == "subactor/subllm"


def test_repo_audit_reports_dirty_and_rejects_invalid_names(tmp_path: Path, monkeypatch) -> None:
    _CACHE.clear()
    ws = tmp_path / "ws"
    repo = ws / "subactor" / "autonom"
    repo.mkdir(parents=True)
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "--allow-empty", "-qm", "init"], check=True, capture_output=True)
    (repo / "dirty.txt").write_text("x", encoding="utf-8")
    (repo / ".worktrees" / "ticket-001--test").mkdir(parents=True)
    monkeypatch.setenv("HEYASA_WORKSPACE_ROOT", str(ws))

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = _ctx("assistant")
        res = facade.uribus_call(ctx, {"uri": "proc://subactor/repo/audit", "arguments": {"repositories": ["subactor/autonom", "heyasa/missing"], "bypass_cache": True}})["result"]
        assert res["total_count"] == 2 and res["dirty_count"] == 1
        by_repo = {r["repository"]: r for r in res["repositories"]}
        assert by_repo["subactor/autonom"]["dirty"] is True and by_repo["subactor/autonom"]["ticket_worktrees"] == 1
        assert by_repo["heyasa/missing"]["present"] is False

        bad = facade.uribus_call(ctx, {"uri": "proc://subactor/repo/audit", "arguments": {"repositories": ["../etc"]}})
        assert bad["ok"] is False


def test_eval_blockers_honour_a_recorded_transient_infra_class(tmp_path: Path) -> None:
    """Host pressure is `transient_infra`; it must not be bucketed as "other"."""
    from urtlog.uribus_autonomy_diagnostics import _classify_eval_failure

    record = json.dumps({
        "event_id": "eval-1",
        "status": "failed",
        "summary": "failed score=0 next=retry",
        "metadata": {"failure_class": "transient_infra", "reason_code": "HOSTGUARD_MEMORY_PRESSURE"},
    })
    assert _classify_eval_failure("failed score=0 next=retry", record) == "transient_infra"


def test_eval_blockers_keep_marker_matching_and_ignore_placeholder_classes() -> None:
    from urtlog.uribus_autonomy_diagnostics import _classify_eval_failure

    marker = json.dumps({"metadata": {"failure_class": "none"}, "detail": "state_corruption in store"})
    assert _classify_eval_failure("failed", marker) == "state_corruption"
    unknown = json.dumps({"metadata": {"failure_class": "unknown"}})
    assert _classify_eval_failure("failed", unknown) == "unknown"
    success = json.dumps({"metadata": {"failure_class": "none"}})
    assert _classify_eval_failure("failed", success) == "other"
    assert _classify_eval_failure("failed", None) == "other"
    assert _classify_eval_failure("failed", "not-json") == "other"


def test_eval_blockers_name_the_reason_code_of_unclassified_failures() -> None:
    """`unknown` must stay actionable: the reason_code is what an operator fixes."""
    from urtlog.uribus_autonomy_diagnostics import _recorded_reason_code

    record = json.dumps({"metadata": {"failure_class": "unknown", "reason_code": "autonomy_degraded"}})
    assert _recorded_reason_code(record) == "autonomy_degraded"
    assert _recorded_reason_code(json.dumps({"reason_code": "shs_sensor_failed"})) == "shs_sensor_failed"
    assert _recorded_reason_code(json.dumps({"metadata": {}})) is None
    assert _recorded_reason_code(None) is None
    assert _recorded_reason_code("not-json") is None
    assert len(_recorded_reason_code(json.dumps({"reason_code": "x" * 400})) or "") == 120
    prose = json.dumps({"metadata": {"reason_code": "Project plan adapter exited 1; reconcile"}})
    assert _recorded_reason_code(prose) is None
