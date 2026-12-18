"""Tests for closed-loop operation evaluation, failure circuit-breaker, and executor scorecard."""
from __future__ import annotations

import pytest

from urtlog.evaluation import (
    EVALUATION_SOURCE,
    RECONCILE_SCHEMA,
    RECONCILE_SOURCE,
    OPERATION_EVALUATION_SCHEMA,
    OperationEvaluation,
    build_operation_evaluation,
    classify_failure_class,
    compute_failure_fingerprint,
    compute_operation_score,
    evaluate_circuit_breaker,
    executor_scorecard,
    record_circuit_breaker_reconcile,
    record_operation_evaluation,
)
from urtlog.security import AccessContext
from urtlog.store import UrtLogStore


def _ctx() -> AccessContext:
    return AccessContext(
        principal="heyasa",
        roles=frozenset({"assistant", "ops"}),
        groups=frozenset({"ops"}),
        max_sensitivity="internal",
    )


def test_classify_failure_class_covers_all_systemic_blockers():
    assert classify_failure_class("HEYASA_GOAL_DELIVERY_POLICY_REQUIRED") == "policy_conflict"
    assert classify_failure_class("USER_CLONERD_DEPENDENCY_DRIFT") == "env_drift"
    assert classify_failure_class("MASKAUTH_DOCUMENTATION_DIGEST") == "env_drift"
    assert classify_failure_class("NATIVE_ADOPTION_DIFF_SCOPE_MISMATCH") == "env_drift"
    assert classify_failure_class("http_429", "The usage limit has been reached") == "auth_or_quota"
    assert classify_failure_class("SEMANTIC_REVIEW_UNAVAILABLE") == "auth_or_quota"
    assert classify_failure_class("INVALID_LEASE", "repositoryRef mismatch") == "state_corruption"
    assert classify_failure_class("WORKTREE_CAP_REACHED") == "state_corruption"
    assert classify_failure_class("tests_failed", "2 failed in pytest") == "code_defect"
    assert classify_failure_class("connection_reset") == "transient_infra"
    assert classify_failure_class("shs_delivery:stalled") == "transient_infra"
    assert classify_failure_class("shs_blocked:needs_delivery_profile") == "policy_conflict"
    assert classify_failure_class("shs_blocked:needs-delivery-profile") == "policy_conflict"
    assert classify_failure_class("awaiting_protected_controller") == "policy_conflict"
    assert classify_failure_class("something_completely_novel") == "unknown"


def test_unlinked_chain_classification_requires_the_exact_reason_code():
    code = "URTLOG-CHAIN-UNLINKED"
    assert classify_failure_class(code) == "state_corruption"
    assert classify_failure_class(code, "timeout during follow-up") == "state_corruption"
    assert classify_failure_class("OTHER", f"observed {code}") == "unknown"
    assert classify_failure_class(f"NOT-{code}") == "unknown"
    assert classify_failure_class(f"{code}-RECOVERED") == "unknown"
    assert classify_failure_class("connection_reset", code) == "transient_infra"


def test_unlinked_chain_evaluation_stops_automatic_retry(tmp_path):
    base_us = 1_795_640_000_000_000
    params = {
        "subject_event_id": "retention-1",
        "target_urn": "urn:uritime:test:retention",
        "repository": "uritime/urtlog",
        "executor": "test:retention",
        "reason_code": "URTLOG-CHAIN-UNLINKED",
        "detail": "retention requested=6 matched=5",
        "duration_ms": 1.0,
    }
    ev = build_operation_evaluation(**params, outcome="failed")
    assert ev.failure_class == "state_corruption"
    assert build_operation_evaluation(**params, outcome="succeeded").failure_class == "none"
    override = build_operation_evaluation(**params, outcome="failed", failure_class="code_defect")
    assert override.failure_class == "code_defect"

    with UrtLogStore(tmp_path) as store:
        record = record_operation_evaluation(store, ev, owner_principal="heyasa", at_us=base_us)
        assert record.metadata["failure_class"] == "state_corruption"
        assert record.metadata["reason_code"] == params["reason_code"]
        verdict = evaluate_circuit_breaker(
            store, _ctx(), target_urn=ev.target_urn, repository=ev.repository, now_us=base_us + 1
        )
        assert verdict["latest_failure_class"] == "state_corruption"
        assert verdict["tripped"] is True
        assert verdict["allow_retry"] is False
        assert verdict["recommended_action"] == "run_deterministic_repair"


def test_compute_operation_score_ordering_and_clamping():
    perfect = compute_operation_score(
        outcome="succeeded",
        progress_delta=1,
        diagnosis_accurate=True,
        state_clean=True,
        duration_ms=5_000.0,
    )
    assert perfect == 100

    clean_success = compute_operation_score(
        outcome="succeeded",
        progress_delta=0,
        diagnosis_accurate=None,
        state_clean=True,
        duration_ms=10_000.0,
    )
    dirty_slow_failure = compute_operation_score(
        outcome="failed",
        progress_delta=-1,
        diagnosis_accurate=False,
        state_clean=False,
        duration_ms=700_000.0,
    )
    assert perfect > clean_success > dirty_slow_failure
    assert dirty_slow_failure == 0


def test_record_operation_evaluation_and_circuit_breaker_lifecycle(tmp_path):
    target_urn = "urn:uritime:pr:autogrammar/doql:13"
    base_us = 1_795_640_000_000_000
    with UrtLogStore(tmp_path / "urtlog") as store:
        ctx = _ctx()
        initial = evaluate_circuit_breaker(store, ctx, target_urn=target_urn, now_us=base_us)
        assert initial["tripped"] is False
        assert initial["allow_retry"] is True
        assert initial["sample_size"] == 0

        # First zero-progress code_defect failure still permits a bounded retry.
        ev1 = build_operation_evaluation(
            subject_event_id="run-1",
            target_urn=target_urn,
            repository="autogrammar/doql",
            outcome="failed",
            executor="codex",
            duration_ms=12_000.0,
            progress_delta=0,
            state_clean=True,
            diagnosis_accurate=True,
            reason_code="tests_failed",
        )
        rec1 = record_operation_evaluation(store, ev1, owner_principal="heyasa", at_us=base_us + 10_000)
        assert rec1.source == EVALUATION_SOURCE
        assert rec1.metadata["schema"] == OPERATION_EVALUATION_SCHEMA
        assert OperationEvaluation.from_metadata(rec1.metadata) == ev1

        after_first = evaluate_circuit_breaker(
            store, ctx, target_urn=target_urn, repository="autogrammar/doql", now_us=base_us + 20_000
        )
        assert after_first["tripped"] is False
        assert after_first["allow_retry"] is True
        assert after_first["consecutive_zero_progress_repeats"] == 1

        # Second identical zero-progress code_defect trips the circuit breaker.
        ev2 = build_operation_evaluation(
            subject_event_id="run-2",
            target_urn=target_urn,
            repository="autogrammar/doql",
            outcome="failed",
            executor="codex",
            duration_ms=15_000.0,
            progress_delta=0,
            state_clean=True,
            diagnosis_accurate=True,
            reason_code="tests_failed",
        )
        record_operation_evaluation(store, ev2, owner_principal="heyasa", at_us=base_us + 30_000)
        after_second = evaluate_circuit_breaker(
            store, ctx, target_urn=target_urn, repository="autogrammar/doql", now_us=base_us + 40_000
        )
        assert after_second["tripped"] is True
        assert after_second["allow_retry"] is False
        assert after_second["recommended_action"] == "change_strategy"
        assert after_second["consecutive_zero_progress_repeats"] == 2

        # A subsequent successful evaluation resets the trailing streak.
        ev3 = build_operation_evaluation(
            subject_event_id="run-3",
            target_urn=target_urn,
            repository="autogrammar/doql",
            outcome="succeeded",
            executor="codex",
            duration_ms=9_000.0,
            progress_delta=1,
            state_clean=True,
            diagnosis_accurate=True,
        )
        record_operation_evaluation(store, ev3, owner_principal="heyasa", at_us=base_us + 50_000)
        after_reset = evaluate_circuit_breaker(
            store, ctx, target_urn=target_urn, repository="autogrammar/doql", now_us=base_us + 60_000
        )
        assert after_reset["tripped"] is False
        assert after_reset["allow_retry"] is True
        assert after_reset["recommended_action"] == "complete"
        assert after_reset["consecutive_zero_progress_repeats"] == 0


def test_circuit_breaker_trips_immediately_on_non_retryable_classes(tmp_path):
    base_us = 1_795_640_000_000_000
    cases = [
        ("urn:uritime:pr:clonerd-com/user-clonerd-com:18", "USER_CLONERD_DEPENDENCY_DRIFT", "park_external_blocker"),
        ("urn:uritime:pr:heyasa/heyasa:1141", "HEYASA_GOAL_DELIVERY_POLICY_REQUIRED", "escalate_owner"),
        ("urn:uritime:pr:autogrammar/tillm:15", "SEMANTIC_REVIEW_UNAVAILABLE", "park_external_blocker"),
        ("urn:uritime:pr:maskservice/update:417", "INVALID_LEASE", "run_deterministic_repair"),
    ]
    with UrtLogStore(tmp_path / "urtlog") as store:
        ctx = _ctx()
        for idx, (target_urn, reason_code, expected_action) in enumerate(cases):
            ev = build_operation_evaluation(
                subject_event_id=f"run-{idx}",
                target_urn=target_urn,
                outcome="blocked",
                executor="codex",
                duration_ms=2_000.0,
                reason_code=reason_code,
            )
            record_operation_evaluation(store, ev, owner_principal="heyasa", at_us=base_us + idx * 1000)
            verdict = evaluate_circuit_breaker(store, ctx, target_urn=target_urn, now_us=base_us + 50_000)
            assert verdict["tripped"] is True
            assert verdict["allow_retry"] is False
            assert verdict["recommended_action"] == expected_action


def test_executor_scorecard_ranks_reliable_fast_executor_first(tmp_path):
    base_us = 1_795_640_000_000_000
    with UrtLogStore(tmp_path / "urtlog") as store:
        ctx = _ctx()
        # Fast, clean codex successes
        for i in range(2):
            ev = build_operation_evaluation(
                subject_event_id=f"codex-{i}",
                target_urn=f"urn:uritime:ticket:coding-agent:{300 + i}",
                repository="subactor/coding-agent",
                outcome="succeeded",
                executor="codex",
                duration_ms=25_000.0,
                progress_delta=1,
                state_clean=True,
                diagnosis_accurate=True,
            )
            record_operation_evaluation(store, ev, owner_principal="heyasa", at_us=base_us + i * 1000)

        # Slow, dirty agy timeout failures
        for i in range(2):
            ev = build_operation_evaluation(
                subject_event_id=f"agy-{i}",
                target_urn=f"urn:uritime:ticket:coding-agent:{400 + i}",
                repository="subactor/coding-agent",
                outcome="failed",
                executor="agy",
                duration_ms=2_100_000.0,
                progress_delta=0,
                state_clean=False,
                diagnosis_accurate=False,
                reason_code="timeout",
            )
            record_operation_evaluation(store, ev, owner_principal="heyasa", at_us=base_us + 5000 + i * 1000)

        board = executor_scorecard(
            store, ctx, repository="subactor/coding-agent", now_us=base_us + 20_000
        )
        assert board["recommended_order"] == ["codex", "agy"]
        codex_row, agy_row = board["executors"]
        assert codex_row["success_rate"] == 1.0
        assert codex_row["state_clean_rate"] == 1.0
        assert codex_row["avg_score"] == 100.0
        assert agy_row["success_rate"] == 0.0
        assert agy_row["avg_score"] == 0.0


def test_rest_evaluation_endpoints_roundtrip(tmp_path):
    import json
    import threading
    from urllib.error import HTTPError
    from urllib.request import Request, urlopen
    from urtlog.adapters import PolyglotUriCatalog
    from urtlog.registry import UnifiedRegistry
    from urtlog.security import UrnVault
    from urtlog.server import UrtServiceFacade, build_rest_server

    state_dir = tmp_path / "urtlog"
    with UrtLogStore(state_dir) as store, UnifiedRegistry(state_dir, policy=store.policy) as reg:
        facade = UrtServiceFacade(store, UrnVault(state_dir / "vault", policy=store.policy), reg, PolyglotUriCatalog())
        srv = build_rest_server(facade, host="127.0.0.1", port=0, default_ctx=_ctx())
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            body = json.dumps({
                "subject_event_id": "run-rest-1",
                "target_urn": "urn:uritime:pr:autogrammar/doql:13",
                "repository": "autogrammar/doql",
                "outcome": "blocked",
                "executor": "codex",
                "duration_ms": 4200,
                "reason_code": "USER_CLONERD_DEPENDENCY_DRIFT",
            }).encode("utf-8")
            req = Request(f"http://127.0.0.1:{port}/v1/evaluation/record", data=body, headers={"Content-Type": "application/json"}, method="POST")
            with urlopen(req, timeout=5) as resp:
                rec = json.loads(resp.read().decode("utf-8"))
            assert rec["recorded"] is True
            assert rec["evaluation"]["failure_class"] == "env_drift"

            with urlopen(f"http://127.0.0.1:{port}/v1/evaluation/circuit-breaker?target_urn=urn:uritime:pr:autogrammar/doql:13&repository=autogrammar/doql", timeout=5) as resp:
                cb = json.loads(resp.read().decode("utf-8"))
            assert cb["tripped"] is True
            assert cb["allow_retry"] is False
            assert cb["recommended_action"] == "park_external_blocker"

            try:
                urlopen(f"http://127.0.0.1:{port}/v1/evaluation/circuit-breaker", timeout=5)
                raise AssertionError("expected HTTPError 400 when target_urn missing")
            except HTTPError as err:
                assert err.code == 400

            with urlopen(f"http://127.0.0.1:{port}/v1/evaluation/scorecard?repository=autogrammar/doql", timeout=5) as resp:
                sc = json.loads(resp.read().decode("utf-8"))
            assert sc["recommended_order"] == ["codex"]
        finally:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=2)


def test_mcp_evaluation_tools_roundtrip(tmp_path):
    import json
    from urtlog.adapters import PolyglotUriCatalog
    from urtlog.registry import UnifiedRegistry
    from urtlog.security import UrnVault
    from urtlog.server import UrtMcpServer, UrtServiceFacade

    state_dir = tmp_path / "urtlog"
    with UrtLogStore(state_dir) as store, UnifiedRegistry(state_dir, policy=store.policy) as reg:
        mcp = UrtMcpServer(
            UrtServiceFacade(store, UrnVault(state_dir / "vault", policy=store.policy), reg, PolyglotUriCatalog()),
            _ctx(),
        )
        tools = {t["name"] for t in mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]}
        assert {"urtlog_eval_record", "urtlog_eval_breaker", "urtlog_eval_scorecard"}.issubset(tools)

        rec = mcp.handle_request({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "urtlog_eval_record",
                "arguments": {
                    "subject_event_id": "run-mcp-1",
                    "target_urn": "urn:uritime:pr:maskservice/update:417",
                    "repository": "maskservice/update",
                    "outcome": "blocked",
                    "executor": "codex",
                    "reason_code": "INVALID_LEASE",
                },
            },
        })["result"]["structuredContent"]
        assert rec["recorded"] is True
        assert rec["evaluation"]["next_action"] == "run_deterministic_repair"

        brk = mcp.handle_request({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "urtlog_eval_breaker",
                "arguments": {"target_urn": "urn:uritime:pr:maskservice/update:417", "repository": "maskservice/update"},
            },
        })["result"]["structuredContent"]
        assert brk["tripped"] is True
        assert brk["recommended_action"] == "run_deterministic_repair"

        card = mcp.handle_request({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "urtlog_eval_scorecard", "arguments": {"repository": "maskservice/update"}},
        })["result"]["structuredContent"]
        assert card["recommended_order"] == ["codex"]


def test_cli_evaluation_subcommands(tmp_path, capsys):
    import json
    from urtlog.cli import main

    state_dir = tmp_path / "urtlog"
    assert main([
        "--state", str(state_dir), "--principal", "heyasa",
        "eval-record",
        "--subject-event-id", "run-cli-1",
        "--target-urn", "urn:uritime:pr:heyasa/heyasa:1141",
        "--repository", "heyasa/heyasa",
        "--outcome", "blocked",
        "--executor", "codex",
        "--duration-ms", "1500",
        "--reason-code", "HEYASA_GOAL_DELIVERY_POLICY_REQUIRED",
    ]) == 0
    rec = json.loads(capsys.readouterr().out)
    assert rec["recorded"] is True
    assert rec["evaluation"]["failure_class"] == "policy_conflict"

    assert main([
        "--state", str(state_dir), "--principal", "heyasa",
        "eval-breaker",
        "--target-urn", "urn:uritime:pr:heyasa/heyasa:1141",
        "--repository", "heyasa/heyasa",
    ]) == 0
    brk = json.loads(capsys.readouterr().out)
    assert brk["tripped"] is True
    assert brk["recommended_action"] == "escalate_owner"

    assert main([
        "--state", str(state_dir), "--principal", "heyasa",
        "eval-scorecard", "--repository", "heyasa/heyasa",
    ]) == 0
    sc = json.loads(capsys.readouterr().out)
    assert sc["recommended_order"] == ["codex"]


def test_classify_failure_class_covers_code2dsl_lock_and_quarantine_blockers():
    assert classify_failure_class("CODING-CONTEXT-BUDGET-EXCEEDED") == "policy_conflict"
    assert (
        classify_failure_class("codex_exec_failed", "code2dsl single record exceeds query budget")
        == "policy_conflict"
    )
    assert (
        classify_failure_class("Work-start checker is not pinned by the local adoption lock")
        == "env_drift"
    )
    assert classify_failure_class("CODING-QUARANTINE-BRANCH-OCCUPIED") == "state_corruption"


def test_circuit_breaker_trips_on_total_zero_progress_streak_across_fingerprints(tmp_path):
    target_urn = "urn:uritime:coding-agent:ticket:subactor-coding-agent:PLF-30918"
    base_us = 1_795_640_000_000_000
    with UrtLogStore(tmp_path / "urtlog") as store:
        ctx = _ctx()
        attempts = [
            ("run-1", "CODING-EXECUTION-FAILED", ""),
            ("run-2", "CODING-EXECUTION-FAILED", ""),
            ("run-3", "CODING-EXECUTION-FAILED", "timeout"),
        ]
        for idx, (event_id, reason_code, detail) in enumerate(attempts):
            ev = build_operation_evaluation(
                subject_event_id=event_id,
                target_urn=target_urn,
                repository="subactor/coding-agent",
                outcome="failed",
                executor="codex",
                duration_ms=30_000.0,
                progress_delta=0,
                state_clean=True,
                reason_code=reason_code,
                detail=detail,
            )
            record_operation_evaluation(
                store, ev, owner_principal="heyasa", at_us=base_us + (idx + 1) * 10_000
            )

        verdict = evaluate_circuit_breaker(
            store,
            ctx,
            target_urn=target_urn,
            repository="subactor/coding-agent",
            now_us=base_us + 50_000,
        )
        assert verdict["tripped"] is True
        assert verdict["allow_retry"] is False
        assert verdict["consecutive_zero_progress_repeats"] == 1
        assert verdict["total_zero_progress_streak"] == 3
        assert verdict["reason"] == "total_zero_progress_limit_reached:3"
        assert verdict["recommended_action"] == "escalate_owner"

        ok = build_operation_evaluation(
            subject_event_id="run-4",
            target_urn=target_urn,
            repository="subactor/coding-agent",
            outcome="succeeded",
            executor="codex",
            duration_ms=20_000.0,
            progress_delta=1,
            state_clean=True,
        )
        record_operation_evaluation(store, ok, owner_principal="heyasa", at_us=base_us + 60_000)
        reset = evaluate_circuit_breaker(
            store,
            ctx,
            target_urn=target_urn,
            repository="subactor/coding-agent",
            now_us=base_us + 70_000,
        )
        assert reset["tripped"] is False
        assert reset["allow_retry"] is True
        assert reset["total_zero_progress_streak"] == 0


def test_succeeded_with_ok_reason_code_keeps_failure_class_none_and_empty_fingerprint():
    ev = build_operation_evaluation(
        subject_event_id="run-ok",
        target_urn="urn:uritime:ticket:test:1",
        outcome="succeeded",
        executor="codex",
        duration_ms=100.0,
        reason_code="ok",
    )
    assert ev.failure_class == "none"
    assert ev.failure_fingerprint == ""
    assert ev.next_action == "complete"


def test_classify_failure_class_covers_willman_adapter_blockers():
    cases = [
        (
            "Primary checkout HEAD differs from refs/remotes/origin/main; reconcile the primary checkout before planning",
            "state_corruption",
        ),
        (
            "Primary checkout is dirty; preserve existing work",
            "state_corruption",
        ),
        (
            "Project plan adapter exited 1; diagnostic: project_plan_existing_work_requires_reconciliation; reconcile this request before retry",
            "state_corruption",
        ),
        (
            "Project intake adapter exited 1; diagnostic: project_intake_refused:observe,project_observation_errors; reconcile this request before retry",
            "state_corruption",
        ),
        (
            "Project plan adapter exited 1; diagnostic: project_plan_target_unavailable:selected_issue_blocked; reconcile this request before retry",
            "policy_conflict",
        ),
        (
            "Project plan adapter exited 1; diagnostic: project_plan_refusal:scope_exceeds_budget; reconcile this request before retry",
            "policy_conflict",
        ),
        (
            "Planned paths must be exact owned implementation files",
            "policy_conflict",
        ),
    ]
    for msg, expected in cases:
        assert classify_failure_class(msg) == expected


def test_compute_failure_fingerprint_normalizes_volatile_tokens():
    fp_a = compute_failure_fingerprint(
        repository="heyasa/willman",
        target_urn="urn:uritime:issue:heyasa/willman:639",
        failure_class="policy_conflict",
        reason_code="Project plan adapter exited 1; diagnostic: project_plan_target_unavailable:selected_issue_blocked; reconcile this request before retry (job deadline: 1795891208",
    )
    fp_b = compute_failure_fingerprint(
        repository="heyasa/willman",
        target_urn="urn:uritime:issue:heyasa/willman:639",
        failure_class="policy_conflict",
        reason_code="Project plan adapter exited 1; diagnostic: project_plan_target_unavailable:selected_issue_blocked; reconcile this request before retry (job deadline: 1795851719",
    )
    assert fp_a == fp_b

    fp_budget_a = compute_failure_fingerprint(
        repository="heyasa/willman",
        target_urn="urn:uritime:issue:heyasa/willman:639",
        failure_class="policy_conflict",
        reason_code="Project plan adapter exited 1; diagnostic: project_plan_refusal:scope_exceeds_budget; reconcile this request before retry (job deadline: 1795850990.31, planning",
    )
    fp_budget_b = compute_failure_fingerprint(
        repository="heyasa/willman",
        target_urn="urn:uritime:issue:heyasa/willman:639",
        failure_class="policy_conflict",
        reason_code="Project plan adapter exited 1; diagnostic: project_plan_refusal:scope_exceeds_budget; reconcile this request before retry (job deadline: 1795836642.58, planning",
    )
    assert fp_budget_a == fp_budget_b
    assert fp_a != fp_budget_a

    fp_iso_a = compute_failure_fingerprint(
        repository="heyasa/willman",
        target_urn="urn:uritime:pr:heyasa/willman:1",
        failure_class="transient_infra",
        reason_code="timeout at 2026-11-28T18:01:02.123Z run 550e8400-e29b-41d4-a716-446655440000 commit deadbeef1234",
    )
    fp_iso_b = compute_failure_fingerprint(
        repository="heyasa/willman",
        target_urn="urn:uritime:pr:heyasa/willman:1",
        failure_class="transient_infra",
        reason_code="timeout at 2026-11-28t19:22:33+01:00 run 12345678-1234-1234-1234-1234567890ab commit 0f275078aa9001c8143a0e90513b81dee8782630",
    )
    assert fp_iso_a == fp_iso_b

    fp_clean_a = compute_failure_fingerprint(
        repository="subactor/coding-agent",
        target_urn="urn:uritime:pr:subactor/coding-agent:384",
        failure_class="code_defect",
        reason_code="tests_failed",
    )
    fp_clean_b = compute_failure_fingerprint(
        repository="subactor/coding-agent",
        target_urn="urn:uritime:pr:subactor/coding-agent:384",
        failure_class="code_defect",
        reason_code="lint_failed",
    )
    assert fp_clean_a != fp_clean_b


def test_circuit_breaker_trips_across_different_job_deadlines(tmp_path):
    target_urn = "urn:uritime:willman:issue-639"
    base_us = 1_795_850_000_000_000
    with UrtLogStore(tmp_path / "urtlog") as store:
        ctx = _ctx()
        for idx, deadline in enumerate(("1795891208", "1795851719")):
            ev = build_operation_evaluation(
                subject_event_id=f"willman-run-{idx}",
                target_urn=target_urn,
                repository="heyasa/willman",
                outcome="blocked",
                executor="willman",
                duration_ms=45_000.0,
                progress_delta=0,
                state_clean=True,
                reason_code=(
                    "Project plan adapter exited 1; diagnostic: "
                    "project_plan_target_unavailable:selected_issue_blocked; "
                    f"reconcile this request before retry (job deadline: {deadline}"
                ),
            )
            record_operation_evaluation(store, ev, owner_principal="heyasa", at_us=base_us + idx * 10_000)

        verdict = evaluate_circuit_breaker(
            store,
            ctx,
            target_urn=target_urn,
            repository="heyasa/willman",
            now_us=base_us + 20_000,
        )
        assert verdict["consecutive_zero_progress_repeats"] == 2
        assert verdict["tripped"] is True
        assert verdict["allow_retry"] is False


def test_shs_policy_blocked_outcome_escalates_owner():
    ev = build_operation_evaluation(
        subject_event_id="shs-watch-abc-b0",
        target_urn="urn:uritime:shs:blocker:needs-delivery-profile",
        repository="heyasa/self-healing-sandboxes",
        outcome="blocked",
        executor="shs:watchdog",
        duration_ms=100.0,
        progress_delta=0,
        state_clean=True,
        reason_code="shs_blocked:needs_delivery_profile",
    )
    assert ev.failure_class == "policy_conflict"
    assert ev.next_action == "escalate_owner"


def test_closed_and_merged_issue_targets_trip_circuit_breaker_as_policy_conflict(tmp_path):
    reasons = [
        ("urn:uritime:willman:heyasa/willman:issue-816", "ISSUE_CLOSED: Selected GitHub issue is closed"),
        (
            "urn:uritime:willman:heyasa/willman:issue-820",
            "diagnostic: project_plan_target_unavailable:selected_issue_source_merged; selected issue source is already merged",
        ),
    ]
    base_us = 1_795_900_000_000_000
    with UrtLogStore(tmp_path / "urtlog") as store:
        ctx = _ctx()
        for idx, (target_urn, reason_code) in enumerate(reasons):
            ev = build_operation_evaluation(
                subject_event_id=f"willman-closed-{idx}",
                target_urn=target_urn,
                repository="heyasa/willman",
                outcome="blocked",
                executor="willman",
                duration_ms=250.0,
                progress_delta=0,
                state_clean=True,
                reason_code=reason_code,
            )
            assert ev.failure_class == "policy_conflict"
            assert ev.next_action == "escalate_owner"
            record_operation_evaluation(store, ev, owner_principal="heyasa", at_us=base_us + idx * 10_000)

            verdict = evaluate_circuit_breaker(
                store,
                ctx,
                target_urn=target_urn,
                repository="heyasa/willman",
                now_us=base_us + idx * 10_000 + 5_000,
            )
            assert verdict["tripped"] is True
            assert verdict["allow_retry"] is False
            assert verdict["recommended_action"] == "escalate_owner"
            assert verdict["latest_failure_class"] == "policy_conflict"


def test_record_operation_evaluation_is_idempotent_across_timestamp_and_duration_retries(tmp_path):
    base_us = 1_795_950_000_000_000
    target_urn = "urn:uritime:willman:semcod/fixos:issue-248"
    with UrtLogStore(tmp_path / "urtlog") as store:
        ctx = _ctx()
        ev1 = build_operation_evaluation(
            subject_event_id="ee296161-9065-4d1e-91df-94b5d74c5dd1",
            target_urn=target_urn,
            repository="semcod/fixos",
            outcome="succeeded",
            executor="willman",
            duration_ms=19_350.0,
            progress_delta=1,
            state_clean=True,
        )
        ev2_retry = build_operation_evaluation(
            subject_event_id="ee296161-9065-4d1e-91df-94b5d74c5dd1",
            target_urn=target_urn,
            repository="semcod/fixos",
            outcome="succeeded",
            executor="willman",
            duration_ms=22_865.0,
            progress_delta=1,
            state_clean=True,
        )
        rec1 = record_operation_evaluation(store, ev1, owner_principal="willman", actor="willman", at_us=base_us)
        rec2 = record_operation_evaluation(
            store, ev2_retry, owner_principal="willman", actor="willman", at_us=base_us + 30_000_000
        )
        assert rec1.event_id == rec2.event_id

        sc = executor_scorecard(store, ctx, repository="semcod/fixos", now_us=base_us + 40_000_000)
        assert len(sc["executors"]) == 1
        assert sc["executors"][0]["attempts"] == 1
        assert sc["executors"][0]["succeeded"] == 1

        # Transitioning the same subject_event_id from blocked -> succeeded produces a distinct event_id.
        ev_blocked = build_operation_evaluation(
            subject_event_id="ee296161-9065-4d1e-91df-94b5d74c5dd1",
            target_urn=target_urn,
            repository="semcod/fixos",
            outcome="blocked",
            executor="willman",
            duration_ms=5_000.0,
            progress_delta=0,
            state_clean=True,
            reason_code="Project observe adapter exited 143",
        )
        rec_blocked = record_operation_evaluation(
            store, ev_blocked, owner_principal="willman", actor="willman", at_us=base_us + 35_000_000
        )
        assert rec_blocked.event_id != rec1.event_id
        sc_after = executor_scorecard(store, ctx, repository="semcod/fixos", now_us=base_us + 40_000_000)
        assert sc_after["executors"][0]["attempts"] == 2

        # Distinct attempts on the same failing target still accumulate and trip the circuit breaker.
        fail_urn = "urn:uritime:ticket:autogrammar/doql:retry-test"
        for idx in range(2):
            ev_fail = build_operation_evaluation(
                subject_event_id=f"attempt-{idx}",
                target_urn=fail_urn,
                repository="autogrammar/doql",
                outcome="failed",
                executor="codex",
                duration_ms=1_000.0 + idx * 500.0,
                progress_delta=0,
                state_clean=True,
                reason_code="tests_failed",
            )
            record_operation_evaluation(store, ev_fail, owner_principal="heyasa", at_us=base_us + idx * 10_000_000)
        verdict = evaluate_circuit_breaker(store, ctx, target_urn=fail_urn, repository="autogrammar/doql", now_us=base_us + 30_000_000)
        assert verdict["tripped"] is True
        assert verdict["consecutive_zero_progress_repeats"] == 2


def test_reserved_ownership_and_snapshot_changed_trip_breaker_as_state_corruption(tmp_path):
    cases = [
        (
            "urn:uritime:willman:wellmanifest/new-project:issue-60",
            "wellmanifest/new-project",
            "Project has reserved work or unresolved ownership: pending-delta; reconcile before retry",
        ),
        (
            "urn:uritime:willman:subactor/subllm:issue-172",
            "subactor/subllm",
            "Project plan adapter exited 1; diagnostic: project_plan_snapshot_changed; reconcile this request before retry",
        ),
    ]
    base_us = 1_795_980_000_000_000
    with UrtLogStore(tmp_path / "urtlog") as store:
        ctx = _ctx()
        for idx, (target_urn, repository, reason_code) in enumerate(cases):
            ev = build_operation_evaluation(
                subject_event_id=f"willman-state-{idx}",
                target_urn=target_urn,
                repository=repository,
                outcome="blocked",
                executor="willman",
                duration_ms=400.0,
                progress_delta=0,
                state_clean=True,
                reason_code=reason_code,
            )
            assert ev.failure_class == "state_corruption"
            assert ev.next_action == "run_deterministic_repair"
            record_operation_evaluation(store, ev, owner_principal="willman", at_us=base_us + idx * 10_000)

            verdict = evaluate_circuit_breaker(
                store,
                ctx,
                target_urn=target_urn,
                repository=repository,
                now_us=base_us + idx * 10_000 + 5_000,
            )
            assert verdict["tripped"] is True
            assert verdict["allow_retry"] is False
            assert verdict["recommended_action"] == "run_deterministic_repair"
            assert verdict["latest_failure_class"] == "state_corruption"


def test_circuit_breaker_uses_most_recent_window_when_exceeding_query_limit(tmp_path):
    base_us = 1_795_990_000_000_000
    target_urn = "urn:uritime:ticket:tellmesh/uri3:005"
    with UrtLogStore(tmp_path / "urtlog") as store:
        ctx = _ctx()
        for idx in range(203):
            ev_ok = build_operation_evaluation(
                subject_event_id=f"ok-{idx}",
                target_urn=target_urn,
                repository="tellmesh/uri3",
                outcome="succeeded",
                executor="codex",
                duration_ms=1000.0,
                progress_delta=1,
                state_clean=True,
            )
            record_operation_evaluation(store, ev_ok, owner_principal="heyasa", at_us=base_us + idx * 1000)

        for idx in range(2):
            ev_fail = build_operation_evaluation(
                subject_event_id=f"fail-{idx}",
                target_urn=target_urn,
                repository="tellmesh/uri3",
                outcome="failed",
                executor="codex",
                duration_ms=1000.0,
                progress_delta=0,
                state_clean=True,
                reason_code="tests_failed",
                detail="regression after prior successes",
            )
            record_operation_evaluation(store, ev_fail, owner_principal="heyasa", at_us=base_us + (203 + idx) * 1000)

        verdict = evaluate_circuit_breaker(
            store,
            ctx,
            target_urn=target_urn,
            repository="tellmesh/uri3",
            now_us=base_us + 300_000,
        )
        assert verdict["tripped"] is True
        assert verdict["allow_retry"] is False
        assert verdict["consecutive_zero_progress_repeats"] == 2
        assert verdict["recommended_action"] == "change_strategy"


def _state_corruption_evaluation(target_urn: str, subject_event_id: str):
    return build_operation_evaluation(
        subject_event_id=subject_event_id,
        target_urn=target_urn,
        repository="heyasa/willmux",
        outcome="blocked",
        executor="willman",
        duration_ms=60_000.0,
        progress_delta=0,
        state_clean=False,
        diagnosis_accurate=False,
        reason_code="project_plan_existing_work_requires_reconciliation",
    )


def test_reconcile_record_allows_exactly_one_retry(tmp_path):
    target_urn = "urn:uritime:willman:heyasa/willmux:issue-307"
    base_us = 1_795_640_000_000_000
    with UrtLogStore(tmp_path / "urtlog") as store:
        ctx = _ctx()
        first = record_operation_evaluation(
            store, _state_corruption_evaluation(target_urn, "run-1"),
            owner_principal="heyasa", at_us=base_us + 10_000,
        )
        tripped = evaluate_circuit_breaker(
            store, ctx, target_urn=target_urn, repository="heyasa/willmux", now_us=base_us + 20_000,
        )
        assert tripped["tripped"] is True
        assert tripped["allow_retry"] is False
        assert tripped["latest_failure_class"] == "state_corruption"

        reconcile = record_circuit_breaker_reconcile(
            store, target_urn=target_urn,
            evidence=".subactor/recovery/ticket-685-abandoned-20261204/ABANDONMENT.json",
            supersedes=first.event_id, owner_principal="heyasa",
            repository="heyasa/willmux", at_us=base_us + 30_000,
        )
        assert reconcile.source == RECONCILE_SOURCE
        assert reconcile.metadata["schema"] == RECONCILE_SCHEMA
        assert reconcile.metadata["supersedes"] == first.event_id
        assert reconcile.metadata["evidence"].endswith("ABANDONMENT.json")

        allowed = evaluate_circuit_breaker(
            store, ctx, target_urn=target_urn, repository="heyasa/willmux", now_us=base_us + 40_000,
        )
        assert allowed["tripped"] is True, "the failure stays visible, only the retry is permitted"
        assert allowed["allow_retry"] is True
        assert allowed["reason"] == "reconciled_override"
        assert allowed["recommended_action"] == "retry"

        # The retry fails the same way: its evaluation consumes the override.
        record_operation_evaluation(
            store, _state_corruption_evaluation(target_urn, "run-2"),
            owner_principal="heyasa", at_us=base_us + 50_000,
        )
        consumed = evaluate_circuit_breaker(
            store, ctx, target_urn=target_urn, repository="heyasa/willmux", now_us=base_us + 60_000,
        )
        assert consumed["allow_retry"] is False
        assert consumed["reason"] == "non_retryable_failure_class:state_corruption"


def test_reconcile_record_refuses_unbounded_inputs(tmp_path):
    with UrtLogStore(tmp_path / "urtlog") as store:
        with pytest.raises(ValueError, match="target_urn"):
            record_circuit_breaker_reconcile(
                store, target_urn="not-a-urn", evidence="ok", supersedes="eval-1",
                owner_principal="heyasa",
            )
        with pytest.raises(ValueError, match="evidence"):
            record_circuit_breaker_reconcile(
                store, target_urn="urn:uritime:willman:a:b", evidence="line\nbreak",
                supersedes="eval-1", owner_principal="heyasa",
            )
        with pytest.raises(ValueError, match="supersedes"):
            record_circuit_breaker_reconcile(
                store, target_urn="urn:uritime:willman:a:b", evidence="ok",
                supersedes="bad id\n", owner_principal="heyasa",
            )
