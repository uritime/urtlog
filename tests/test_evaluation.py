"""Tests for closed-loop operation evaluation, failure circuit-breaker, and executor scorecard."""
from __future__ import annotations

from urtlog.evaluation import (
    EVALUATION_SOURCE,
    OPERATION_EVALUATION_SCHEMA,
    OperationEvaluation,
    build_operation_evaluation,
    classify_failure_class,
    compute_operation_score,
    evaluate_circuit_breaker,
    executor_scorecard,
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
    assert classify_failure_class("something_completely_novel") == "unknown"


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
