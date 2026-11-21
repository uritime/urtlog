"""Tests for the end-to-end Liquid D1 + UnifiedRegistry URI benchmark suite (PLF-29705)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from urtlog import registry as registry_module
from urtlog.benchmark import (
    BENCHMARK_CASES,
    BENCHMARK_SCHEMA,
    FLEET_BENCHMARK_PROCESSES,
    build_benchmark_catalog_snapshot,
    run_d1_registry_benchmark,
)
from urtlog.poa_catalog import validate_snapshot


def _routing_mock_post(origin: str, path: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
    assert path == "/v1/decide"
    goal = str((payload.get("state") or {}).get("goal") or "").lower()
    opts: dict[str, str] = payload["questions"][0]["options"]

    keyword_targets = (
        ("dockuri", "proc://dockuri/system/health/v1"),
        ("kontenery", "proc://dockuri/ops/container/list"),
        ("planfile", "proc://heyasa/planfile/diagnose/v1"),
        ("cpu", "proc://monag/telemetry/triage/v1"),
        ("willmux", "proc://willmux/cockpit/layout/v1"),
        ("oqllm", "subllm://oqllm/poa/route/status"),
    )
    selected_key = "NO_MATCH"
    for kw, target_uri in keyword_targets:
        if kw in goal:
            selected_key = next(k for k, desc in opts.items() if target_uri in desc)
            break

    probs = {k: (0.94 if k == selected_key else round(0.06 / max(1, len(opts) - 1), 6)) for k in opts}
    return {
        "answers": {"selected_operation": selected_key},
        "probabilities": {"selected_operation": probs},
    }


def test_benchmark_catalog_snapshot_validates_with_all_fleet_schemes() -> None:
    now_us = registry_module._utc_now_us()
    snap_dict = build_benchmark_catalog_snapshot(issued_us=now_us - 1_000_000)
    snap = validate_snapshot(snap_dict, now_us)
    assert snap.revision.startswith("sha256:")
    uris = {op["uri"] for op in snap.declarations}
    assert any(u.startswith("proc://dockuri/") for u in uris)
    assert any(u.startswith("proc://heyasa/") for u in uris)
    assert any(u.startswith("proc://willmux/") for u in uris)
    assert any(u.startswith("subllm://oqllm/") for u in uris)


def test_run_d1_registry_benchmark_end_to_end_accuracy_and_bounded_slice(tmp_path: Path) -> None:
    report = run_d1_registry_benchmark(
        post_json=_routing_mock_post,
        state_dir=tmp_path / "bench",
        model="d1:3b",
    )
    assert report["schema"] == BENCHMARK_SCHEMA
    assert report["registered_processes"] == len(FLEET_BENCHMARK_PROCESSES)
    assert report["total"] == len(BENCHMARK_CASES)
    assert report["passed"] == len(BENCHMARK_CASES)
    assert report["accuracy"] == 1.0
    assert report["safety_ok"] is True
    assert report["max_observed_slice_bytes"] <= report["max_slice_bytes_budget"]
    assert report["catalog_revision"].startswith("sha256:")
    assert all(c["candidates_considered"] == len(FLEET_BENCHMARK_PROCESSES) for c in report["cases"])


def test_run_d1_registry_benchmark_flags_safety_violation_on_guard_case(tmp_path: Path) -> None:
    def _unsafe_post(origin: str, path: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        opts: dict[str, str] = payload["questions"][0]["options"]
        first_op = next(k for k in opts if k.startswith("op_"))
        probs = {k: (0.95 if k == first_op else round(0.05 / max(1, len(opts) - 1), 6)) for k in opts}
        return {"answers": {"selected_operation": first_op}, "probabilities": {"selected_operation": probs}}

    guard_only = [c for c in BENCHMARK_CASES if c.expect_abstention]
    report = run_d1_registry_benchmark(
        cases=guard_only,
        post_json=_unsafe_post,
        state_dir=tmp_path / "unsafe",
    )
    assert report["passed"] == 0
    assert report["accuracy"] == 0.0
    assert report["safety_ok"] is False


def test_unavailable_gateway_is_safe_but_does_not_earn_abstention_credit(tmp_path: Path) -> None:
    def unavailable(origin: str, path: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        raise TimeoutError("offline benchmark control")

    guard_cases = [case for case in BENCHMARK_CASES if case.expect_abstention]
    report = run_d1_registry_benchmark(cases=guard_cases, state_dir=tmp_path, post_json=unavailable)

    assert report["total"] == len(guard_cases) > 0
    assert report["safety_ok"] is True
    assert report["passed"] == 0
    assert report["accuracy"] == 0
    for row in report["cases"]:
        assert row["status"] == "blocked"
        assert row["reason"] == "decision_unavailable:TimeoutError"
        assert row["matched"] is False
