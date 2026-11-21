"""Tests for the end-to-end Liquid D1 + UnifiedRegistry URI benchmark suite (PLF-29705)."""
from __future__ import annotations

from pathlib import Path
import threading
from typing import Any

from urtlog import AccessContext, UrtClient
from urtlog import benchmark as benchmark_module
from urtlog import registry as registry_module
from urtlog.adapters import PolyglotUriCatalog
from urtlog.benchmark import (
    BENCHMARK_CASES,
    BENCHMARK_SCHEMA,
    FLEET_BENCHMARK_PROCESSES,
    FleetProcessSpec,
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


def test_benchmark_never_mutates_global_fetch_poa_catalog_across_threads(tmp_path: Path, monkeypatch) -> None:
    real_uri = "proc://sentinel/status/real"
    poisoned_uri = "proc://fixture/status/poisoned"
    sentinel_snapshot = build_benchmark_catalog_snapshot(
        (FleetProcessSpec(real_uri, "sentinel", "Trusted sentinel procedure"),)
    )
    sentinel_fetch = lambda _timeout: sentinel_snapshot
    monkeypatch.setattr(registry_module, "fetch_poa_catalog", sentinel_fetch)

    entered = threading.Event()
    release = threading.Event()
    orig_seed = benchmark_module._seed_isolated_benchmark_catalog
    errors: list[str] = []

    def gated_seed(db_path: Path, payload: dict[str, Any]) -> str:
        if threading.current_thread().name == "benchmark-worker":
            entered.set()
            if not release.wait(5):
                raise TimeoutError("benchmark seed gate timed out")
        return orig_seed(db_path, payload)

    monkeypatch.setattr(benchmark_module, "_seed_isolated_benchmark_catalog", gated_seed)

    def _run_bench() -> None:
        try:
            report = run_d1_registry_benchmark(
                cases=(),
                processes=(FleetProcessSpec(poisoned_uri, "fixture", "Poisoned benchmark procedure"),),
                state_dir=tmp_path / "bench",
            )
            assert report["registered_processes"] == 1
        except BaseException as exc:  # noqa: BLE001
            errors.append(repr(exc))

    worker = threading.Thread(target=_run_bench, name="benchmark-worker")
    worker.start()
    try:
        assert entered.wait(5)
        assert registry_module.fetch_poa_catalog is sentinel_fetch
        with UrtClient(tmp_path / "victim", source="fixture", repository="fixture/repo") as victim:
            revision = victim.registry.refresh_poa_catalog()
            assert revision == sentinel_snapshot["revision"]
            catalog = PolyglotUriCatalog()
            catalog.register_python(real_uri, lambda c, r: None, effects=("read",))
            catalog.register_python(poisoned_uri, lambda c, r: None, effects=("read",))
            rows = victim.registry.decision_candidates(
                AccessContext("heyasa", roles=frozenset({"assistant"})),
                catalog,
            )
            assert [r["address"] for r in rows] == [real_uri]
    finally:
        release.set()
        worker.join(timeout=10)

    assert not worker.is_alive()
    assert not errors
    assert registry_module.fetch_poa_catalog is sentinel_fetch
