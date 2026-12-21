"""Unit tests and AST complexity guards for urtlog.uribus_pilot helpers."""

from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path

from urtlog.uribus_pilot import (
    _build_terminal_log_entry,
    _empty_plan_to_log_metrics,
    _plan_matches_filters,
    _record_pending_plan,
    _record_settled_plan,
    _summarize_plan_to_log_metrics,
)


def _ast_cc(node: ast.FunctionDef) -> int:
    score = 1
    for child in ast.walk(node):
        if isinstance(
            child,
            (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.IfExp, ast.comprehension),
        ):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += len(child.values) - 1
        elif isinstance(child, ast.Match):
            score += len(child.cases)
    return score


def test_compute_plan_to_log_metrics_helpers_keep_low_complexity() -> None:
    path = Path(__file__).resolve().parents[1] / "src" / "urtlog" / "uribus_pilot.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    funcs = {n.name: _ast_cc(n) for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    assert funcs["compute_plan_to_log_metrics"] <= 8
    helpers = [
        "_empty_plan_to_log_metrics",
        "_build_terminal_log_entry",
        "_index_terminal_pilot_logs",
        "_plan_matches_filters",
        "_record_settled_plan",
        "_record_pending_plan",
        "_aggregate_plan_rows",
        "_summarize_plan_to_log_metrics",
    ]
    for name in helpers:
        assert funcs[name] <= 10, f"{name} exceeded CC budget: {funcs[name]}"


def test_empty_entry_and_filter_helpers() -> None:
    empty = _empty_plan_to_log_metrics(3600, "t1", "", 60)
    assert empty["schema"] == "uritime.uribus.plan-to-log-metrics/v1"
    assert empty["source"] is None and empty["plans_total"] == 0

    log_row = {"at_us": 2000, "err_code": "E_FAIL", "summary": "boom"}
    assert _build_terminal_log_entry(log_row, "failed", False) == ("failed", 2000, None, "[redacted]")
    assert _build_terminal_log_entry(log_row, "failed", True) == ("failed", 2000, "E_FAIL", "boom")

    row = {"event_id": "p1", "tenant_val": "acme"}
    assert _plan_matches_filters(row, True, exclude_plan_id="p1", tenant=None) is False
    assert _plan_matches_filters(row, False, exclude_plan_id=None, tenant="acme") is False
    assert _plan_matches_filters(row, False, exclude_plan_id=None, tenant="default") is True
    assert _plan_matches_filters(row, True, exclude_plan_id=None, tenant="acme") is True


def test_settled_pending_and_summary_helpers() -> None:
    counts: Counter[str] = Counter()
    blockers: Counter[str] = Counter()
    latencies: list[float] = []
    _record_settled_plan("succeeded", {"at_us": 1_000_000}, ("succeeded", 2_500_000, None, "ok"), counts, blockers, latencies)
    _record_settled_plan("failed", {"at_us": 1_000_000}, ("failed", 3_000_000, None, "timeout"), counts, blockers, latencies)
    assert counts["succeeded"] == 1 and counts["failed"] == 1
    assert blockers == Counter({"timeout": 1})
    assert latencies == [1500.0, 2000.0]

    pending_ids = [f"x{i}" for i in range(50)]
    _record_pending_plan("p-stale", {"at_us": 100}, 500_000_000, 10, counts, pending_ids)
    assert counts["pending"] == 1 and counts["stale"] == 1
    assert len(pending_ids) == 50

    summary = _summarize_plan_to_log_metrics(
        window_seconds=60,
        tenant=None,
        source="uribus",
        stale_after=10,
        plans_total=4,
        counts=counts,
        blocker_counts=blockers,
        latencies_ms=latencies,
        unsettled_plan_ids=["p-stale"],
    )
    assert summary["settled_total"] == 2
    assert summary["conversion_rate"] == 0.5
    assert summary["success_rate"] == 0.25
    assert summary["median_plan_to_log_ms"] == 2000.0
    assert summary["p95_plan_to_log_ms"] == 2000.0
