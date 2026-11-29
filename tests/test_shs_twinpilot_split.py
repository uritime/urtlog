"""Split and facade compatibility tests for shs_adapter and twinpilot_adapter."""
from __future__ import annotations

import ast
from pathlib import Path

from urtlog import shs_twinpilot
from urtlog.shs_adapter import adapt_shs_incidents
from urtlog.twinpilot_adapter import adapt_twinpilot_observations


def test_shs_twinpilot_facade_identity_and_acyclic_dag() -> None:
    assert shs_twinpilot.adapt_shs_incidents is adapt_shs_incidents
    assert shs_twinpilot.adapt_twinpilot_observations is adapt_twinpilot_observations

    src_dir = Path(__file__).resolve().parents[1] / "src" / "urtlog"
    for mod, forbidden in (("shs_adapter.py", {"shs_twinpilot", "twinpilot_adapter"}), ("twinpilot_adapter.py", {"shs_twinpilot"})):
        tree = ast.parse((src_dir / mod).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module in forbidden:
                raise AssertionError(f"{mod} unexpectedly imports .{node.module}")


def test_split_adapters_roundtrip() -> None:
    shs_records = adapt_shs_incidents({
        "incidents": [{
            "id": "inc-split-1",
            "status": "resolved",
            "opened": "2026-11-29T18:00:00Z",
            "closed": "2026-11-29T18:01:00Z",
            "reporter": "media",
            "target": "http://127.0.0.1:8080/health?probe=liveness",
            "signature": "liveness:unresponsive",
            "attempts": [],
        }]
    })
    assert len(shs_records) == 1
    assert shs_records[0].status == "succeeded"

    tp_records = adapt_twinpilot_observations({
        "schema": "twinpilot.observations/v1",
        "events": [{
            "event_id": "tp-0123456789abcdef",
            "run": "run-1",
            "at_us": 1_700_000_000_000_000,
            "source": "proc://twinpilot/browser/navigate",
            "target": "https://example.com/path?q=1",
            "executor": "twinpilot:worker",
            "status": "succeeded",
            "sensor": {"http_status": 200},
            "record_sha256": "a" * 64,
            "inputs": [],
            "outputs": [],
        }],
    })
    assert len(tp_records) == 1
    assert tp_records[0].status == "succeeded"
