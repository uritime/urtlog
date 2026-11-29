"""Split and facade compatibility tests for `ingest_adapters` and `polyglot_catalog`."""
from __future__ import annotations

import ast
from pathlib import Path

from urtlog import adapters
from urtlog.ingest_adapters import adapt_diagit_findings
from urtlog.polyglot_catalog import PolyglotUriCatalog, ResolvedCapability
from urtlog.shs_twinpilot import adapt_shs_incidents


def test_adapters_facade_identity_and_acyclic_dag() -> None:
    assert adapters.adapt_diagit_findings is adapt_diagit_findings
    assert adapters.PolyglotUriCatalog is PolyglotUriCatalog
    assert adapters.ResolvedCapability is ResolvedCapability
    assert adapters.adapt_shs_incidents is adapt_shs_incidents

    src_dir = Path(__file__).resolve().parents[1] / "src" / "urtlog"
    for mod, forbidden in (
        ("ingest_adapters.py", {"adapters", "polyglot_catalog"}),
        ("polyglot_catalog.py", {"adapters", "ingest_adapters"}),
    ):
        tree = ast.parse((src_dir / mod).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module in forbidden:
                raise AssertionError(f"{mod} unexpectedly imports .{node.module}")


def test_adapters_split_roundtrip() -> None:
    records = adapt_diagit_findings(
        {"findings": [{"id": "f1", "severity": "error", "path": "a.py", "summary": "boom"}]},
        fallback_ts_us=1_700_000_000_000_000,
    )
    assert len(records) == 1
    assert records[0].status == "failed"

    cap = PolyglotUriCatalog().resolve("proc://demo/svc/ping")
    assert cap.runtime == "dockuri"
    assert cap.target == "demo:svc.ping"
