"""Unit coverage and AST CC checks for decomposed resource_access helpers."""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace

from urtlog.dsl import format_utc_us
from urtlog.resource_access import (
    MCP_DETAIL_REF,
    _add_catalog_resource,
    _build_non_secret_registry_resource,
    _classify_registry_entry,
    _export_registry_entry,
    _export_uribus_handlers,
    _parse_entry_expiry,
)


def _cc_func(node: ast.AST) -> int:
    score = 1
    for child in ast.walk(node):
        if isinstance(
            child,
            (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.IfExp, ast.Assert),
        ):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += len(child.values) - 1
        elif isinstance(child, ast.comprehension):
            score += 1 + len(child.ifs)
        elif isinstance(child, ast.match_case):
            score += 1
    return score


def test_resource_access_helpers_cyclomatic_complexity_budget():
    path = Path(__file__).resolve().parents[1] / "src" / "urtlog" / "resource_access.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    fns = {
        node.name: _cc_func(node)
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert fns["export_resource_access_catalog"] <= 6
    for name in (
        "_add_catalog_resource",
        "_export_poa_candidate",
        "_export_poa_operations",
        "_export_uribus_handlers",
        "_parse_entry_expiry",
        "_classify_registry_entry",
        "_build_non_secret_registry_resource",
        "_export_registry_entry",
        "_export_registry_rows",
    ):
        assert fns[name] <= 10


def test_add_parse_expiry_classify_and_build_helpers():
    resources: dict[tuple[str, str], dict] = {}
    skipped = {"mutating": 0, "unsafe_address": 0, "expired": 0, "limit": 0}
    item1 = {"kind": "operation", "address": "proc://uribus/system/ping"}
    item2 = {"kind": "operation", "address": "proc://uribus/decision/d1"}
    _add_catalog_resource(resources, skipped, item1, limit=1)
    _add_catalog_resource(resources, skipped, item1, limit=1)
    _add_catalog_resource(resources, skipped, item2, limit=1)
    assert len(resources) == 1 and skipped["limit"] == 1

    now = 1_765_000_000_000_000
    assert _parse_entry_expiry({}, now) == (None, False)
    assert _parse_entry_expiry({"expires_at": "not-a-date"}, now) == (None, True)
    assert _parse_entry_expiry({"expires_at": format_utc_us(now - 1_000_000)}, now)[1] is True
    exp, bad = _parse_entry_expiry({"expires_at": format_utc_us(now + 60_000_000)}, now)
    assert not bad and exp == now + 60_000_000

    assert _classify_registry_entry({"kind": "uri", "metadata": {"kind": "proc"}}, "proc://a/b", ["read"]) == ("operation", "proc", False)
    assert _classify_registry_entry({"kind": "url", "available": True}, "https://example.com/h", ["read"]) == ("service", "https-endpoint", True)
    assert _classify_registry_entry({"kind": "urn", "metadata": {"device_id": "vm1"}, "available": True}, "urn:x:dev:1", ["read"]) == ("device", "tellmesh-device", True)
    assert _classify_registry_entry({"kind": "urn", "system": "demo", "available": True}, "urn:x:data:1", ["read"]) == ("data-source", "demo-urn", True)

    built = _build_non_secret_registry_resource(
        {"kind": "url", "revision": "observed", "available": True, "metadata": {"inputSchema": {}}},
        "https://example.com/h",
        now,
        None,
        ["read"],
        now,
    )
    assert built["provenance"]["mode"] == "discovered"
    assert built["invocable"] is False
    assert MCP_DETAIL_REF in built["detailRefs"]


def test_export_registry_entry_and_uribus_handlers_helpers():
    now = 1_765_000_000_000_000
    resources: dict[tuple[str, str], dict] = {}
    skipped = {"mutating": 0, "unsafe_address": 0, "expired": 0, "limit": 0}

    _export_registry_entry({"address": "bad space"}, updated={}, now=now, limit=10, resources=resources, skipped=skipped)
    _export_registry_entry({"kind": "urn", "sensitivity": "secret", "address": "urn:demo:sec:1", "owner": "uritime/urtlog"}, updated={}, now=now, limit=10, resources=resources, skipped=skipped)
    _export_registry_entry({"kind": "uri", "address": "proc://demo/write/v1", "effects": ["write"]}, updated={}, now=now, limit=10, resources=resources, skipped=skipped)
    assert skipped == {"mutating": 1, "unsafe_address": 1, "expired": 0, "limit": 0}
    assert ("credential-ref", "vault://uritime.urtlog/urn:demo:sec:1") in resources

    bus = SimpleNamespace(status=lambda: {"handlers": ["proc://uribus/sql/query", "proc://uribus/system/ping", "proc://bad/*", "proc://unknown/write"]})
    bus_resources: dict[tuple[str, str], dict] = {}
    bus_skipped = {"mutating": 0, "unsafe_address": 0, "expired": 0, "limit": 0}
    _export_uribus_handlers(bus, now=now, limit=1, resources=bus_resources, skipped=bus_skipped)
    assert ("operation", "proc://uribus/system/ping") in bus_resources
    assert bus_skipped["unsafe_address"] == 1
