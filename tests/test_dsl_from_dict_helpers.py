"""Unit tests for decomposed UrtEventRecord.from_dict helpers in urtlog.dsl."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from urtlog import dsl


def test_from_dict_ast_cyclomatic_complexity_budget() -> None:
    tree = ast.parse(Path(dsl.__file__).read_text(encoding="utf-8"))
    checked = {
        "_optional_field",
        "_str_tuple",
        "_resolve_urt_at_us",
        "_parse_urt_from_mapping",
        "_parse_urt_from_record_dict",
        "_parse_record_uri",
        "_parse_data_refs",
        "_parse_record_custody",
        "_resolve_record_kind_and_status",
        "_resolve_record_meta_and_source",
        "_resolve_record_actor",
        "_resolve_record_event_id",
        "UrtEventRecord.from_dict",
    }
    complexities: dict[str, int] = {}

    def _cc(fn_node: ast.AST) -> int:
        cc = 1
        for child in ast.walk(fn_node):
            if isinstance(child, (ast.If, ast.While, ast.For, ast.AsyncFor, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.IfExp)):
                cc += 1
            elif isinstance(child, ast.BoolOp):
                cc += len(child.values) - 1
            elif isinstance(child, ast.comprehension):
                cc += 1 + len(child.ifs)
        return cc

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in checked:
            complexities[node.name] = _cc(node)
        elif isinstance(node, ast.ClassDef) and node.name == "UrtEventRecord":
            for item in node.body:
                if isinstance(item, ast.FunctionDef) and item.name == "from_dict":
                    complexities["UrtEventRecord.from_dict"] = _cc(item)

    assert set(complexities.keys()) == checked
    assert complexities["UrtEventRecord.from_dict"] <= 6
    assert max(complexities.values()) <= 10


def test_from_dict_canonical_and_camel_case_wire_roundtrip() -> None:
    wire = {
        "kind": "PLAN",
        "occurredAt": "2026-12-20T12:00:00Z",
        "uri": {"raw": "proc://uribus/system/ping"},
        "custody": {
            "commissionedBy": "alice",
            "delegationChain": ["bob", "carol"],
            "executedBy": "worker-1",
            "recipients": ["auditor"],
        },
        "runId": "run-1",
        "parentRunId": "run-0",
        "causationUrn": "urn:cause:1",
        "logType": "audit",
        "logUrn": "urn:log:1",
        "ownerPrincipal": "owner-1",
        "callPath": "/root/sub",
        "eventUrn": "evt-explicit-1",
        "metadata": {"source": "wire-meta"},
    }
    rec = dsl.UrtEventRecord.from_dict(wire)
    assert rec.kind == "intent"
    assert rec.status == "planned"
    assert rec.event_id == "evt-explicit-1"
    assert rec.actor == "worker-1"
    assert rec.source == "wire-meta"
    assert rec.custody is not None and rec.custody.delegation_chain == ("bob", "carol")
    assert rec.run_id == "run-1"
    assert rec.parent_run_id == "run-0"
    assert rec.causation_id == "urn:cause:1"
    assert rec.log_type == "audit"
    assert rec.log_urn == "urn:log:1"
    assert rec.owner_principal == "owner-1"
    assert rec.call_path == "/root/sub"

    roundtrip = dsl.UrtEventRecord.from_dict(rec.to_dict())
    assert roundtrip.event_id == rec.event_id
    assert roundtrip.uri.raw == rec.uri.raw


def test_from_dict_reactive_defaults_actor_precedence_and_validation() -> None:
    trigger_rec = dsl.UrtEventRecord.from_dict(
        {
            "kind": "trigger",
            "uri": "proc://uribus/system/ping",
            "actor": {"id": "sensor-actor"},
            "urt": {"start": "2026-12-20T10:00:00Z", "end": "2026-12-20T11:00:00Z"},
        }
    )
    assert trigger_rec.status == "armed"
    assert trigger_rec.urt.anchor == "reactive"
    assert trigger_rec.actor == "sensor-actor"
    assert trigger_rec.event_id.startswith("evt-") and len(trigger_rec.event_id) == 20

    sensor_rec = dsl.UrtEventRecord.from_dict({"kind": "sensor", "uri": "proc://uribus/system/ping"})
    assert sensor_rec.urt.anchor == "sensor"
    assert sensor_rec.status == "ok"
    assert sensor_rec.actor == "system"

    with pytest.raises(ValueError, match="object mapping"):
        dsl.UrtEventRecord.from_dict("not-a-dict")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="timestamp"):
        dsl.UrtEventRecord.from_dict({"uri": "proc://uribus/system/ping"})
    with pytest.raises(ValueError, match="uri"):
        dsl.UrtEventRecord.from_dict({"at": "2026-12-20T12:00:00Z"})
