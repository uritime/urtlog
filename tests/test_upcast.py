"""LOG-002 versioned schema upcast chain regression tests."""
from __future__ import annotations

import copy

import pytest

from urtlog import UrtEventRecord
from urtlog.upcast import (
    CURRENT_RECORD_SCHEMA,
    MigrationStep,
    SchemaUpcastChain,
    UpcastError,
    default_record_chain,
    extract_schema,
)


def _v1_to_v2(record):
    result = copy.deepcopy(dict(record))
    result["schema"] = "test/v2"
    result["x"] = result.get("x", 0) + 1
    result["seen"] = [*result.get("seen", []), "v2"]
    return result


def _v2_to_v3(record):
    result = copy.deepcopy(dict(record))
    result["schema"] = "test/v3"
    result["x"] = result.get("x", 0) + 1
    result["seen"] = [*result.get("seen", []), "v3"]
    return result


def test_chained_upcast_is_deterministic_ordered_and_non_mutating():
    chain = SchemaUpcastChain(
        [
            MigrationStep("test/v1", "test/v2", _v1_to_v2),
            MigrationStep("test/v2", "test/v3", _v2_to_v3),
        ],
        current_schema="test/v3",
    )
    fixture = {"schema": "test/v1", "event_id": "e1", "x": 0}
    snapshot = copy.deepcopy(fixture)
    result = chain.upcast(fixture)
    assert fixture == snapshot
    assert result == {"schema": "test/v3", "event_id": "e1", "x": 2, "seen": ["v2", "v3"]}
    assert chain.upcast(fixture) == result
    report = chain.upcast_with_report(fixture)
    assert report["path"] == ["test/v1", "test/v2", "test/v3"]
    assert report["source_schema"] == "test/v1"
    assert report["target_schema"] == "test/v3"
    assert report["record"] == result
    assert chain.plan("test/v1") == ["test/v1", "test/v2", "test/v3"]
    passthrough = chain.upcast(result)
    assert passthrough == result and passthrough is not result
    resumed = SchemaUpcastChain([MigrationStep("test/v1", "test/v2", _v1_to_v2), MigrationStep("test/v2", "test/v3", _v2_to_v3)])
    assert resumed.upcast(fixture, target_schema="test/v2")["schema"] == "test/v2"


def test_missing_path_ambiguity_cycles_and_invalid_migrations_fail_closed():
    chain = SchemaUpcastChain([MigrationStep("test/v1", "test/v2", _v1_to_v2)])
    with pytest.raises(UpcastError):
        chain.upcast({"schema": "test/v1"})
    with pytest.raises(UpcastError):
        chain.upcast({"schema": "test/other"}, target_schema="test/v2")
    with pytest.raises(UpcastError):
        chain.add(MigrationStep("test/v1", "test/v3", _v2_to_v3))
    with pytest.raises(UpcastError):
        chain.add(MigrationStep("test/v2", "test/v1", _v2_to_v3))
    with pytest.raises(UpcastError):
        MigrationStep("test/v1", "test/v1", _v1_to_v2)
    with pytest.raises(UpcastError):
        SchemaUpcastChain([MigrationStep("test/v1", "test/v2", lambda _r: ["not", "mapping"])]).upcast({"schema": "test/v1"})
    with pytest.raises(UpcastError):
        SchemaUpcastChain([MigrationStep("test/v1", "test/v2", lambda r: {**r, "schema": "test/wrong"})]).upcast({"schema": "test/v1"})
    assert SchemaUpcastChain([MigrationStep("test/v1", "test/v2", lambda r: {**r, "schema": "test/v2"})]).upcast({"schema": "test/v1"}, target_schema="test/v2")["schema"] == "test/v2"
    assert extract_schema({"schema_version": 1}) == "uritime.urtlog.record/v1"
    assert extract_schema({"schema_version": "v2"}) == CURRENT_RECORD_SCHEMA
    with pytest.raises(UpcastError):
        extract_schema({"event_id": "missing-schema"})


def test_default_record_chain_upcasts_historical_v1_fixture():
    chain = default_record_chain()
    fixture = {
        "schema_version": 1,
        "id": "legacy-1",
        "kind": "PLAN",
        "uri_raw": "proc://svc/job/run",
        "occurred_at": "2026-01-01T00:00:00Z",
        "payload_field": "preserved",
    }
    snapshot = copy.deepcopy(fixture)
    result = chain.upcast(fixture)
    assert fixture == snapshot
    assert result["schema"] == CURRENT_RECORD_SCHEMA
    assert result["event_id"] == "legacy-1"
    assert result["kind"] == "intent"
    assert result["status"] == "planned"
    assert result["uri"] == {"raw": "proc://svc/job/run"}
    assert result["urt"]["at_us"] == 1767225600000000
    assert result["metadata"] == {}
    assert result["payload_field"] == "preserved"
    assert "schema_version" not in result
    record = UrtEventRecord.from_dict(result)
    assert record.event_id == "legacy-1" and record.kind == "intent"
    with pytest.raises(UpcastError):
        chain.upcast({"schema": "uritime.urtlog.record/v99", "event_id": "x"})
