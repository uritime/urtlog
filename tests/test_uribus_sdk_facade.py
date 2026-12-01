"""Tests for UrtClient.uribus facade exposure and live UriBus route catalog export."""
from __future__ import annotations

from contextlib import closing
from pathlib import Path

from urtlog import AccessContext, UrtClient
from urtlog.resource_access import export_resource_access_catalog


def test_urtclient_exposes_full_uribus_facade_and_audits_plan_log(tmp_path: Path) -> None:
    with closing(UrtClient(tmp_path, source="agent:test", repository="uritime/urtlog")) as client:
        ping = client.call_uribus("proc://uribus/system/ping", {"hello": "world"}, idempotency_key="ping-1")
        assert ping["ok"] is True
        assert ping["replayed"] is False
        assert ping["result"]["pong"] is True
        assert ping["result"]["echo"] == {"hello": "world"}

        replay = client.call_uribus("proc://uribus/system/ping", {"hello": "world"}, idempotency_key="ping-1")
        assert replay["replayed"] is True
        assert replay["plan_event_id"] == ping["plan_event_id"]
        assert replay["log_event_id"] == ping["log_event_id"]

        conformance = client.call_uribus("proc://uribus/profile/conformance", {}, roles=("assistant",))
        assert conformance["ok"] is True
        assert conformance["result"]["compliant"] is True

        plan_rec = client.store.get_record(ping["plan_event_id"])
        log_rec = client.store.get_record(ping["log_event_id"])
        assert plan_rec is not None and plan_rec.kind == "intent" and plan_rec.uri.raw == "proc://uribus/system/ping"
        assert log_rec is not None and log_rec.kind == "log" and log_rec.causation_id == plan_rec.event_id


def test_export_resource_access_catalog_includes_read_observe_uribus_routes(tmp_path: Path) -> None:
    ctx = AccessContext(principal="agent:test", roles=frozenset({"assistant"}), max_sensitivity="internal")
    skipped: dict[str, int] = {}
    with closing(UrtClient(tmp_path, source="agent:test", repository="uritime/urtlog")) as client:
        doc = export_resource_access_catalog(
            client.registry,
            ctx,
            uribus=client.uribus,
            now_us=1_796_120_000_000_000,
            skipped_out=skipped,
        )

    assert doc["schema"] == "wellmanifest.resource-access-catalog/v1"
    by_addr = {item["address"]: item for item in doc["resources"]}

    assert "proc://uribus/system/ping" in by_addr
    assert by_addr["proc://uribus/system/ping"]["kind"] == "operation"
    assert by_addr["proc://uribus/system/ping"]["effects"] == ["observe"]
    assert by_addr["proc://uribus/system/ping"]["invocable"] is True
    assert by_addr["proc://uribus/system/ping"]["provenance"]["mode"] == "declared"
    assert by_addr["proc://uribus/system/ping"]["provenance"]["sourceRef"] == "registry://uritime.urtlog/uribus-handlers/v1"

    assert "proc://uribus/device/discover" in by_addr
    assert by_addr["proc://uribus/device/discover"]["effects"] == ["read"]
    assert by_addr["proc://uribus/device/discover"]["invocable"] is True

    assert "proc://uribus/device/invoke" not in by_addr
    assert "proc://uribus/task/execute" not in by_addr
    assert skipped["mutating"] >= 2
