"""Tests for EventOps mesh communication, command-reply, telemetry liveness, blob guard, and priority lanes."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3

import pytest

from urtlog import (
    MAX_INLINE_PAYLOAD_BYTES,
    CommandEnvelope,
    CommandReply,
    Custody,
    DataRef,
    LanePriority,
    MeshControlState,
    OperationUri,
    PayloadTooLargeError,
    PriorityLaneQueue,
    TelemetryWindow,
    UrtEventRecord,
    UrtLogStore,
    UrtTime,
    adapt_evops_records,
    adapt_evops_sqlite,
    build_blob_ref,
    classify_failure_class,
    classify_mesh_subject,
    enforce_inline_payload_limit,
    normalize_ni_sha256,
    parse_dsl_line,
    poa_bus_subject,
    urt_bus_subject,
)
from urtlog.cli import main as cli_main


def test_dsl_roundtrip_wire_format_and_empty_urn_note() -> None:
    rec = UrtEventRecord(
        event_id="evt-roundtrip-1",
        kind="log",
        source="evops",
        urt=UrtTime(at_us=1_760_000_000_000_000, start_us=1_760_000_000_000_000, end_us=1_760_000_005_000_000),
        uri=OperationUri.parse("proc://evops/cmd/arrival/geofence.report/v1"),
        inputs=(DataRef(urn="urn:evops:demo:stream:gate-1", role="stream", sensitivity="restricted"),),
        outputs=(
            DataRef(
                urn="urn:evops:demo:clip:cam-1",
                role="attachment",
                digest=normalize_ni_sha256(hashlib.sha256(b"clip-bytes").hexdigest()),
                sensitivity="restricted",
                media_type="video/mp4",
                size_bytes=10,
            ),
        ),
        status="succeeded",
        stage="completed",
        log_type="audit",
        run_id="cmd-1",
        parent_run_id="plan-1",
        sensitivity="restricted",
        custody=Custody(commissioned_by="user:guest", delegation_chain=("central",), executed_by="edge-1"),
    )
    assert UrtEventRecord.from_dict(rec.to_dict()) == rec

    # EventOps publish_note omits URN_OUT body and preserves empty parens.
    note = parse_dsl_line(
        "LOG URT(at=2026-11-29T07:20:00Z, step=PT0S) "
        "URI(proc://evops/sys/mesh/mesh_stale) URN_IN() URN_OUT() STATUS(failed)",
        source="evops",
        actor="central",
    )
    assert note.inputs == ()
    assert note.outputs == ()
    assert note.status == "failed"


def test_blob_ref_rfc6920_normalization_and_64kb_inline_guard() -> None:
    hex_digest = hashlib.sha256(b"hello-audio").hexdigest()
    canonical = normalize_ni_sha256(hex_digest)
    assert canonical.startswith("ni:///sha-256;")
    assert normalize_ni_sha256(canonical) == canonical
    assert normalize_ni_sha256(f"ni:///sha-256;{hex_digest}") == canonical

    ref = build_blob_ref(
        "urn:evops:demo:audio:clip-7",
        b"hello-audio",
        media_type="audio/wav",
    )
    assert ref.digest == canonical
    assert ref.media_type == "audio/wav"
    assert ref.size_bytes == len(b"hello-audio")
    assert ref.to_dict()["media_type"] == "audio/wav"

    # Backward-compatible DataRef.to_dict omits media_type/size_bytes when None.
    plain_ref = DataRef(urn="urn:evops:demo:item:1")
    assert set(plain_ref.to_dict()) == {"urn", "res_path", "role", "digest", "sensitivity", "planned"}

    enforce_inline_payload_limit({"ok": "x" * 128})
    with pytest.raises(PayloadTooLargeError) as exc_info:
        enforce_inline_payload_limit({"big": "x" * (MAX_INLINE_PAYLOAD_BYTES + 64)})
    err = exc_info.value
    assert err.code == "PAYLOAD_TOO_LARGE"
    assert err.http_status == 413
    assert err.suggested_urn.startswith("ni:///sha-256;")

    with pytest.raises(PayloadTooLargeError):
        CommandEnvelope(
            uri=OperationUri.parse("proc://evops/cmd/facility/consumable.report_level/v1"),
            arguments={"pointId": "wc", "blob": "a" * (MAX_INLINE_PAYLOAD_BYTES + 10)},
            actor="device:towel-1",
            command_id="cmd-too-big",
            correlation_id="corr-too-big",
        )


def test_command_envelope_and_reply_project_to_urtlog() -> None:
    env = CommandEnvelope(
        uri=OperationUri.parse("proc://evops/cmd/cloakroom/item.check_in/v1"),
        arguments={"counterId": "c1", "tagId": "t1"},
        actor="user:operator",
        tenant="demo",
        command_id="cmd-101",
        correlation_id="corr-101",
        placement_mode="local-first",
    )
    assert env.bus_subject == "poa.demo.evops.cmd.cloakroom.item_check_in.v1"

    reply = CommandReply(
        ok=True,
        command_id=env.command_id,
        correlation_id=env.correlation_id,
        uri=env.uri,
        node="edge-cloak-1",
        event_urns=("urn:evops:demo:evt:101",),
        checkpoint=42,
        remote_checkpoints={"central": 40},
        placement={"mode": "local-first", "node": "edge-cloak-1", "fallback": False},
        at_us=1_760_000_000_000_000,
    )
    rec = reply.to_urt_record(actor=env.actor, tenant="demo")
    assert rec.status == "succeeded"
    assert rec.run_id == "cmd-101"
    assert rec.metadata["correlation_id"] == "corr-101"
    assert rec.metadata["freshness"]["checkpoint"] == 42

    fail_reply = CommandReply(
        ok=False,
        command_id="cmd-102",
        correlation_id="corr-102",
        uri=env.uri,
        node="central",
        status_http=503,
        error_code="STREAM_OWNER_UNAVAILABLE",
        error_message="edge-cloak-1 unreachable",
        retryable=True,
        at_us=1_760_000_001_000_000,
    ).to_urt_record(actor=env.actor, tenant="demo")
    assert fail_reply.status == "failed"
    assert fail_reply.log_type == "error"
    assert fail_reply.metadata["retryable"] is True


def test_priority_lane_queue_preempts_telemetry_with_alarms_and_commands() -> None:
    assert poa_bus_subject("proc://evops/cmd/cloakroom/item.check_in/v1", "demo") == (
        "poa.demo.evops.cmd.cloakroom.item_check_in.v1"
    )
    assert urt_bus_subject("proc://evops/cmd/arrival/geofence.report/v1", "demo", cloud_allowed=False) == (
        "urtl.demo.log.arrival.geofence_report"
    )
    assert classify_mesh_subject("tlm.demo.cam-1.hb") == ("telemetry", LanePriority.P5_TELEMETRY)
    assert classify_mesh_subject("urt.demo.log.anomaly.crowd", payload={"tier": 2}) == (
        "urt_log",
        LanePriority.P0_ALARM,
    )

    queue = PriorityLaneQueue(max_telemetry_items=32)
    for i in range(20):
        queue.push(f"tlm.demo.dev-{i % 4}.hb", {"device": f"dev-{i % 4}", "value": i})
    # Coalesces 20 readings across 4 devices down to 4 pending items.
    assert len(queue) == 4
    assert queue.coalesced_telemetry == 16

    queue.push("urt.demo.log.facility.level_reported", {"record": {"status": "succeeded"}})
    queue.push("poa.demo.evops.cmd.facility.task_create.v1", {"uri": "proc://evops/cmd/facility/task.create/v1"})
    queue.push("urt.demo.log.safety.crowd", {"record": {"tier": 2, "logType": "security"}})

    first_prio, first_subj, _ = queue.pop()
    second_prio, second_subj, _ = queue.pop()
    third_prio, third_subj, _ = queue.pop()
    assert first_prio == LanePriority.P0_ALARM and "safety.crowd" in first_subj
    assert second_prio == LanePriority.P1_COMMAND and second_subj.startswith("poa.")
    assert third_prio == LanePriority.P2_FACT and third_subj.startswith("urt.")
    # Remaining 4 items are P5 telemetry.
    assert queue.pop()[0] == LanePriority.P5_TELEMETRY


def test_telemetry_window_defaults_alive_and_emits_only_home_node_transitions() -> None:
    tlm = TelemetryWindow()
    tlm.register_device("cam-1", home_node="central", registered_at_s=100.0)
    assert tlm.device_state("cam-1") == "ALIVE"

    assert tlm.ingest("cam-1", "density", 4.2, at_s=101.0, sender="spoofed") is False
    assert tlm.rejected_count == 1
    assert tlm.ingest("cam-1", "density", 4.2, at_s=102.0, sender="cam-1") is True

    # Non-home node must not emit SILENT transition.
    assert tlm.evaluate_liveness(150.0, local_node="cloud-1", silence_threshold_s=6.0) == []

    silent_events = tlm.evaluate_liveness(150.0, local_node="central", silence_threshold_s=6.0, tenant="demo")
    assert len(silent_events) == 1
    assert silent_events[0].status == "failed"
    assert silent_events[0].metadata["state"] == "SILENT"
    assert silent_events[0].metadata["reason_code"] == "dev-silent"
    assert tlm.evaluate_liveness(155.0, local_node="central", silence_threshold_s=6.0, tenant="demo") == []

    assert tlm.ingest("cam-1", "hb", 1, at_s=160.0, sender="cam-1") is True
    alive_events = tlm.evaluate_liveness(161.0, local_node="central", silence_threshold_s=6.0, tenant="demo")
    assert len(alive_events) == 1
    assert alive_events[0].status == "succeeded"
    assert alive_events[0].metadata["state"] == "ALIVE"


def test_mesh_control_state_skew_ownership_and_security_aggregation() -> None:
    ctrl = MeshControlState("central", "digest-v1", tenant="demo", security_report_s=10.0)
    ctrl.observe_announce(
        "cloud-1",
        site="cloud",
        uris=["proc://evops/cmd/sms/send/v1"],
        ttl_s=30.0,
        head_seq=5,
        contracts_digest="digest-old",
        now_s=100.0,
    )
    assert ctrl.contract_skew == {"cloud-1": "digest-old"}
    assert ctrl.peer_alive("cloud-1", 120.0) is True
    assert ctrl.peer_alive("cloud-1", 131.0) is False

    # Lifecycle single-writer rejects when owner is dead; append-only allows multi-writer.
    assert ctrl.claim_or_check_stream_owner("cloakroom/t1", "edge-1", has_lifecycle=True, now_s=100.0)["ok"] is True
    blocked = ctrl.claim_or_check_stream_owner("cloakroom/t1", "central", has_lifecycle=True, now_s=120.0)
    assert blocked["ok"] is False and blocked["error_code"] == "STREAM_OWNER_UNAVAILABLE" and blocked["retryable"] is True
    assert ctrl.claim_or_check_stream_owner("telemetry/a", "central", has_lifecycle=False, now_s=120.0)["ok"] is True

    for i in range(50):
        ctrl.record_security_note("MESH_STALE", "towel-1", f"op-{i}")
    flushed = ctrl.flush_security_notes(125.0, force=True)
    counts = {rec.metadata["code"]: rec.metadata["count"] for rec in flushed}
    assert counts["CONTRACT_SKEW"] == 1
    assert counts["MESH_STALE"] == 50
    assert all(rec.log_type == "security" and rec.status == "failed" for rec in flushed)


def test_evops_adapters_cli_ingest_and_failure_classification(tmp_path: Path) -> None:
    bus_messages = [
        {
            "subjectUri": "urtl.demo.log.arrival.geofence_report",
            "record": {
                "kind": "LOG",
                "uri": "proc://evops/cmd/arrival/geofence.report/v1",
                "occurredAt": "2026-11-29T07:00:00Z",
                "status": "succeeded",
                "stage": "completed",
                "logType": "audit",
                "runId": "cmd-geofence-1",
                "parentRunId": "plan-1",
                "sensitivity": "internal",
                "custody": {"commissionedBy": "user:guest", "delegationChain": ["edge-1"], "executedBy": "central"},
                "inputs": [{"urn": "urn:evops:demo:stream:gate-1", "role": "stream"}],
                "outputs": [{"urn": "urn:evops:demo:evt:1", "digest": "ni:///sha-256;" + "ab" * 32}],
                "eventType": "arrival.geofence.reported",
                "eventUrn": "urn:evops:demo:evt:1",
                "node": "central",
                "seq": 7,
                "data": {"ring": "km2"},
            },
            "envelope": {
                "tenant": "demo",
                "stream": "gate-1",
                "meta": {"node": "central", "placement": {"mode": "local-only", "node": "central"}},
            },
        },
        {
            "subjectUri": "proc://evops/sys/mesh/mesh_stale",
            "record": {
                "kind": "LOG",
                "status": "failed",
                "stage": "completed",
                "logType": "security",
                "uri": "proc://evops/sys/mesh/mesh_stale",
                "occurredAt": "2026-11-29T07:01:00Z",
                "causationUrn": "urn:x",
                "node": "central",
                "data": {"code": "MESH_STALE", "count": 50},
                "custody": {"commissionedBy": "towel-1", "delegationChain": [], "executedBy": "central"},
            },
        },
    ]
    jsonl_path = tmp_path / "evops-bus.jsonl"
    jsonl_path.write_text("\n".join(json.dumps(m) for m in bus_messages) + "\n", encoding="utf-8")

    # Build an EventOps SQLite EventStore matching evops/store.py schema.
    evops_db = tmp_path / "evops.sqlite"
    ev_hash = hashlib.sha256(b"evt-row-1").hexdigest()
    env = {
        "tenant": "demo",
        "stream": "facility/wc",
        "eventUrn": "urn:evops:demo:evt:sqlite-1",
        "eventType": "facility.consumable.level_reported",
        "processUri": "proc://evops/cmd/facility/consumable.report_level/v1",
        "occurredAt": "2026-11-29T07:02:00Z",
        "actor": {"id": "device:towel-1"},
        "commandId": "cmd-sq-1",
        "meta": {"node": "central", "rule": "FAC-CONSUMABLE-LOW", "tier": 1},
        "data": {"level_pct": 5},
    }
    with sqlite3.connect(evops_db) as conn:
        conn.execute(
            "CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL, "
            "stream TEXT NOT NULL, version BIGINT NOT NULL, event_urn TEXT NOT NULL UNIQUE, "
            "event_type TEXT NOT NULL, envelope TEXT NOT NULL, event_hash TEXT NOT NULL)"
        )
        conn.execute(
            "INSERT INTO events (tenant, stream, version, event_urn, event_type, envelope, event_hash) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("demo", "facility/wc", 1, env["eventUrn"], env["eventType"], json.dumps(env), ev_hash),
        )

    assert len(adapt_evops_records(bus_messages)) == 2
    sq_records = adapt_evops_sqlite(evops_db)
    assert len(sq_records) == 1
    assert sq_records[0].outputs[0].digest == normalize_ni_sha256(ev_hash)

    state_dir = tmp_path / "urtlog-state"
    assert cli_main(["--state", str(state_dir), "--principal", "central", "ingest", "--source", "evops", "--file", str(jsonl_path)]) == 0
    assert cli_main(["--state", str(state_dir), "--principal", "central", "ingest", "--source", "evops", "--file", str(evops_db)]) == 0
    with UrtLogStore(state_dir) as store:
        assert store.verify_chain()["ok"] is True
        geofence = store.get_record("urn:evops:demo:evt:1")
        assert geofence is not None and geofence.sensitivity == "restricted"

    assert classify_failure_class("PAYLOAD_TOO_LARGE", "65536 B") == "policy_conflict"
    assert classify_failure_class("CONTRACT_SKEW", "cloud-1 mismatch") == "env_drift"
    assert classify_failure_class("MESH_STALE", "clock +120s") == "auth_or_quota"
    assert classify_failure_class("REVISION_CONFLICT", "split_brain") == "state_corruption"
    assert classify_failure_class("STREAM_OWNER_UNAVAILABLE", "dev-silent") == "transient_infra"


def test_evops_sqlite_preserves_scheduled_intent_and_local_geofence_envelope_semantics(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    evops_db = tmp_path / "evops-semantics.sqlite"
    plan_hash = hashlib.sha256(b"plan-row").hexdigest()
    geo_hash = hashlib.sha256(b"geo-row").hexdigest()
    plan_env = {
        "tenant": "demo",
        "stream": "plan/daily",
        "eventUrn": "urn:evops:demo:evt:plan-1",
        "eventType": "plan.plan.scheduled",
        "processUri": "proc://evops/cmd/plan/daily.schedule/v1",
        "occurredAt": "2026-11-29T08:00:00Z",
        "actor": {"id": "scheduler:central"},
        "meta": {"node": "central"},
    }
    geo_env = {
        "tenant": "demo",
        "stream": "gate-1",
        "eventUrn": "urn:evops:demo:evt:geo-1",
        "eventType": "arrival.geofence.reported",
        "processUri": "proc://evops/cmd/arrival/geofence.report/v1",
        "occurredAt": "2026-11-29T08:01:00Z",
        "actor": {"id": "device:gate-1"},
        "meta": {"node": "central"},
    }
    with sqlite3.connect(evops_db) as conn:
        conn.execute(
            "CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL, "
            "stream TEXT NOT NULL, version BIGINT NOT NULL, event_urn TEXT NOT NULL UNIQUE, "
            "event_type TEXT NOT NULL, envelope TEXT NOT NULL, event_hash TEXT NOT NULL)"
        )
        conn.execute(
            "INSERT INTO events (tenant, stream, version, event_urn, event_type, envelope, event_hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("demo", "plan/daily", 1, plan_env["eventUrn"], plan_env["eventType"], json.dumps(plan_env), plan_hash),
        )
        conn.execute(
            "INSERT INTO events (tenant, stream, version, event_urn, event_type, envelope, event_hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("demo", "gate-1", 1, geo_env["eventUrn"], geo_env["eventType"], json.dumps(geo_env), geo_hash),
        )

    rows = adapt_evops_sqlite(evops_db)
    assert len(rows) == 2
    plan_rec, geo_rec = rows
    assert plan_rec.kind == "intent"
    assert plan_rec.status == "planned"
    assert plan_rec.sensitivity == "restricted"
    assert plan_rec.metadata["event_type"] == "plan.plan.scheduled"
    assert plan_rec.inputs[0].urn == "urn:evops:demo:stream:plan-daily"
    assert plan_rec.inputs[0].role == "stream" and plan_rec.inputs[0].planned is True
    assert plan_rec.outputs[0].urn == "urn:evops:demo:evt:plan-1"
    assert plan_rec.outputs[0].role == "event" and plan_rec.outputs[0].planned is True
    assert plan_rec.outputs[0].digest == normalize_ni_sha256(plan_hash)

    assert geo_rec.kind == "log"
    assert geo_rec.sensitivity == "restricted"
    assert urt_bus_subject(geo_rec, tenant="demo").startswith("urtl.demo.")

    live = adapt_evops_records(
        {
            "subjectUri": "urt.demo.log.facility.ok",
            "record": {
                "kind": "LOG",
                "uri": "proc://evops/cmd/facility/ping/v1",
                "occurredAt": "2026-11-29T08:02:00Z",
                "status": "succeeded",
                "sensitivity": "public",
                "eventUrn": "urn:evops:demo:evt:live-1",
            },
        }
    )
    assert live[0].kind == "log" and live[0].status == "succeeded" and live[0].sensitivity == "public"

    state_dir = tmp_path / "urtlog-sqlite-state"
    capsys.readouterr()
    assert cli_main(["--state", str(state_dir), "--principal", "central", "ingest", "--source", "evops", "--file", str(evops_db)]) == 0
    first_out = json.loads(capsys.readouterr().out)
    assert first_out == {"source": "evops", "inserted": 2}

    assert cli_main(["--state", str(state_dir), "--principal", "central", "ingest", "--source", "evops", "--file", str(evops_db)]) == 0
    second_out = json.loads(capsys.readouterr().out)
    assert second_out == {"source": "evops", "inserted": 0}

    with UrtLogStore(state_dir) as store:
        chain_info = store.verify_chain()
        assert chain_info["ok"] is True
        assert chain_info["links"] == 2
