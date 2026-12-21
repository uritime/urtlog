"""Unit tests for decomposed classify_mesh_subject helper functions."""

from __future__ import annotations

import pytest

from urtlog.mesh_comm import (
    LanePriority,
    _classify_mesh_control_lane,
    _classify_simple_mesh_head,
    _classify_urt_lane,
    _extract_mesh_alarm_signals,
    _extract_mesh_payload_parts,
    _is_mesh_alarm,
    classify_mesh_subject,
)


def test_extract_payload_and_alarm_signals() -> None:
    assert _extract_mesh_payload_parts(None) == ({}, {})
    rec, env = _extract_mesh_payload_parts(
        {
            "record": {"logType": "SECURITY", "status": "ok"},
            "envelope": {"meta": {"tier": 2}, "eventType": "anomaly.spike"},
        }
    )
    assert rec == {"logType": "SECURITY", "status": "ok"}
    assert _extract_mesh_alarm_signals(rec, env) == (2, "security", "anomaly.spike")

    assert _is_mesh_alarm("tlm.node.temp", {}, {}, urgent=True) is True
    assert _is_mesh_alarm("urt.t1.log", {"tier": 2}, {}, urgent=False) is True
    assert _is_mesh_alarm("urt.t1.log", {"log_type": "security"}, {}, urgent=False) is True
    assert _is_mesh_alarm("urt.t1.log", {"eventType": "anomaly.drop"}, {}, urgent=False) is True
    assert _is_mesh_alarm("urt.t1.anomaly.lag", {}, {}, urgent=False) is True
    assert _is_mesh_alarm("mesh.t1.sys.mesh.ping", {}, {}, urgent=False) is True
    assert _is_mesh_alarm("urt.t1.log", {"tier": 1}, {}, urgent=False) is False


def test_simple_control_and_urt_lane_classifiers() -> None:
    assert _classify_simple_mesh_head("tlm", is_alarm=True, urgent=False) == ("telemetry", LanePriority.P5_TELEMETRY)
    assert _classify_simple_mesh_head("tlml", is_alarm=False, urgent=True) == ("telemetry_local", LanePriority.P0_ALARM)
    assert _classify_simple_mesh_head("poa", is_alarm=False, urgent=False) == ("poa_rpc", LanePriority.P1_COMMAND)
    assert _classify_simple_mesh_head("urtl", is_alarm=True, urgent=False) == ("urt_local", LanePriority.P0_ALARM)
    assert _classify_simple_mesh_head("unknown", is_alarm=False, urgent=False) is None

    assert _classify_mesh_control_lane(["mesh", "t1", "intake"], is_alarm=False, urgent=False) == (
        "device_intake",
        LanePriority.P1_COMMAND,
    )
    assert _classify_mesh_control_lane(["mesh", "t1", "replay"], is_alarm=True, urgent=True) == (
        "mesh_replay",
        LanePriority.P4_BACKFILL,
    )
    assert _classify_mesh_control_lane(["mesh", "t1", "other"], is_alarm=True, urgent=False) == (
        "mesh_control",
        LanePriority.P3_CONTROL,
    )

    assert _classify_urt_lane(["urt", "t1", "plan"], {}, is_alarm=False) == ("urt_plan", LanePriority.P2_FACT)
    assert _classify_urt_lane(["urt", "t1", "template"], {}, is_alarm=False) == (
        "urt_template",
        LanePriority.P3_CONTROL,
    )
    assert _classify_urt_lane(["urt", "t1", "trigger"], {}, is_alarm=True) == ("urt_trigger", LanePriority.P0_ALARM)
    assert _classify_urt_lane(["urt", "t1", "sensor"], {"status": "alert"}, is_alarm=False) == (
        "urt_sensor",
        LanePriority.P0_ALARM,
    )
    assert _classify_urt_lane(["urt", "t1", "sensor"], {"status": "ok"}, is_alarm=False) == (
        "urt_sensor",
        LanePriority.P5_TELEMETRY,
    )
    assert _classify_urt_lane(["urt", "t1", "other"], {}, is_alarm=False) == ("urt_log", LanePriority.P2_FACT)


def test_classify_mesh_subject_errors_and_dispatch() -> None:
    with pytest.raises(ValueError, match="non-empty"):
        classify_mesh_subject("")
    with pytest.raises(ValueError, match="non-empty"):
        classify_mesh_subject("...")
    with pytest.raises(ValueError, match="unknown mesh subject lane"):
        classify_mesh_subject("other.t1.log")

    assert classify_mesh_subject("urt.acme.sensor", payload={"status": "critical"}) == (
        "urt_sensor",
        LanePriority.P0_ALARM,
    )
    assert classify_mesh_subject("poa.acme.run", payload={"tier": 2}) == ("poa_rpc", LanePriority.P0_ALARM)
