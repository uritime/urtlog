"""Tests for 5-mode proactive UriBus taxonomy: LOG, PLAN, TEMPLATE (FLOW), TRIGGER, SENSOR."""
from __future__ import annotations

import pytest

from urtlog import (
    DSL_KIND_PREFIXES,
    VALID_KINDS,
    AccessContext,
    InMemoryUriTransport,
    LanePriority,
    SecurityPolicy,
    UriBus,
    UrtEventRecord,
    UrtExecutor,
    UrtLogStore,
    UrnVault,
    classify_mesh_subject,
    parse_dsl_line,
    urt_bus_subject,
)
from urtlog.adapters import PolyglotUriCatalog
from urtlog.table_view import extract_table_row


def _system_ctx() -> AccessContext:
    return AccessContext(
        principal="system",
        roles=frozenset({"system", "admin", "assistant", "ops"}),
        groups=frozenset(),
        max_sensitivity="secret",
    )


def test_five_mode_constants_and_dsl_roundtrip() -> None:
    assert VALID_KINDS == frozenset({"log", "intent", "template", "trigger", "sensor", "contract"})
    assert DSL_KIND_PREFIXES == {
        "log": "LOG",
        "intent": "PLAN",
        "template": "TEMPLATE",
        "trigger": "TRIGGER",
        "sensor": "SENSOR",
        "contract": "CONTRACT",
    }

    tpl = parse_dsl_line("TEMPLATE URI(vm://twinerd/clone-browser) URN_IN(urn:browser:chrome:tabs) STATUS(active)")
    assert tpl.kind == "template"
    assert tpl.status == "active"
    assert tpl.stage == "defined"
    assert tpl.to_dsl().startswith("TEMPLATE ")

    # FLOW is accepted as an alias for TEMPLATE
    flow = parse_dsl_line("FLOW URI(proc://cotutorial/step/1/v1) STATUS(defined)")
    assert flow.kind == "template"
    assert flow.to_dsl().startswith("TEMPLATE ")

    trig = parse_dsl_line("TRIGGER URI(proc://cotutorial/on-orin-offline) STATUS(armed)")
    assert trig.kind == "trigger"
    assert trig.stage == "armed"
    assert trig.to_dsl().startswith("TRIGGER ")

    sens = parse_dsl_line("SENSOR URI(sensor://jetson-867e/llm/health) STATUS(alert)")
    assert sens.kind == "sensor"
    assert sens.stage == "observed"
    assert sens.to_dsl().startswith("SENSOR ")

    # Strictly preserve timestamp requirement on LOG and PLAN
    with pytest.raises(ValueError, match="missing required DSL clause"):
        parse_dsl_line("PLAN URI(proc://a/b) STATUS(planned)")
    with pytest.raises(ValueError, match="missing required DSL clause"):
        parse_dsl_line("LOG URI(proc://a/b) STATUS(succeeded)")


def test_from_dict_and_invalid_per_kind_statuses() -> None:
    rec = UrtEventRecord.from_dict(
        {
            "kind": "FLOW",
            "uri": "proc://cotutorial/scenario/tellmesh-jetson-orin",
            "status": "active",
        }
    )
    assert rec.kind == "template"
    assert rec.urt.anchor == "template"

    with pytest.raises(ValueError, match="template records require status"):
        UrtEventRecord.from_dict({"kind": "template", "uri": "proc://a/b", "status": "fired"})
    with pytest.raises(ValueError, match="trigger records require status"):
        UrtEventRecord.from_dict({"kind": "trigger", "uri": "proc://a/b", "status": "ok"})
    with pytest.raises(ValueError, match="sensor records require status"):
        UrtEventRecord.from_dict({"kind": "sensor", "uri": "proc://a/b", "status": "active"})


def test_mesh_subject_and_priority_lanes_for_proactive_modes() -> None:
    assert urt_bus_subject("proc://c/t/v1", "heyasa", mode="template") == "urt.heyasa.template.t.v1"
    assert urt_bus_subject("proc://c/t/v1", "heyasa", mode="trigger") == "urt.heyasa.trigger.t.v1"
    assert urt_bus_subject("sensor://dev/llm/health", "heyasa", mode="sensor") == "urt.heyasa.sensor.llm.health"

    assert classify_mesh_subject("urt.heyasa.template.t.v1") == ("urt_template", LanePriority.P3_CONTROL)
    assert classify_mesh_subject("urt.heyasa.trigger.t.v1") == ("urt_trigger", LanePriority.P1_COMMAND)
    assert classify_mesh_subject("urt.heyasa.sensor.llm.health", payload={"status": "ok"}) == (
        "urt_sensor",
        LanePriority.P5_TELEMETRY,
    )
    assert classify_mesh_subject("urt.heyasa.sensor.llm.health", payload={"status": "alert"}) == (
        "urt_sensor",
        LanePriority.P0_ALARM,
    )


def test_uribus_proactive_template_trigger_sensor_flow_and_table(tmp_path) -> None:
    store = UrtLogStore(tmp_path / "urtlog")
    transport = InMemoryUriTransport()
    seen_subjects: list[str] = []
    for kind_mode in ("template", "trigger", "sensor", "plan"):
        transport.subscribe(f"urt.heyasa.{kind_mode}.>", lambda subj, _msg: seen_subjects.append(subj))

    bus = UriBus(store, tenant="heyasa", transport=transport)
    ctx = _system_ctx()

    # 1. Publish timeless workflow TEMPLATE
    tpl = bus.publish_template(
        "proc://cotutorial/scenario/tellmesh-jetson-recovery",
        steps=[{"id": "reconnect-orin", "uri": "proc://tellmesh/device/reconnect"}],
        inputs=["urn:device:jetson-867e"],
        outputs=["urn:oqllm:model:jetson-867e"],
    )
    assert tpl.kind == "template"

    # 2. Register proactive TRIGGER bound to that TEMPLATE
    trig = bus.register_trigger(
        "proc://cotutorial/trigger/jetson-recovery",
        on_uri_pattern="sensor://jetson-867e/llm/*",
        on_statuses=("alert", "critical"),
        target_template_id=tpl.event_id,
    )
    assert trig.kind == "trigger" and trig.status == "armed"

    # 3. Normal SENSOR reading does NOT fire the trigger
    ok_res = bus.publish_sensor("sensor://jetson-867e/llm/health", status="ok", readings={"models": 2})
    assert ok_res["fired_triggers"] == []
    assert ok_res["materialized_plans"] == []

    # 4. Alert SENSOR reading fires the trigger and materializes a timestamped PLAN
    alert_res = bus.publish_sensor("sensor://jetson-867e/llm/health", status="alert", readings={"models": 0})
    assert len(alert_res["fired_triggers"]) == 1
    assert len(alert_res["materialized_plans"]) == 1

    plan_id = alert_res["materialized_plans"][0]
    plan_rec = store.get_record(plan_id)
    assert plan_rec is not None
    assert plan_rec.kind == "intent"
    assert plan_rec.status == "planned"
    assert plan_rec.causation_id == alert_res["fired_triggers"][0]
    assert plan_rec.metadata["template_event_id"] == tpl.event_id
    assert plan_rec.metadata["arguments"]["sensor_status"] == "alert"

    # Check subjects were proactively broadcast
    assert any(".template." in s for s in seen_subjects)
    assert any(".trigger." in s for s in seen_subjects)
    assert any(".sensor." in s for s in seen_subjects)
    assert any(".plan." in s for s in seen_subjects)

    # Check table_view formatting shows exact kind labels
    rows = store.query(ctx, limit=20)
    labels = {extract_table_row(row)["kind"] for row in rows}
    assert {"TEMPLATE", "TRIGGER", "SENSOR", "PLAN"}.issubset(labels)

    # Verify UrtExecutor ignores TEMPLATE/TRIGGER/SENSOR (only inspects PLAN/intent)
    vault = UrnVault(tmp_path / "vault", policy=store.policy)
    executor = UrtExecutor(store, vault, PolyglotUriCatalog())
    run_res = executor.run_due(ctx, now_us=plan_rec.urt.at_us + 10_000)
    assert len(run_res["executed"]) + len(run_res["failed"]) + len(run_res["waiting_inputs"]) == 1
    assert store.get_record(tpl.event_id).kind == "template"
    assert store.get_record(trig.event_id).kind == "trigger"
    assert store.get_record(alert_res["sensor"]["event_id"]).kind == "sensor"

    # 5. Verify built-in UriBus RPC handlers
    rpc_tpl = bus.call(
        "proc://uribus/template/publish",
        {"uri": "proc://cotutorial/rpc/demo", "steps": [{"id": "s1", "uri": "vm://twinerd/status"}]},
        actor="assistant",
        roles=("assistant",),
    )
    assert rpc_tpl["ok"] is True
    assert rpc_tpl["result"]["kind"] == "template"

    rpc_list = bus.call("proc://uribus/proactive/list", {}, actor="assistant", roles=("assistant",))
    assert len(rpc_list["result"]["items"]["template"]) >= 2
    assert len(rpc_list["result"]["items"]["trigger"]) >= 2
    assert len(rpc_list["result"]["items"]["sensor"]) >= 2
    store.close()
