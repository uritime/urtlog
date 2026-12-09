"""PLAN:LOG one-to-one parity for commissioned UriBus calls.

R02 acceptance criterion: every completed bus-managed call carries exactly one PLAN
(`kind='intent'`) and exactly one terminal LOG (`kind='log'`), linked by
`log.causation_id == plan.event_id` and sharing one `run_id`.

The assertions count event rows directly instead of reading
`settled_plan_statuses`: that projection keeps only the latest status per causation id,
so a duplicated settlement would be invisible through it.

Preflight refusals are deliberately out of scope here. `_record_preflight_refusal`
writes an audit-only row (event id prefix `uribus-refusal-`) and commissions no plan, so
it is not a commissioned call. Its own defect — it reuses the caller's `causation_id`,
which settles an unrelated pending plan and makes `recover_unsettled_plans` skip that
plan forever — is recorded separately and needs scope over `src/urtlog/uribus.py`.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3

from urtlog import AccessContext, UriBus, UrtLogStore

URI = "proc://uribus/demo/parity"


def _rows(store: UrtLogStore, where: str, params: tuple[object, ...] = ()) -> list[sqlite3.Row]:
    return store.conn.execute(
        "SELECT event_id, kind, status, log_type, causation_id, run_id, source FROM events "
        f"WHERE {where} ORDER BY seq",
        params,
    ).fetchall()


def _handler(_args: dict[str, object], _env: object) -> dict[str, object]:
    return {"ok": True}


def _explode(_args: dict[str, object], _env: object) -> dict[str, object]:
    raise RuntimeError("handler exploded")


def _bus(store: UrtLogStore, handler=_handler) -> UriBus:
    bus = UriBus(store, register_builtins=False)
    bus.register_handler(URI, handler, allowed_roles=("ops",))
    return bus


def _ctx() -> AccessContext:
    return AccessContext(principal="parity-ops", roles=frozenset({"ops", "admin"}), groups=frozenset(), max_sensitivity="secret")


def test_successful_call_publishes_exactly_one_plan_and_one_log(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(_bus(store)) as bus:
        receipt = bus.call(URI, {"msg": "hi"}, actor="ops-user", roles=("ops",))
        plans = _rows(store, "event_id = ?", (receipt["plan_event_id"],))
        logs = _rows(store, "causation_id = ?", (receipt["plan_event_id"],))

    assert receipt["ok"] is True and receipt["status"] == "succeeded"
    assert len(plans) == 1
    assert plans[0]["kind"] == "intent"
    assert plans[0]["status"] == "planned", "a plan is a commission, never an outcome"
    assert len(logs) == 1
    assert logs[0]["kind"] == "log"
    assert logs[0]["status"] == "succeeded"
    assert logs[0]["event_id"] == receipt["log_event_id"]
    assert logs[0]["run_id"] == plans[0]["run_id"] == receipt["command_id"]


def test_failed_call_keeps_the_pair_and_settles_as_failed(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(_bus(store, _explode)) as bus:
        receipt = bus.call(URI, {}, actor="ops-user", roles=("ops",))
        plans = _rows(store, "event_id = ?", (receipt["plan_event_id"],))
        logs = _rows(store, "causation_id = ?", (receipt["plan_event_id"],))

    assert receipt["ok"] is False and receipt["error"]["code"] == "EXECUTION_ERROR"
    assert len(plans) == 1 and plans[0]["status"] == "planned"
    assert len(logs) == 1 and logs[0]["status"] == "failed"
    assert logs[0]["log_type"] == "error"
    assert logs[0]["run_id"] == plans[0]["run_id"]



def test_idempotent_replay_reuses_the_pair_instead_of_appending(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(_bus(store)) as bus:
        first = bus.call(URI, {"msg": "once"}, actor="ops-user", roles=("ops",), idempotency_key="parity-key")
        second = bus.call(URI, {"msg": "once"}, actor="ops-user", roles=("ops",), idempotency_key="parity-key")
        plans = _rows(store, "kind = 'intent' AND uri_raw = ?", (URI,))
        logs = _rows(store, "kind = 'log' AND causation_id = ?", (first["plan_event_id"],))

    assert second["replayed"] is True
    assert second["plan_event_id"] == first["plan_event_id"]
    assert second["log_event_id"] == first["log_event_id"]
    assert len(plans) == 1, "a replay must not commission a second plan"
    assert len(logs) == 1, "a replay must not append a second settlement"


def test_plan_only_leaves_a_pending_plan_and_no_log(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(_bus(store)) as bus:
        receipt = bus.call(URI, {"msg": "later"}, actor="ops-user", roles=("ops",), plan_only=True)
        plan_id = receipt["plan_event_id"]
        plans = _rows(store, "event_id = ?", (plan_id,))
        logs = _rows(store, "causation_id = ?", (plan_id,))
        settled = store.settled_plan_statuses([plan_id])
        unsettled = [item["event_id"] for item in bus.recover_unsettled_plans(_ctx(), limit=10)["unsettled"]]

    assert receipt["status"] == "planned"
    assert len(plans) == 1 and plans[0]["kind"] == "intent"
    assert logs == [], "plan-only must not fabricate a settlement"
    assert settled == {}
    assert plan_id in unsettled


def test_every_commissioned_log_points_at_its_own_plan(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(_bus(store)) as bus:
        bus.call(URI, {}, actor="ops-user", roles=("ops",))
        bus.call(URI, {}, actor="ops-user", roles=("ops",), idempotency_key="second-key")
        orphaned = _rows(
            store,
            "source = 'uribus' AND event_id LIKE 'uribus-log-%' AND (causation_id IS NULL "
            "OR causation_id NOT IN (SELECT event_id FROM events WHERE kind = 'intent'))",
        )
        commissioned = _rows(store, "source = 'uribus' AND event_id LIKE 'uribus-log-%'")

    assert len(commissioned) == 2
    assert orphaned == [], "a commissioned log must always name its plan as causation"
