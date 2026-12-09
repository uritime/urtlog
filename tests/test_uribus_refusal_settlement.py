"""A preflight refusal must never settle a plan it did not commission.

Settlements are keyed by `causation_id` (`settlements.latest_statuses*`). The refusal
record used to copy the caller's `causation_id`, which in a chained call is another
plan's `event_id`; the refusal then marked that plan `failed` and
`recover_unsettled_plans` skipped it forever. These tests pin the corrected contract:
the refusal keeps audit lineage in metadata and stays outside the settlement key space.
"""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sqlite3

from urtlog import AccessContext, UriBus, UriBusAuthError, UrtLogStore

URI = "proc://uribus/demo/refusal"


def _bus(store: UrtLogStore) -> UriBus:
    bus = UriBus(store, register_builtins=False)
    bus.register_handler(URI, lambda _a, _e: {"ok": True}, allowed_roles=("ops",))
    return bus


def _ctx() -> AccessContext:
    return AccessContext(principal="recovery-ops", roles=frozenset({"ops", "admin"}), groups=frozenset(), max_sensitivity="secret")


def _refusals(store: UrtLogStore) -> list[sqlite3.Row]:
    return store.conn.execute(
        "SELECT event_id, kind, status, causation_id, record_json FROM events "
        "WHERE source = 'uribus' AND event_id LIKE 'uribus-refusal-%' ORDER BY seq"
    ).fetchall()


def test_refusal_does_not_settle_an_unrelated_pending_plan(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(_bus(store)) as bus:
        planned = bus.call(URI, {"msg": "later"}, actor="ops-user", roles=("ops",), plan_only=True)
        plan_id = planned["plan_event_id"]
        assert store.settled_plan_statuses([plan_id]) == {}

        try:
            bus.call(URI, {"msg": "later"}, actor="intruder", roles=("nobody",), causation_id=plan_id)
        except UriBusAuthError as refusal:
            assert refusal.code == "FORBIDDEN"
        else:  # pragma: no cover - the guard must reject this actor
            raise AssertionError("expected FORBIDDEN for an actor without an allowed role")

        assert store.settled_plan_statuses([plan_id]) == {}, "a refusal must not settle another plan"
        unsettled = [item["event_id"] for item in bus.recover_unsettled_plans(_ctx(), limit=10)["unsettled"]]
        assert plan_id in unsettled, "the pending plan must stay recoverable"


def test_refusal_keeps_lineage_outside_the_settlement_key(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(_bus(store)) as bus:
        planned = bus.call(URI, {}, actor="ops-user", roles=("ops",), plan_only=True)
        plan_id = planned["plan_event_id"]
        try:
            bus.call(URI, {}, actor="intruder", roles=("nobody",), causation_id=plan_id)
        except UriBusAuthError:
            pass

        rows = _refusals(store)

    assert len(rows) == 1
    assert rows[0]["kind"] == "log" and rows[0]["status"] == "failed"
    assert rows[0]["causation_id"] is None, "a refusal must stay out of the settlement key space"
    metadata = json.loads(rows[0]["record_json"]).get("metadata") or {}
    assert metadata.get("requested_causation_id") == plan_id, "audit lineage must survive in metadata"


def test_refusal_alone_creates_no_settlement_entry(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(_bus(store)) as bus:
        try:
            bus.call(URI, {}, actor="intruder", roles=("nobody",))
        except UriBusAuthError:
            pass
        settled = store.settled_plan_statuses()
        refused_ids = [row["event_id"] for row in _refusals(store)]

    assert refused_ids, "the refusal must still be recorded for audit"
    assert settled == {}, "an audit refusal is not a settlement"
