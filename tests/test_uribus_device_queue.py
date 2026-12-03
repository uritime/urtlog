"""ticket-137: durable per-device command queue steered through proc://uribus/device/queue/*."""
from __future__ import annotations

from contextlib import closing
from pathlib import Path

import pytest

from urtlog import AccessContext, UnifiedRegistry, UriBusAuthError, UrtLogStore, UrtServiceFacade, UrnVault
from urtlog.uribus_device_queue import DEVICE_QUEUE_HANDLERS, DeviceCommandQueue, DeviceQueueError


class Clock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


def _queue(tmp_path: Path) -> tuple[DeviceCommandQueue, Clock]:
    clock = Clock()
    return DeviceCommandQueue(tmp_path / "state", clock=clock), clock


def _enqueue(q: DeviceCommandQueue, clock: Clock, text: str, **kw) -> dict:
    clock.now += 1
    return q.enqueue("lenovo", {"type": "notify", "text": text}, actor="ops-1", **kw)


def test_lease_order_follows_lanes_then_age_and_ack_finishes(tmp_path):
    q, clock = _queue(tmp_path)
    first = _enqueue(q, clock, "old command")
    alarm = _enqueue(q, clock, "alarm", lane=0)
    _enqueue(q, clock, "newer command")
    leased = q.lease("lenovo")
    assert leased["id"] == alarm["id"] and leased["status"] == "leased" and leased["attempts"] == 1
    assert q.ack("lenovo", alarm["id"], ok=True, detail="shown")["status"] == "done"
    assert q.lease("lenovo")["id"] == first["id"]
    with pytest.raises(DeviceQueueError, match="not one of leased"):
        q.ack("lenovo", alarm["id"], ok=True)


def test_hold_blocks_delivery_until_release(tmp_path):
    q, clock = _queue(tmp_path)
    cmd = _enqueue(q, clock, "wait")
    q.hold("lenovo", actor="ops-1", reason="maintenance")
    listed = q.list("lenovo")
    assert listed["held"]["reason"] == "maintenance" and q.lease("lenovo") is None
    q.release("lenovo")
    assert q.lease("lenovo")["id"] == cmd["id"]


def test_cancel_clear_and_reprioritize(tmp_path):
    q, clock = _queue(tmp_path)
    a, b, c = (_enqueue(q, clock, t) for t in ("a", "b", "c"))
    assert q.cancel("lenovo", a["id"])["status"] == "cancelled"
    assert q.reprioritize("lenovo", c["id"], 0)["lane"] == 0
    assert q.lease("lenovo")["id"] == c["id"]
    assert q.clear("lenovo") == {"device": "lenovo", "cancelled": 1}  # b; c is leased, not cleared
    assert [x["id"] for x in q.list("lenovo")["commands"]] == [c["id"]]
    with pytest.raises(DeviceQueueError, match="only queued"):
        q.reprioritize("lenovo", c["id"], 2)
    with pytest.raises(DeviceQueueError, match="not found"):
        q.cancel("other-device", b["id"])


def test_ttl_expiry_and_lease_timeout(tmp_path):
    q, clock = _queue(tmp_path)
    stale = _enqueue(q, clock, "stale", ttl_s=60)
    fresh = _enqueue(q, clock, "fresh", ttl_s=3600)
    clock.now += 120
    leased = q.lease("lenovo", lease_s=30)
    assert leased["id"] == fresh["id"]
    assert q.list("lenovo", include_finished=True)["counts"]["expired"] == 1
    assert stale["id"] not in [x["id"] for x in q.list("lenovo")["commands"]]
    clock.now += 31  # the dispatcher vanished: the lease returns the command to the queue
    again = q.lease("lenovo")
    assert again["id"] == fresh["id"] and again["attempts"] == 2


def test_idempotency_and_validation(tmp_path):
    q, clock = _queue(tmp_path)
    one = _enqueue(q, clock, "x", idempotency_key="k-1")
    assert _enqueue(q, clock, "x", idempotency_key="k-1")["id"] == one["id"]
    for kwargs, message in (
        (dict(device="bad device"), "device must match"),
        (dict(command={"type": "Notify"}), "lower-case 'type'"),
        (dict(command={"type": "notify", "text": "x" * 5000}), "exceeds"),
        (dict(lane=9), "lane must be"),
        (dict(ttl_s=0), "ttl_s must be"),
    ):
        args = {"device": "lenovo", "command": {"type": "notify"}, "actor": "ops-1", **kwargs}
        with pytest.raises(DeviceQueueError, match=message):
            q.enqueue(args.pop("device"), args.pop("command"), **args)


def _ctx(roles: set[str], principal: str = "operator-1") -> AccessContext:
    return AccessContext(principal=principal, roles=frozenset(roles), groups=frozenset({"tellmesh"}),
                         max_sensitivity="secret")


def test_uribus_routes_roles_and_audit(tmp_path):
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg)
        ops, assistant, node = _ctx({"ops"}), _ctx({"assistant"}), _ctx({"node"}, "dispatcher")
        assert set(DEVICE_QUEUE_HANDLERS) <= set(facade.uribus_status(ops)["handlers"])

        def call(ctx, op, **arguments):
            return facade.uribus_call(ctx, {"uri": f"proc://uribus/device/queue/{op}", "arguments": arguments})

        def result(reply):
            return reply.get("result", reply) if isinstance(reply, dict) else reply

        queued = result(call(ops, "enqueue", device="lenovo", command={"type": "notify", "text": "hi"}))
        assert queued["status"] == "queued"
        listed = result(call(assistant, "list", device="lenovo"))
        assert [c["id"] for c in listed["commands"]] == [queued["id"]]
        with pytest.raises(UriBusAuthError):
            call(assistant, "enqueue", device="lenovo", command={"type": "notify"})
        with pytest.raises(UriBusAuthError):
            call(ops, "lease", device="lenovo")
        result(call(ops, "hold", device="lenovo", reason="check"))
        assert result(call(node, "lease", device="lenovo"))["command"] is None
        result(call(ops, "release", device="lenovo"))
        leased = result(call(node, "lease", device="lenovo"))["command"]
        assert result(call(node, "ack", device="lenovo", command_id=leased["id"], ok=True))["status"] == "done"
        audit = (store.state_dir / "events.jsonl").read_text(encoding="utf-8")
        for op in ("enqueue", "hold", "release", "lease", "ack"):
            assert f"proc://uribus/device/queue/{op}" in audit


def test_empty_lease_skips_redundant_audit_while_nonempty_lease_records_command_id(tmp_path):
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg)
        ops, node = _ctx({"ops"}), _ctx({"node"}, "dispatcher")
        journal = store.state_dir / "events.jsonl"

        def call(ctx, op, **arguments):
            return facade.uribus_call(ctx, {"uri": f"proc://uribus/device/queue/{op}", "arguments": arguments})

        assert call(node, "lease", device="lenovo")["result"]["command"] is None
        audit_before = journal.read_text(encoding="utf-8") if journal.exists() else ""
        assert "URN_OUT(urn:uritime:device-queue:lenovo)" not in audit_before

        queued = call(ops, "enqueue", device="lenovo", command={"type": "notify", "text": "ping"})["result"]
        leased = call(node, "lease", device="lenovo")["result"]["command"]
        assert leased["id"] == queued["id"]
        audit_after = journal.read_text(encoding="utf-8")
        assert f"URI(proc://uribus/device/queue/lease) URN_IN(urn:device:lenovo) URN_OUT(urn:uritime:device-command:{queued['id']})" in audit_after


def test_empty_lease_poll_is_ephemeral_and_real_lease_audits_command_id(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg)
        ops, node = _ctx({"ops"}), _ctx({"node"}, "dispatcher")
        journal = store.state_dir / "events.jsonl"

        # Empty polls take ephemeral fast-path: zero PLAN/LOG rows written.
        for _ in range(3):
            empty = facade.uribus_call(node, {"uri": "proc://uribus/device/queue/lease", "arguments": {"device": "lenovo"}})
            assert empty["ok"] is True
            assert empty["ephemeral"] is True
            assert empty["plan_event_id"] is None
            assert empty["log_event_id"] is None
            assert empty["result"] == {"command": None}
        assert not journal.exists()
        assert store.query(ops, limit=20) == []

        # plan_only=True and idempotency_key retain full durable execution semantics.
        planned = facade.uribus_call(
            node,
            {"uri": "proc://uribus/device/queue/lease", "arguments": {"device": "lenovo"}, "plan_only": True},
        )
        assert planned["plan_event_id"] is not None
        assert not planned.get("ephemeral")

        idem = facade.uribus_call(
            node,
            {"uri": "proc://uribus/device/queue/lease", "arguments": {"device": "lenovo"}, "idempotency_key": "lease-idem-1"},
        )
        assert idem["plan_event_id"] is not None
        assert idem["log_event_id"] is not None
        assert not idem.get("ephemeral")

        # Enqueue and lease a real command -> full audit & real URN_OUT(urn:uritime:device-command:<id>).
        enq = facade.uribus_call(
            ops,
            {"uri": "proc://uribus/device/queue/enqueue", "arguments": {"device": "lenovo", "command": {"type": "notify", "text": "real"}}},
        )
        cmd_id = enq["result"]["id"]
        leased = facade.uribus_call(node, {"uri": "proc://uribus/device/queue/lease", "arguments": {"device": "lenovo"}})
        assert leased["ok"] is True
        assert not leased.get("ephemeral")
        assert "reconciled_from_source" not in leased
        assert leased["plan_event_id"] is not None
        assert leased["log_event_id"] is not None
        assert leased["result"]["command"]["id"] == cmd_id

        journal_lines = journal.read_text(encoding="utf-8").splitlines()
        assert any(
            "proc://uribus/device/queue/lease" in line and f"urn:uritime:device-command:{cmd_id}" in line
            for line in journal_lines
        )

        # Unauthorized call fails closed AND persists audit trail.
        with pytest.raises(UriBusAuthError):
            facade.uribus_call(ops, {"uri": "proc://uribus/device/queue/lease", "arguments": {"device": "lenovo"}})
        assert "STATUS(failed)" in journal.read_text(encoding="utf-8")
