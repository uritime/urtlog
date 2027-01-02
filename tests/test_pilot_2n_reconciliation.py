"""PILOT-2N-04. Isolated URTLog replay, including the URI Bus lost-response gap."""
from __future__ import annotations

from contextlib import ExitStack, closing
from dataclasses import replace
import json
import multiprocessing
import os
from pathlib import Path

import pytest

from urtlog.dsl import OperationUri, UrtEventRecord, UrtTime
from urtlog.pilot_reconciliation import DeliveryIdentity, reconcile_delivery
from urtlog.security_acl import AccessContext
from urtlog.store import UrtLogStore


REQUEST = DeliveryIdentity(
    request_id="pilot-req-1",
    correlation_id="urn:fixture:reactor:pilot-1",
    idempotency_key="pilot-key-1",
    source_node="fixture-a",
    target_node="fixture-b",
)
CTX = AccessContext(principal="pilot-reader")
ACK = "ack-pilot-1"


def _event(side, number, phase, ack="", identity=REQUEST):
    source, target = identity.source_node, identity.target_node
    node = source if side == "send" else target
    ids = {
        "request_id": identity.request_id,
        "correlation_id": identity.correlation_id,
        "idempotency_key": identity.idempotency_key,
        "ack_id": ack,
    }
    readings = {
        "schema": "uritime.uribus.pilot-2n-delivery/v1",
        "node_id": node, **ids, "delivery_status": phase,
        "production_gate": "HOLD", "execution_authority": False,
    }
    if side == "send":
        readings["target_node"] = target
    return UrtEventRecord(
        event_id=f"{identity.request_id}-{side}-{number}",
        source="uribus", kind="sensor", actor="pilot-fixture",
        uri=OperationUri.parse(f"proc://pilot-2n/{node}/{side}"),
        urt=UrtTime(at_us=1_780_000_000_000_000 + number, anchor="sensor"),
        status="unknown" if phase == "unacknowledged" else "ok",
        metadata={
            **ids, "source_node": source, "target_node": target, "readings": readings,
            "placement_mode": "local-only",
        },
    )


@pytest.fixture
def stores(tmp_path):
    with UrtLogStore(tmp_path / "source") as source, UrtLogStore(tmp_path / "target") as target:
        yield source, target


def _check(stores, expected, ctx=CTX):
    report = reconcile_delivery(*stores, ctx, REQUEST)
    assert report["status"] == expected
    assert report["acknowledged"] is (expected == "acknowledged")
    assert report["correlation_id"] == REQUEST.correlation_id
    assert report["production_gate"] == "HOLD"
    assert report["execution_authority"] is False
    assert report["effect_verified"] is False
    if not report["acknowledged"]:
        assert report["ack_id"] is None
    return report


def test_sent_ok_or_a_single_receipt_is_insufficient(stores):
    source, target = stores
    _check(stores, "unknown")
    source.append(_event("send", 1, "sent"))
    _check(stores, "unknown")
    source.append(_event("send", 2, "acknowledged", ACK))
    _check(stores, "unknown")
    target.append(_event("receive", 1, "acknowledged", ACK))
    assert _check(stores, "acknowledged")["ack_id"] == ACK
    source.append(_event("send", 3, "sent"))
    _check(stores, "unknown")
    source.append(_event("send", 4, "unacknowledged"))
    report = _check(stores, "unknown")
    assert report["sender"]["unacknowledged"] == 1


def test_last_attempt_across_pages_and_same_correlation_on_another_request(stores):
    source, target = stores
    source.append(_event("send", 1, "sent"))
    source.append(_event("send", 2, "acknowledged", ACK))
    target.append(_event("receive", 1, "acknowledged", ACK))
    other = replace(REQUEST, request_id="other", idempotency_key="other-key")
    assert source.append_many(_event("send", n, "sent", identity=other) for n in range(3, 104)) == 101
    _check(stores, "acknowledged")
    source.append(_event("send", 104, "sent"))
    assert _check(stores, "unknown")["sender"]["sent"] == 2


def test_reconciliation_obeys_record_visibility(stores):
    source, target = stores
    source.append(_event("send", 1, "sent"))
    source.append(_event("send", 2, "acknowledged", ACK))
    target.append(replace(_event("receive", 1, "acknowledged", ACK), sensitivity="restricted"))
    hidden = _check(stores, "unknown")
    assert hidden["receiver"]["acknowledged"] == 0
    assert ACK not in json.dumps(hidden)
    _check(stores, "acknowledged", replace(CTX, max_sensitivity="restricted"))


@pytest.mark.parametrize("damage", [
    "request", "correlation", "idempotency", "metadata", "sender", "target",
    "node", "route", "ack", "empty", "wrong-status", "authority", "phase", "gate",
])
def test_conflicting_visible_binding_cannot_confirm_delivery(stores, damage):
    source, target = stores
    source.append(_event("send", 1, "sent"))
    source.append(_event("send", 2, "acknowledged", ACK))
    row = _event("receive", 1, "acknowledged", ACK)
    data = row.metadata
    readings = data["readings"]
    if damage in {"request", "correlation", "idempotency", "ack", "empty"}:
        field = {"request": "request_id", "correlation": "correlation_id",
                 "idempotency": "idempotency_key"}.get(damage, "ack_id")
        data[field] = readings[field] = "" if damage == "empty" else "other"
    elif damage == "metadata":
        data["correlation_id"] = "elsewhere"
    elif damage == "sender":
        data["source_node"] = "another"
    elif damage == "target":
        data["target_node"] = "another"
    elif damage == "node":
        readings["node_id"] = "another"
    elif damage == "route":
        row = replace(row, uri=OperationUri.parse("proc://pilot-2n/fixture-a/send"))
    elif damage == "wrong-status":
        row = replace(row, status="unknown")
    elif damage == "authority":
        readings["execution_authority"] = True
    elif damage == "phase":
        readings["delivery_status"] = "sent"
    elif damage == "gate":
        readings["production_gate"] = "PASS"
    target.append(row)
    _check(stores, "conflict")


def test_multiple_acceptances_and_duplicate_without_origin(stores):
    source, target = stores
    source.append(_event("send", 1, "sent"))
    source.append(_event("send", 2, "duplicate", ACK))
    target.append(_event("receive", 2, "duplicate", ACK))
    _check(stores, "unknown")
    target.append(_event("receive", 1, "acknowledged", ACK))
    _check(stores, "acknowledged")
    target.append(_event("receive", 3, "acknowledged", ACK))
    _check(stores, "conflict")


def test_same_store_and_empty_identity_refused(stores):
    with pytest.raises(ValueError):
        reconcile_delivery(stores[0], stores[0], CTX, REQUEST)
    with pytest.raises(ValueError):
        replace(REQUEST, source_node=REQUEST.target_node)
    with pytest.raises(ValueError):
        replace(REQUEST, correlation_id=" ")


def _replay(live, rebuilt):
    # Reuse the canonical record parser and strict insert. An existing event ID
    # with a different payload must stop replay.
    for source, target in zip(live, rebuilt, strict=True):
        with source.jsonl_path.open(encoding="utf-8") as journal:
            for line in journal:
                target.append(UrtEventRecord.from_dict(json.loads(line)), strict=True)
        args = dict(kind="sensor", source="uribus", order_asc=True)
        assert target.query(CTX, **args) == source.query(CTX, **args)


def test_durable_journal_replay_and_event_id_collision(stores, tmp_path):
    source, target = stores
    source.append(_event("send", 1, "sent"))
    source.append(_event("send", 2, "acknowledged", ACK))
    target.append(_event("receive", 1, "acknowledged", ACK))
    with UrtLogStore(tmp_path / "a") as a, UrtLogStore(tmp_path / "b") as b:
        _replay(stores, (a, b))
        snapshots = [item.jsonl_path.read_bytes() for item in (a, b)]
        _replay(stores, (a, b))
        assert _check((a, b), "acknowledged") == _check(stores, "acknowledged")
        with pytest.raises(ValueError, match="URTLOG-EVENT-ID-CONFLICT"):
            b.append(_event("receive", 1, "acknowledged", "different"), strict=True)
        assert snapshots == [item.jsonl_path.read_bytes() for item in (a, b)]


def _attempt(root, crash, *, lose_reply=False):
    from uribus import UriBus
    from uribus.pilot_delivery import DeliveryRequest, PilotNodeReceiver, PilotNodeSender

    request = DeliveryRequest(
        request_id=REQUEST.request_id, correlation_id=REQUEST.correlation_id,
        idempotency_key=REQUEST.idempotency_key, source_node=REQUEST.source_node,
        target_node=REQUEST.target_node, uri="proc://pilot-2n/echo/run",
    )
    with ExitStack() as stack:
        source, target = [stack.enter_context(UrtLogStore(root / node)) for node in ("source", "target")]
        left, right = [stack.enter_context(closing(UriBus(store))) for store in (source, target)]
        receiver = stack.enter_context(PilotNodeReceiver(request.target_node, target, right))
        sender = PilotNodeSender(request.source_node, source, left)

        def handle(delivery):
            with (root / "starts").open("a", encoding="utf-8") as f:
                print(delivery.correlation_id, file=f)
            return {"observed": delivery.correlation_id}

        def deliver(delivery):
            ack = receiver.receive(delivery, handler_fn=handle)
            if crash and ack.status == "acknowledged":
                os._exit(73)  # Receiver committed its ACK before the sender observed it.
            return None if lose_reply else ack

        return sender.deliver(request, deliver)


def test_restart_after_receiver_commit_before_ack_observation(tmp_path):
    pytest.importorskip("uribus.pilot_delivery", reason="requires URI Bus pilot delivery (#80)")
    process = multiprocessing.get_context("spawn").Process(target=_attempt, args=(tmp_path, True))
    process.start()
    try:
        process.join(timeout=45)
        assert process.exitcode == 73
    finally:
        if process.is_alive():
            process.terminate()
            process.join()
        process.close()

    with UrtLogStore(tmp_path / "replay-a") as a, UrtLogStore(tmp_path / "replay-b") as b:
        def replay(expected):
            with UrtLogStore(tmp_path / "source") as source, UrtLogStore(tmp_path / "target") as target:
                _replay((source, target), (a, b))
                assert _check((source, target), expected) == _check((a, b), expected)
                return _check((a, b), expected)

        before = replay("unknown")
        assert before["receiver"]["acknowledged"] == 1
        # The receiver's own persistent idempotency database survives restart.
        # Only the read models are reconstructed from the event journals.
        ack = _attempt(tmp_path, False)
        assert ack.status == "duplicate" and ack.execution_count == 1
        assert _attempt(tmp_path, False).ack_id == ack.ack_id
        after = replay("acknowledged")
        assert after["ack_id"] == ack.ack_id
        assert after["sender"]["sent"] == 3 and after["receiver"]["duplicate"] == 2
        assert (tmp_path / "starts").read_text().splitlines() == [REQUEST.correlation_id]


def test_out_of_order_or_unpaired_receipt_never_confirms(stores):
    source, target = stores
    source.append(_event("send", 1, "acknowledged", ACK))
    target.append(_event("receive", 1, "acknowledged", ACK))
    _check(stores, "conflict")


def test_late_conflicting_replay_does_not_replace_a_previous_ack(stores):
    source, target = stores
    source.append(_event("send", 1, "sent"))
    source.append(_event("send", 2, "acknowledged", ACK))
    target.append(_event("receive", 1, "acknowledged", ACK))
    _check(stores, "acknowledged")
    target.append(_event("receive", 2, "duplicate", "other"))
    _check(stores, "conflict")


def test_real_sender_receives_no_ack_after_an_earlier_success(tmp_path):
    pytest.importorskip("uribus.pilot_delivery", reason="requires URI Bus pilot delivery (#80)")
    assert _attempt(tmp_path, False).acknowledged
    lost = _attempt(tmp_path, False, lose_reply=True)
    assert not lost.acknowledged and lost.status == "unacknowledged"
    with UrtLogStore(tmp_path / "source") as source, UrtLogStore(tmp_path / "target") as target:
        report = _check((source, target), "unknown")
        assert report["receiver"]["duplicate"] == 1
        assert report["sender"]["unacknowledged"] == 1
        assert report["sender"]["acknowledged"] == 1
        assert (tmp_path / "starts").read_text().splitlines() == [REQUEST.correlation_id]
