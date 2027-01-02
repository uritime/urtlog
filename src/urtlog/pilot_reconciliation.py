"""Reconcile a URI Bus pilot delivery from two policy-visible URTLog projections.

The input stores must be quiescent for the duration of a readback. Only the
order within a single journal matters. An observed ACK says nothing about an
independent Reactor effect, its authorization, or production readiness.
"""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from .security_acl import AccessContext
from .store import UrtLogStore


_SCHEMA = "uritime.uribus.pilot-2n-delivery/v1"
_POSITIVE = ("acknowledged", "duplicate")
_PHASES = ("sent", "unacknowledged", *_POSITIVE)


def _identifier(value: object) -> bool:
    return isinstance(value, str) and bool(value) and not any(ch.isspace() for ch in value)


@dataclass(frozen=True)
class DeliveryIdentity:
    request_id: str
    correlation_id: str
    idempotency_key: str
    source_node: str
    target_node: str

    def __post_init__(self) -> None:
        if not all(_identifier(value) for value in vars(self).values()):
            raise ValueError("pilot identifiers must be nonempty and contain no whitespace")
        if self.source_node == self.target_node:
            raise ValueError("two different nodes are required")


def _visible_events(store: UrtLogStore, ctx: AccessContext) -> Iterator[dict[str, Any]]:
    cursor = None
    while True:
        page = store.query_page(
            ctx, kind="sensor", source="uribus", uri_service="pilot-2n",
            cursor=cursor, limit=100, order_asc=True,
        )
        yield from page["items"]
        cursor = page["next_cursor"]
        if cursor is None:
            return


def _evidence(
    row: dict[str, Any], action: str, identity: DeliveryIdentity,
) -> tuple[str, str] | None:
    meta = row["metadata"]
    readings = meta.get("readings")
    if not isinstance(readings, dict):
        readings = {}
    # A correlation can span multiple operations. A collision on either
    # delivery key, however, must agree with the entire expected identity.
    if not any(
        item.get("request_id") == identity.request_id
        or item.get("idempotency_key") == identity.idempotency_key
        for item in (meta, readings)
    ):
        return None

    node = identity.source_node if action == "send" else identity.target_node
    phase = readings.get("delivery_status")
    ack = readings.get("ack_id")
    if (
        readings.get("schema") != _SCHEMA
        or row["uri"]["raw"] != f"proc://pilot-2n/{node}/{action}"
        or readings.get("node_id") != node
        or meta.get("source_node") != identity.source_node
        or meta.get("target_node") != identity.target_node
        or (action == "send" and readings.get("target_node") != identity.target_node)
        or any(
            item.get(key) != getattr(identity, key)
            for item in (meta, readings)
            for key in ("request_id", "correlation_id", "idempotency_key")
        )
        or readings.get("production_gate") != "HOLD"
        or readings.get("execution_authority") is not False
        or phase not in _PHASES
        or (phase == "sent" and action != "send")
        or row["status"] != ("unknown" if phase == "unacknowledged" else "ok")
        or ack != meta.get("ack_id")
        or (not _identifier(ack) if phase in _POSITIVE else ack != "")
    ):
        return "conflict", ""
    return phase, ack


def reconcile_delivery(
    sender: UrtLogStore, receiver: UrtLogStore, ctx: AccessContext, identity: DeliveryIdentity,
) -> dict[str, Any]:
    """Summarize one delivery, without executing it or modifying either journal.

    Each send opens a new attempt. A later unconfirmed attempt keeps the
    result unknown even when an earlier attempt had a matching receipt.
    Duplicates may confirm a retry but cannot establish the original receipt.
    """
    if sender.db_path.samefile(receiver.db_path):
        raise ValueError("two distinct node stores are required")

    sent = dict.fromkeys(_PHASES, 0)
    received = dict.fromkeys(_PHASES, 0)
    ack_id = None
    conflict = False
    last = {}
    last_event = {}
    for store, action, counts in ((sender, "send", sent), (receiver, "receive", received)):
        for row in _visible_events(store, ctx):
            evidence = _evidence(row, action, identity)
            if evidence is None:
                continue
            phase, ack = evidence
            if phase == "conflict":
                conflict = True
                continue
            if action == "send" and phase != "sent" and last.get(action) != "sent":
                conflict = True
            if ack:
                if ack_id is not None and ack != ack_id:
                    conflict = True
                ack_id = ack
            counts[phase] += 1
            last[action] = phase
            last_event[action] = row["event_id"]

    if conflict or received["acknowledged"] > 1 or sent["acknowledged"] > 1:
        status = "conflict"
    elif (
        received["acknowledged"] == 1
        and last.get("send") in _POSITIVE and last.get("receive") in _POSITIVE
        and sent["duplicate"] <= received["duplicate"]
    ):
        status = "acknowledged"
    else:
        status = "unknown"
    return {
        "source_node": identity.source_node,
        "target_node": identity.target_node,
        "request_id": identity.request_id,
        "correlation_id": identity.correlation_id,
        "status": status,
        "acknowledged": status == "acknowledged",
        "ack_id": ack_id if status == "acknowledged" else None,
        "sender": sent,
        "receiver": received,
        "last_event": last_event,
        "effect_verified": False,
        "execution_authority": False,
        "production_gate": "HOLD",
    }
