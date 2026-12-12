"""BUS-02: idempotency bound to tenant, actor, operation revision and arguments; replays re-authorized.

A settled receipt is not a standing grant. Every replay is authorized against the
handler as registered now, the key is scoped to tenant and actor, the input digest
binds the arguments and the declared operation revision, and a crash between PLAN
and LOG never turns a retry into a second execution.
"""

from __future__ import annotations

import multiprocessing
import os
from contextlib import closing
from hashlib import sha256
from pathlib import Path

import pytest

from urtlog.security_acl import AccessContext
from urtlog.store import UrtLogStore
from urtlog.uribus import (
    UriBus,
    UriBusAuthError,
    UriBusConflictError,
    UriBusError,
    canonical_bus_bytes,
)

URI = "proc://bus02/charge/run"


class Counter:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def __call__(self, arguments, envelope):
        self.calls.append(dict(arguments))
        return {"charged": arguments.get("amount"), "n": len(self.calls)}


def _bus(store: UrtLogStore, fn, **handler) -> UriBus:
    bus = UriBus(store, node_id="bus-02", register_builtins=False)
    bus.register_handler(URI, fn, **handler)
    return bus


def test_replay_is_reauthorized_with_the_callers_current_roles(tmp_path: Path) -> None:
    counter = Counter()
    with closing(UrtLogStore(tmp_path / "u.sqlite3")) as store, closing(
        _bus(store, counter, allowed_roles=("ops",))
    ) as bus:
        first = bus.call(URI, {"amount": 5}, actor="alice", roles=("ops",), idempotency_key="k1")
        again = bus.call(URI, {"amount": 5}, actor="alice", roles=("ops",), idempotency_key="k1")
        assert first.get("replayed") is False and again["replayed"] is True
        with pytest.raises(UriBusAuthError) as refused:
            bus.call(URI, {"amount": 5}, actor="alice", roles=("viewer",), idempotency_key="k1")
        assert refused.value.code == "FORBIDDEN"
        with pytest.raises(UriBusAuthError):
            bus.try_fast_replay(URI, {"amount": 5}, actor="alice", idempotency_key="k1", roles=("viewer",))
        with pytest.raises(UriBusAuthError):
            bus.try_fast_replay(URI, {"amount": 5}, actor="alice", idempotency_key="k1")
        fast = bus.try_fast_replay(URI, {"amount": 5}, actor="alice", idempotency_key="k1", roles=("ops",))
        assert fast is not None and fast["replayed"] is True
        assert len(counter.calls) == 1


def test_revoked_grant_after_restart_refuses_the_settled_replay(tmp_path: Path) -> None:
    counter = Counter()
    path = tmp_path / "u.sqlite3"
    with closing(UrtLogStore(path)) as store, closing(_bus(store, counter, allowed_roles=("ops",))) as bus:
        bus.call(URI, {"amount": 7}, actor="alice", roles=("ops",), idempotency_key="k1")
    with closing(UrtLogStore(path)) as store, closing(_bus(store, counter, allowed_roles=("admin",))) as bus:
        with pytest.raises(UriBusAuthError):
            bus.call(URI, {"amount": 7}, actor="alice", roles=("ops",), idempotency_key="k1")
        with pytest.raises(UriBusAuthError):
            bus.try_fast_replay(URI, {"amount": 7}, actor="alice", idempotency_key="k1", roles=("ops",))
        replay = bus.call(URI, {"amount": 7}, actor="alice", roles=("admin",), idempotency_key="k1")
        assert replay["replayed"] is True
    assert len(counter.calls) == 1


def test_conflicting_payload_is_rejected_without_execution(tmp_path: Path) -> None:
    counter = Counter()
    with closing(UrtLogStore(tmp_path / "u.sqlite3")) as store, closing(_bus(store, counter)) as bus:
        bus.call(URI, {"amount": 1}, actor="alice", idempotency_key="k1")
        with pytest.raises(UriBusConflictError) as conflict:
            bus.call(URI, {"amount": 2}, actor="alice", idempotency_key="k1")
        assert conflict.value.code == "IDEMPOTENCY_CONFLICT"
        assert counter.calls == [{"amount": 1}]


def test_tenant_and_actor_scope_the_key(tmp_path: Path) -> None:
    counter = Counter()
    with closing(UrtLogStore(tmp_path / "u.sqlite3")) as store, closing(_bus(store, counter)) as bus:
        bus.call(URI, {"amount": 1}, actor="alice", idempotency_key="k1")
        other_actor = bus.call(URI, {"amount": 1}, actor="bob", idempotency_key="k1")
        other_tenant = bus.call(URI, {"amount": 1}, actor="alice", tenant="t2", idempotency_key="k1")
        assert other_actor["replayed"] is False and other_tenant["replayed"] is False
        assert len(counter.calls) == 3


def test_operation_revision_is_bound_into_the_key(tmp_path: Path) -> None:
    counter = Counter()
    path = tmp_path / "u.sqlite3"
    with closing(UrtLogStore(path)) as store, closing(_bus(store, counter, revision="1")) as bus:
        assert bus.resolve_handler(URI).revision == "1"
        bus.call(URI, {"amount": 3}, actor="alice", idempotency_key="k1")
    with closing(UrtLogStore(path)) as store, closing(_bus(store, counter, revision="2")) as bus:
        with pytest.raises(UriBusConflictError) as conflict:
            bus.call(URI, {"amount": 3}, actor="alice", idempotency_key="k1")
        assert conflict.value.code == "IDEMPOTENCY_CONFLICT"
        assert bus.try_fast_replay(URI, {"amount": 3}, actor="alice", idempotency_key="k1") is None
    with closing(UrtLogStore(path)) as store, closing(_bus(store, counter, revision="1")) as bus:
        assert bus.call(URI, {"amount": 3}, actor="alice", idempotency_key="k1")["replayed"] is True
    assert len(counter.calls) == 1


def test_unversioned_handlers_keep_the_pre_revision_digest() -> None:
    from urtlog.dsl import OperationUri

    op = OperationUri.parse(URI)
    legacy = sha256(canonical_bus_bytes({"uri": URI, "args": {"a": 1}})).hexdigest()
    assert UriBus._input_digest(op, {"a": 1}, {"revision": None}) == legacy
    assert UriBus._input_digest(op, {"a": 1}, None) == legacy
    assert UriBus._input_digest(op, {"a": 1}, {"revision": "1"}) != legacy


@pytest.mark.parametrize("revision", ["", "  ", "a\nb", 3])
def test_invalid_revision_is_refused(tmp_path: Path, revision) -> None:
    with closing(UrtLogStore(tmp_path / "u.sqlite3")) as store, closing(
        UriBus(store, node_id="bus-02", register_builtins=False)
    ) as bus:
        with pytest.raises(UriBusError) as refused:
            bus.register_handler(URI, Counter(), revision=revision)
        assert refused.value.code == "INVALID_REVISION"
        assert bus.handler_patterns() == ()


def _crash_inside_handler(path: str) -> None:
    def crash(arguments, envelope):
        os._exit(70)  # the effect may or may not have happened; no LOG is written

    with closing(UrtLogStore(Path(path))) as store:
        bus = _bus(store, crash, allowed_roles=("ops",))
        bus.call(URI, {"amount": 9}, actor="alice", roles=("ops",), idempotency_key="crash")


def test_crash_between_plan_and_log_is_never_silently_re_executed(tmp_path: Path) -> None:
    path = tmp_path / "u.sqlite3"
    worker = multiprocessing.get_context("spawn").Process(target=_crash_inside_handler, args=(str(path),))
    worker.start()
    worker.join(timeout=60)
    try:
        assert worker.exitcode == 70
    finally:
        if worker.is_alive():
            worker.kill()
            worker.join(timeout=5)

    counter = Counter()
    with closing(UrtLogStore(path)) as store, closing(_bus(store, counter, allowed_roles=("ops",))) as bus:
        with pytest.raises(UriBusAuthError):
            bus.call(URI, {"amount": 9}, actor="alice", roles=("viewer",), idempotency_key="crash")
        with pytest.raises(UriBusConflictError) as pending:
            bus.call(URI, {"amount": 9}, actor="alice", roles=("ops",), idempotency_key="crash")
        assert pending.value.code == "IDEMPOTENCY_IN_PROGRESS" and pending.value.retryable is True
        with pytest.raises(UriBusConflictError) as conflict:
            bus.call(URI, {"amount": 10}, actor="alice", roles=("ops",), idempotency_key="crash")
        assert conflict.value.code == "IDEMPOTENCY_CONFLICT"
        ops = AccessContext(principal="ops-bot", roles=frozenset({"ops"}))
        report = bus.recover_unsettled_plans(ops, reexecute=True)
        assert report["unsettled_count"] == 1 and report["recovered_count"] == 0
        assert list(report["skipped_claims"].values()) == ["in_progress"]
    assert counter.calls == [], "an ambiguous in-flight effect must not be re-executed"


def test_persisted_plan_is_recovered_only_under_a_current_grant(tmp_path: Path) -> None:
    counter = Counter()
    path = tmp_path / "u.sqlite3"
    with closing(UrtLogStore(path)) as store, closing(_bus(store, counter, allowed_roles=("ops",))) as bus:
        planned = bus.call(URI, {"amount": 4}, actor="alice", roles=("ops",), idempotency_key="p1", plan_only=True)
        assert planned["status"] == "planned"

    with closing(UrtLogStore(path)) as store, closing(_bus(store, counter, allowed_roles=("ops",))) as bus:
        viewer = AccessContext(principal="ops-viewer", roles=frozenset({"viewer"}))
        denied = bus.recover_unsettled_plans(viewer, reexecute=True)
        assert denied["recovered_count"] == 0 and len(denied["skipped_unauthorized"]) == 1
        ops = AccessContext(principal="ops-bot", roles=frozenset({"ops"}))
        recovered = bus.recover_unsettled_plans(ops, reexecute=True)
        assert recovered["recovered_count"] == 1
        assert counter.calls == [{"amount": 4}]
        replay = bus.call(URI, {"amount": 4}, actor="alice", roles=("ops",), idempotency_key="p1")
        assert replay["replayed"] is True
        with pytest.raises(UriBusAuthError):
            bus.call(URI, {"amount": 4}, actor="alice", roles=("viewer",), idempotency_key="p1")
    assert len(counter.calls) == 1
