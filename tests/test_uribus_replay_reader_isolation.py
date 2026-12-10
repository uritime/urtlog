"""Idempotent replay reads must not use the shared writer connection (RC5.52/RC5.53).

RC5.52 lost a gateway run to ``sqlite3.InterfaceError``: the settled-replay lookup
read through ``store.conn`` while the writer thread used the same connection.
These tests make any read through ``store.conn`` during a replay fail loudly.
"""
from __future__ import annotations

from contextlib import closing

import pytest

from urtlog import UnifiedRegistry, UrtLogStore, UrnVault
from urtlog.server import UrtServiceFacade

URI = "proc://test/replay/echo"


class _WriterGuard:
    """Stands in for the writer connection; any use during a replay is a failure."""

    def __init__(self, real):
        self.real = real
        self.used = 0

    def __getattr__(self, name):
        self.used += 1
        raise AssertionError(f"replay touched the shared writer connection ({name})")


@pytest.fixture()
def facade(tmp_path):
    with (
        closing(UrtLogStore(tmp_path / "store")) as store,
        closing(UnifiedRegistry(tmp_path / "reg")) as reg,
    ):
        service = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg)
        service.uribus.register_handler(URI, lambda args, _env: {"echo": args.get("msg")}, allowed_roles={"assistant"})
        yield service


def _call(service, key, msg="hi"):
    return service.uribus.call(URI, {"msg": msg}, actor="tester", roles=("assistant",), idempotency_key=key)


def _with_guarded_writer(store, action):
    real = store.conn
    guard = _WriterGuard(real)
    store.conn = guard
    try:
        return action(), guard
    finally:
        store.conn = real


def test_settled_replay_receipt_reads_through_an_isolated_reader(facade):
    first = _call(facade, "key-1")
    receipt, guard = _with_guarded_writer(facade.uribus.store, lambda: _call(facade, "key-1"))
    assert guard.used == 0
    assert receipt.get("replayed") is True
    assert {k: v for k, v in receipt.items() if k != "replayed"} == {
        k: v for k, v in first.items() if k != "replayed"
    }


def test_fast_replay_holds_no_transaction_and_writer_still_works_afterwards(facade):
    _call(facade, "key-2")
    store = facade.uribus.store
    receipt, guard = _with_guarded_writer(store, lambda: _call(facade, "key-2"))
    assert guard.used == 0 and receipt["replayed"] is True
    # The writer connection is untouched and a new key still commits normally.
    assert store.conn.in_transaction is False
    fresh = _call(facade, "key-3", msg="other")
    assert fresh.get("replayed") is not True
