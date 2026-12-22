"""Unit tests for decomposed UriBus._dispatch_call helpers."""
from __future__ import annotations

from contextlib import closing
from pathlib import Path

import pytest

from urtlog import UriBus, UrnVault, UrtLogStore
from urtlog.uribus import UriBusAuthError, UriBusConflictError, UriBusError


def _make_bus(tmp_path: Path) -> tuple[UrtLogStore, UriBus]:
    store = UrtLogStore(tmp_path / "store")
    vault = UrnVault(tmp_path / "vault", policy=store.policy)
    bus = UriBus(store, vault=vault)
    return store, bus


def test_dispatch_ephemeral_and_non_ephemeral_outcomes(tmp_path: Path) -> None:
    store, bus = _make_bus(tmp_path)
    with closing(store):
        bus.register_handler(
            "proc://uribus/test/ephemeral",
            lambda args, _env: {"hit": bool(args.get("ephemeral"))},
            allowed_roles=("ops",),
            ephemeral_if=lambda res: bool(res.get("hit")),
        )
        ephemeral = bus.call("proc://uribus/test/ephemeral", {"ephemeral": True}, actor="svc:a", roles=("ops",))
        assert ephemeral["ok"] is True
        assert ephemeral["ephemeral"] is True
        assert ephemeral["plan_event_id"] is None
        assert ephemeral["log_event_id"] is None

        persisted = bus.call("proc://uribus/test/ephemeral", {"ephemeral": False}, actor="svc:a", roles=("ops",))
        assert persisted["ok"] is True
        assert "ephemeral" not in persisted
        assert persisted["plan_event_id"] is not None
        assert store.get_record(persisted["plan_event_id"]) is not None


def test_dispatch_ephemeral_exceptions_persist_and_settle(tmp_path: Path) -> None:
    store, bus = _make_bus(tmp_path)
    with closing(store):
        def _fail(args, _env):
            if args.get("typed"):
                raise UriBusError("TYPED_ERR", "typed failure", status_http=422)
            raise RuntimeError("boom-runtime")

        bus.register_handler(
            "proc://uribus/test/ephemeral-err",
            _fail,
            allowed_roles=("ops",),
            ephemeral_if=lambda _res: True,
        )
        with pytest.raises(UriBusError, match="typed failure"):
            bus.call("proc://uribus/test/ephemeral-err", {"typed": True}, actor="svc:a", roles=("ops",))

        runtime_res = bus.call("proc://uribus/test/ephemeral-err", {"typed": False}, actor="svc:a", roles=("ops",))
        assert runtime_res["ok"] is False
        assert runtime_res["error"]["code"] == "EXECUTION_ERROR"
        assert runtime_res["plan_event_id"] is not None


def test_dispatch_idempotent_plan_replay_and_policy_mismatch(tmp_path: Path) -> None:
    store, bus = _make_bus(tmp_path)
    with closing(store):
        bus.register_handler(
            "proc://uribus/test/idem-plan",
            lambda _args, _env: {"done": True},
            allowed_roles=("ops",),
        )
        first = bus.call(
            "proc://uribus/test/idem-plan", {"x": 1},
            actor="svc:a", roles=("ops",), idempotency_key="k-plan", plan_only=True,
        )
        assert first["status"] == "planned"
        assert first["replayed"] is False

        second = bus.call(
            "proc://uribus/test/idem-plan", {"x": 1},
            actor="svc:a", roles=("ops",), idempotency_key="k-plan", plan_only=True,
        )
        assert second["status"] == "planned"
        assert second["plan_event_id"] == first["plan_event_id"]
        assert second["replayed"] is True

        with pytest.raises(UriBusConflictError, match="different execution policy"):
            bus.call(
                "proc://uribus/test/idem-plan", {"x": 1},
                actor="svc:a", roles=("ops",), idempotency_key="k-plan",
                plan_only=True, requires_explicit_execution=True,
            )


def test_dispatch_unauthorized_records_preflight_refusal(tmp_path: Path) -> None:
    store, bus = _make_bus(tmp_path)
    with closing(store):
        bus.register_handler(
            "proc://uribus/test/restricted",
            lambda _args, _env: {"ok": True},
            allowed_roles=("admin",),
        )
        with pytest.raises(UriBusAuthError):
            bus.call("proc://uribus/test/restricted", {}, actor="svc:viewer", roles=("viewer",))
