"""Plan acknowledgement records require a separate explicit execution call."""
from __future__ import annotations

from contextlib import closing, contextmanager
import json
from pathlib import Path
from threading import Event, Thread
from typing import Any, Iterator
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

import pytest

from urtlog import AccessContext, UnifiedRegistry, UriBus, UrnVault, UrtLogStore, UrtServiceFacade, build_rest_server
from urtlog.uribus_pilot import compute_plan_to_log_metrics
from urtlog.uribus_plan_ack import PLAN_ACK_MEDIA_TYPE


URI = "proc://uribus/test/explicit-read"


@contextmanager
def _serve(tmp_path: Path) -> Iterator[tuple[str, UrtServiceFacade]]:
    with (
        closing(UrtLogStore(tmp_path)) as store,
        closing(UnifiedRegistry(tmp_path, policy=store.policy)) as registry,
    ):
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault", policy=store.policy), registry)
        principal = AccessContext(principal="service:test", roles=frozenset({"ops", "assistant"}))
        server = build_rest_server(facade, host="127.0.0.1", port=0, default_ctx=principal)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_address[1]}/v1/uribus/call", facade
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


def _request(url: str, body: dict[str, Any], accept: str = "application/json") -> tuple[int, Any, dict[str, Any]]:
    headers = {"Content-Type": "application/json", "Accept": accept}
    req = Request(url, method="POST", headers=headers, data=json.dumps(body).encode())
    try:
        response = build_opener(ProxyHandler({})).open(req, timeout=3)
    except HTTPError as error:
        response = error
    with response:
        return response.status, response.headers, json.load(response)


@pytest.mark.parametrize("with_key", [False, True])
def test_negotiated_plan_is_never_run_by_generic_recovery(tmp_path: Path, with_key: bool) -> None:
    calls: list[str] = []
    with _serve(tmp_path) as (url, facade):
        facade.uribus.register_handler(
            URI,
            lambda _args, env: calls.append(env.command_id) or {"read": True},
            allowed_roles=("ops",),
        )
        body: dict[str, Any] = {"uri": URI, "arguments": {}, "plan_only": True}
        if with_key:
            body["idempotency_key"] = "explicit-read"
        status, _, staged = _request(url, body, PLAN_ACK_MEDIA_TYPE)
        assert status == 202
        plan_id = staged["plan_event_id"]
        assert facade.store.get_record(plan_id).metadata["requires_explicit_execution"] is True

        inspector = AccessContext(principal="service:recovery-fixture", roles=frozenset({"ops"}))
        discovered = facade.uribus.recover_unsettled_plans(inspector)
        assert discovered["requires_explicit_execution"] == [plan_id]
        restarted = facade.uribus.recover_unsettled_plans(inspector, reexecute=True)
        assert restarted["requires_explicit_execution"] == [plan_id]
        assert restarted["recovered_count"] == 0 and not calls

        metrics = compute_plan_to_log_metrics(facade.store, inspector, stale_after_seconds=0)
        assert metrics["unsettled_pending"] == 1
        assert metrics["awaiting_explicit_execution"] == 1
        assert metrics["explicit_execution_in_flight"] == 0
        assert metrics["explicit_execution_unknown"] == 0

        status, _, terminal = _request(url, {**body, "plan_only": False})
        assert status == 200 and terminal["status"] == "succeeded"
        assert len(calls) == 1
        if with_key:
            assert terminal["plan_event_id"] == plan_id
            metrics = compute_plan_to_log_metrics(facade.store, inspector)
            assert metrics["awaiting_explicit_execution"] == 0 and metrics["settled_total"] == 1
        else:
            assert terminal["plan_event_id"] != plan_id
            recovered = facade.uribus.recover_unsettled_plans(inspector, reexecute=True)
            assert recovered["requires_explicit_execution"] == [plan_id] and len(calls) == 1


def test_recovery_checks_authoritative_marker_even_if_projection_omits_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    owner = AccessContext(principal="service:owner", roles=frozenset({"ops"}))
    calls: list[str] = []
    with closing(UrtLogStore(tmp_path)) as store:
        bus = UriBus(store=store)
        bus.register_handler(
            URI,
            lambda _args, env: calls.append(env.command_id) or {"read": True},
            allowed_roles=("ops",),
        )
        plan = bus.call(
            URI,
            {},
            actor=owner.principal,
            roles=owner.roles,
            plan_only=True,
            requires_explicit_execution=True,
        )
        query = store.query

        def without_projected_marker(*args: Any, **kwargs: Any) -> list[dict[str, Any]]:
            rows = query(*args, **kwargs)
            for row in rows:
                row.get("metadata", {}).pop("requires_explicit_execution", None)
            return rows

        monkeypatch.setattr(store, "query", without_projected_marker)
        result = bus.recover_unsettled_plans(owner, reexecute=True)
        assert result["requires_explicit_execution"] == [plan["plan_event_id"]]
        assert result["recovered_count"] == 0 and not calls


def test_key_reserved_before_protected_mode_cannot_gain_the_protection_by_replay(tmp_path: Path) -> None:
    body = {"uri": URI, "arguments": {}, "plan_only": True, "idempotency_key": "existing-legacy-plan"}
    with _serve(tmp_path) as (url, facade):
        facade.uribus.register_handler(URI, lambda *_: {"read": True}, allowed_roles=("ops",))
        status, _, older = _request(url, body)
        assert status == 200 and older["status"] == "planned"
        status, _, conflict = _request(url, body, PLAN_ACK_MEDIA_TYPE)
        assert status == 409 and conflict["code"] == "EXPLICIT_EXECUTION_POLICY_MISMATCH"
        assert "requires_explicit_execution" not in facade.store.get_record(older["plan_event_id"]).metadata


def test_promoted_plan_is_reported_as_running_without_duplicate_recovery(tmp_path: Path) -> None:
    owner = AccessContext(principal="service:owner", roles=frozenset({"ops"}))
    started = Event()
    release = Event()
    failures: list[Exception] = []
    executions: list[str] = []

    def read(_args: Any, env: Any) -> dict[str, bool]:
        executions.append(env.command_id)
        started.set()
        if not release.wait(15):
            raise TimeoutError("fixture execution was not released")
        return {"read": True}

    with closing(UrtLogStore(tmp_path)) as store:
        bus = UriBus(store=store)
        bus.register_handler(URI, read, allowed_roles=("ops",), concurrent_io=True)
        options: dict[str, Any] = {
            "actor": owner.principal,
            "roles": owner.roles,
            "idempotency_key": "explicit-promotion",
        }
        plan = bus.call(URI, {}, **options, plan_only=True, requires_explicit_execution=True)

        def execute() -> None:
            try:
                bus.call(URI, {}, **options)
            except Exception as error:  # noqa: BLE001
                failures.append(error)

        worker = Thread(target=execute)
        worker.start()
        try:
            assert started.wait(5)
            metrics = compute_plan_to_log_metrics(store, owner, stale_after_seconds=0)
            assert metrics["awaiting_explicit_execution"] == 0
            assert metrics["explicit_execution_in_flight"] == 1
            recovered = bus.recover_unsettled_plans(owner, reexecute=True)
            assert recovered["requires_explicit_execution"] == [plan["plan_event_id"]]
            assert recovered["recovered_count"] == 0 and len(executions) == 1
        finally:
            release.set()
            worker.join(timeout=5)
        assert not worker.is_alive() and not failures
        metrics = compute_plan_to_log_metrics(store, owner)
        assert metrics["explicit_execution_in_flight"] == 0
        assert metrics["settled_succeeded"] == 1


def test_explicit_execution_policy_requires_plan_only(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path)) as store:
        bus = UriBus(store=store)
        with pytest.raises(ValueError, match="plan-only"):
            bus.call(URI, {}, actor="ops", roles=("ops",), plan_only=False, requires_explicit_execution=True)
