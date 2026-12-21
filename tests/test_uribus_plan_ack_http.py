"""HTTP negotiation and legacy normalization of a stored UriBus plan."""
from __future__ import annotations

from contextlib import closing, contextmanager
import json
from pathlib import Path
from threading import Thread
from typing import Any, Iterator
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

import pytest

from urtlog import AccessContext, UnifiedRegistry, UrnVault, UrtLogStore, UrtServiceFacade, build_rest_server
from urtlog.uribus import UriBusConflictError, UriBusError
from urtlog.uribus_plan_ack import (
    PLAN_ACK_MEDIA_TYPE,
    PLAN_ACK_SCHEMA,
    normalize_legacy_plan_response,
    wants_plan_ack,
)


URI = "proc://uribus/system/ping"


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


def _request(url: str, body: dict[str, Any], accept: str = "application/json", role: str | None = None) -> tuple[int, Any, dict[str, Any]]:
    headers = {"Content-Type": "application/json", "Accept": accept}
    if role:
        headers["X-Urtlog-Roles"] = role
    req = Request(url, method="POST", headers=headers, data=json.dumps(body).encode())
    try:
        response = build_opener(ProxyHandler({})).open(req, timeout=3)
    except HTTPError as error:
        response = error
    with response:
        return response.status, response.headers, json.load(response)


@pytest.mark.parametrize(
    ("accept", "expected"),
    [
        ("", False),
        ("*/*", False),
        ("application/json", False),
        (PLAN_ACK_MEDIA_TYPE, True),
        (f"{PLAN_ACK_MEDIA_TYPE.upper()};q=0.6, application/json;q=0.2", True),
        (f"application/json;q=0.8, {PLAN_ACK_MEDIA_TYPE};q=0.7", False),
        (f"{PLAN_ACK_MEDIA_TYPE};q=0", False),
    ],
)
def test_negotiation_requires_preference_for_exact_media_type(accept: str, expected: bool) -> None:
    assert wants_plan_ack(accept) is expected


def test_planning_response_is_distinct_until_explicit_execute(tmp_path: Path) -> None:
    body = {"uri": URI, "arguments": {}, "idempotency_key": "safe-native-ping"}
    with _serve(tmp_path) as (url, _facade):
        status, headers, first = _request(url, {**body, "plan_only": True}, PLAN_ACK_MEDIA_TYPE)
        assert status == 202
        assert headers.get_content_type() == PLAN_ACK_MEDIA_TYPE
        assert headers["Vary"] == "Accept" and headers["Cache-Control"] == "no-store"
        assert set(first) == {
            "schema",
            "ok",
            "status",
            "uri",
            "tenant",
            "command_id",
            "plan_event_id",
            "node",
            "replayed",
            "grants_authority",
        }
        assert first["schema"] == PLAN_ACK_SCHEMA
        assert first["status"] == "planned" and first["grants_authority"] is False

        status, _, repeat_plan = _request(url, {**body, "plan_only": True}, PLAN_ACK_MEDIA_TYPE)
        assert status == 202 and repeat_plan == {**first, "replayed": True}

        status, headers, legacy = _request(url, {**body, "planOnly": True})
        assert status == 200 and headers.get_content_type() == "application/json"
        assert legacy["schema"] == "uritime.uribus/v1" and legacy["status"] == "planned"
        assert legacy["plan_event_id"] == first["plan_event_id"]
        assert "log_event_id" not in legacy

        status, _, terminal = _request(url, body)
        assert status == 200 and terminal["status"] == "succeeded"
        assert terminal["plan_event_id"] == first["plan_event_id"]

        status, _, repeat_exec = _request(url, body)
        assert status == 200 and repeat_exec["replayed"] is True
        assert repeat_exec["log_event_id"] == terminal["log_event_id"]

        status, headers, settled = _request(url, {**body, "plan_only": True}, PLAN_ACK_MEDIA_TYPE)
        assert status == 409 and headers.get_content_type() == "application/json"
        assert settled["code"] == "PLAN_ALREADY_SETTLED"
        assert "log_event_id" not in settled


@pytest.mark.parametrize(
    ("edits", "reason"),
    [
        ({}, "PLAN_ACK_REQUIRES_PLAN_ONLY"),
        ({"plan_only": False}, "PLAN_ACK_REQUIRES_PLAN_ONLY"),
        ({"plan_only": "true"}, "PLAN_ACK_REQUIRES_PLAN_ONLY"),
        ({"plan_only": True, "planOnly": False}, "PLAN_ACK_REQUIRES_PLAN_ONLY"),
        ({"plan_only": True, "uri": "proc://elsewhere/test"}, "PLAN_ACK_URI_UNSUPPORTED"),
        ({"plan_only": True, "tenant": None}, "PLAN_ACK_TENANT_INVALID"),
        ({"plan_only": True, "grants": ["fixture"]}, "PLAN_ACK_REQUEST_INVALID"),
        ({"plan_only": True, "idempotency_key": "a", "idempotencyKey": "b"}, "PLAN_ACK_IDEMPOTENCY_INVALID"),
    ],
)
def test_bad_plan_ack_request_never_dispatches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, edits: dict[str, Any], reason: str
) -> None:
    calls: list[Any] = []

    def spy(*args: Any, **kwargs: Any) -> Any:
        calls.append((args, kwargs))
        pytest.fail("invalid capability must be refused before the runtime is called")

    with _serve(tmp_path) as (url, facade):
        monkeypatch.setattr(facade, "uribus_call", spy)
        response, _, error = _request(url, {"uri": URI, "arguments": {}, **edits}, PLAN_ACK_MEDIA_TYPE)
    assert response == 400 and error["code"] == reason
    assert calls == []


def test_roles_are_checked_for_a_negotiated_plan(tmp_path: Path) -> None:
    uri = "proc://uribus/test/private-read"
    executed: list[Any] = []
    with _serve(tmp_path) as (url, facade):
        facade.uribus.register_handler(uri, lambda *args: executed.append(args) or {"ok": True}, allowed_roles=("owner",))
        status, _, error = _request(
            url,
            {"uri": uri, "arguments": {}, "plan_only": True},
            PLAN_ACK_MEDIA_TYPE,
            role="assistant",
        )
        assert status == 403 and error["code"] == "FORBIDDEN"
        status, _, receipt = _request(
            url,
            {"uri": uri, "arguments": {}, "plan_only": True},
            PLAN_ACK_MEDIA_TYPE,
            role="owner",
        )
        assert status == 202 and receipt["grants_authority"] is False
    assert executed == []


def test_negative_media_quality_retains_legacy_response(tmp_path: Path) -> None:
    with _serve(tmp_path) as (url, _facade):
        status, headers, response = _request(
            url,
            {"uri": URI, "arguments": {}, "plan_only": True},
            PLAN_ACK_MEDIA_TYPE + ";q=0",
        )
    assert status == 200 and headers.get_content_type() == "application/json"
    assert response["schema"] == "uritime.uribus/v1" and response["status"] == "planned"


@pytest.mark.parametrize("params", (";q=garbage", ";q=1;q=0", ";version=2"))
def test_invalid_media_quality_is_rejected_before_planning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, params: str
) -> None:
    with _serve(tmp_path) as (url, facade):
        monkeypatch.setattr(facade, "uribus_call", lambda *_args: pytest.fail("unexpected plan"))
        status, _, body = _request(
            url,
            {"uri": URI, "arguments": {}, "plan_only": True},
            PLAN_ACK_MEDIA_TYPE + params,
        )
        assert status == 400 and body["code"] == "PLAN_ACK_ACCEPT_INVALID"


def test_dedicated_plan_path_cannot_fall_back_to_execution(tmp_path: Path) -> None:
    with _serve(tmp_path) as (call_url, _facade):
        plan_url = call_url.removesuffix("/call") + "/plans"
        body = {"uri": URI, "arguments": {}, "idempotency_key": "safe-plan-path"}
        status, _, error = _request(plan_url, body)
        assert status == 400 and error["code"] == "PLAN_ACK_REQUIRES_PLAN_ONLY"

        status, headers, staged = _request(plan_url, {**body, "plan_only": True})
        assert status == 202 and headers.get_content_type() == PLAN_ACK_MEDIA_TYPE
        assert headers["Cache-Control"] == "no-store"
        assert staged["replayed"] is False

        recovery_url = call_url.removesuffix("/call") + "/recover"
        status, _, recovery = _request(recovery_url, {"reexecute": True})
        assert status == 200 and recovery["recovered_count"] == 0
        assert recovery["requires_explicit_execution"] == [staged["plan_event_id"]]


def test_normalize_legacy_plan_response_for_gateway_migration() -> None:
    legacy = {
        "schema": "uritime.uribus/v1",
        "ok": True,
        "status": "planned",
        "uri": URI,
        "tenant": "default",
        "command_id": "a" * 32,
        "plan_event_id": "uribus-plan-" + ("b" * 16),
        "node": "urtlog-rest",
        "replayed": False,
    }
    normalized = normalize_legacy_plan_response(legacy, URI)
    assert normalized == {
        **legacy,
        "schema": PLAN_ACK_SCHEMA,
        "grants_authority": False,
    }

    with pytest.raises(UriBusConflictError) as conflict:
        normalize_legacy_plan_response({**legacy, "status": "succeeded", "replayed": True}, URI)
    assert conflict.value.code == "PLAN_ALREADY_SETTLED"

    with pytest.raises(UriBusError) as invalid:
        normalize_legacy_plan_response({**legacy, "log_event_id": "uribus-log-" + ("c" * 16)}, URI)
    assert invalid.value.code == "PLAN_ACK_RESULT_INVALID"
