"""Tests for UriBus facade permissions, registry, tasks, decisions, and evals."""
from __future__ import annotations

from contextlib import closing
from hashlib import sha256
from http.client import HTTPConnection
import json
from pathlib import Path
from threading import Thread
from urllib.parse import urlencode

import pytest

from urtlog import (
    AccessContext,
    CapabilityGrant,
    RegistryEntry,
    ServicePermissionEngine,
    UnifiedRegistry,
    UrtLogStore,
    UrtServiceFacade,
    UrnVault,
    UriBusAuthError,
    UriBusNotFoundError,
    grants_from_tellmesh_routes,
    sync_tellmesh_services_and_devices,
)

from tests.support import access_context
from urtlog import registry as registry_module
from urtlog.dsl import format_utc_us
from urtlog.polyglot_catalog import PolyglotUriCatalog, ResolvedCapability
from urtlog.server import build_rest_server
from urtlog.uribus import UriBusConflictError
from urtlog.uribus_task_bridge import FACADE_URIBUS_HANDLERS, _resolve_caller_ctx

_ctx = access_context


def _assert_read_only_rest_preview(facade, ctx, catalog, uri):
    params = {"uri": uri, "operation_id": f"oqllm/proxy:{uri}", "catalog_digest": catalog["catalogDigest"]}
    before = facade.store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    with build_rest_server(facade, port=0, default_ctx=ctx) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with closing(HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)) as http:
                http.request("GET", "/v1/poa/registry?view=apifit")
                response = http.getresponse()
                assert response.status == 200 and response.getheader("Cache-Control") == "no-store"
                assert json.loads(response.read()) == catalog

                endpoint = "/v1/poa/preview?"
                http.request("GET", endpoint + urlencode(params))
                response = http.getresponse()
                assert response.status == 200 and response.getheader("Cache-Control") == "no-store"
                preview = json.loads(response.read())
                assert preview["schema"] == "urtlog.apifit-operation-preview/v1"
                assert preview["catalogDigest"] == catalog["catalogDigest"]
                assert preview["operation"] == catalog["operations"][0]
                assert preview["executionAllowed"] is False and preview["executed"] is False

                http.request("GET", endpoint + urlencode({**params, "uri": "proc://heyasa/status/unknown/v1"}))
                response = http.getresponse()
                assert response.status == 404 and json.loads(response.read())["code"] == "OPERATION_NOT_FOUND"

                http.request("GET", endpoint + urlencode({**params, "arguments": "{}"}))
                response = http.getresponse()
                assert response.status == 400 and json.loads(response.read())["error"] == "invalid_catalog_preview"

                http.request("GET", endpoint + urlencode(params), headers={"X-Urtlog-Groups": "no-inspect"})
                response = http.getresponse()
                assert response.status == 409 and json.loads(response.read())["code"] == "CATALOG_CHANGED"

                http.request("GET", endpoint + urlencode(params), headers={"X-Urtlog-Roles": "guest"})
                response = http.getresponse()
                assert response.status == 403
                response.read()
        finally:
            server.shutdown()
            thread.join(timeout=5)
    assert facade.store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == before


def test_uribus_apifit_catalog_uses_fresh_authorized_bindings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    now = 1_798_000_000_000_000
    valid, disabled, mismatch, absent, untrusted = (
        f"proc://heyasa/status/{part}/v1" for part in ("inspect", "disabled", "mismatch", "no-binding", "untrusted")
    )
    schemas = {"inputSchema": {"type": "object"}, "outputSchema": {"type": "string"}}
    ctx = _ctx(roles=frozenset({"assistant"}), groups=frozenset({"inspect:read"}))
    unauthorized = _ctx(roles=frozenset({"assistant"}), groups=frozenset())
    request = {"uri": "proc://uribus/registry/poa", "arguments": {"view": "apifit"}}
    catalog = PolyglotUriCatalog()

    def forbidden(*args: object) -> None:
        pytest.fail("Catalog discovery called an executor")

    def make_snapshot(version: str) -> dict:
        doc = {
            "schema": "oqllm.poa.catalog/v1", "issuer": "oqllm/proxy",
            "declarations": [
                {"uri": uri, "system": "heyasa", "kind": "proc", "desc": "Inspect",
                 "effects": ["read"], "aliases": [], "canonical": True, **schemas,
                 "version": version if uri == valid else "wrong"}
                for uri in (valid, disabled, mismatch, absent)
            ],
        }
        encoded = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        return {**doc, "revision": "sha256:" + sha256(encoded).hexdigest(),
                "issued_at": format_utc_us(now), "expires_at": format_utc_us(now + 60_000_000)}

    def register(version: str) -> None:
        for uri in (valid, mismatch, untrusted):
            catalog.register_python(uri, forbidden, version=version, effects=("read",),
                                    required_permissions=("inspect:read",))

    register("1")
    disabled_binding = ResolvedCapability(
        uri=disabled, runtime="python", language="python", target="fixture",
        effects=("read",), handler=forbidden, version="wrong", metadata={"status": "disabled", **schemas},
    )
    catalog.register(disabled_binding)
    monkeypatch.setattr(registry_module, "_utc_now_us", lambda: now)
    published = make_snapshot("1")
    monkeypatch.setattr(registry_module, "fetch_poa_catalog", lambda _: published)

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, catalog)
        reg.upsert(RegistryEntry("untrusted", "uri", untrusted, effects=("read",), metadata=schemas))
        reg.refresh_poa_catalog()
        first = facade.uribus_call(ctx, request)["result"]
        assert first["schema"] == "urtlog.apifit-catalog/v1"
        assert first["operations"] == [{
            "id": f"oqllm/proxy:{valid}", "uri": valid, "owner": "oqllm/proxy", "version": "1",
            "effects": ["read"], "requiredPermissions": ["inspect:read"], "executorState": "available", **schemas,
        }]
        assert first["ttlSeconds"] == 60 and first["executionAllowed"] is False
        fields = {key: value for key, value in first.items() if key != "catalogDigest"}
        digest = sha256(json.dumps(fields, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
        assert first["catalogDigest"] == "sha256:" + digest
        assert facade.uribus_call(ctx, request)["result"]["catalogDigest"] == first["catalogDigest"]
        assert facade.uribus_call(unauthorized, request)["result"]["operations"] == []
        assert facade.uribus_call(ctx, {"uri": request["uri"]})["result"]["object"] == "poa.registry"
        assert facade.uribus_call(ctx, {**request, "idempotency_key": "catalog-read"})["ok"] is False
        _assert_read_only_rest_preview(facade, ctx, first, valid)

        now += 1_000_000
        published = make_snapshot("2")
        reg.refresh_poa_catalog()
        assert facade.uribus_call(ctx, request)["result"]["operations"] == []
        catalog = PolyglotUriCatalog()
        register("2")
        updated = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, catalog)
        second = updated.uribus_call(ctx, request)["result"]
        assert second["operations"][0]["version"] == "2"
        assert second["catalogDigest"] != first["catalogDigest"]
        with pytest.raises(UriBusConflictError, match="CATALOG_CHANGED"):
            updated.preview_catalog_operation(
                ctx, operation_id=f"oqllm/proxy:{valid}", uri=valid, catalog_digest=first["catalogDigest"],
            )

        now += 60_000_000
        expired = updated.uribus_call(ctx, request)["result"]
        assert expired["operations"] == []
        assert expired["expiresAt"] is None
        with pytest.raises(UriBusConflictError, match="CATALOG_CHANGED"):
            updated.preview_catalog_operation(
                ctx, operation_id=f"oqllm/proxy:{valid}", uri=valid, catalog_digest=second["catalogDigest"],
            )


def _seeded_facade(tmp_path: Path, store: UrtLogStore, reg: UnifiedRegistry) -> tuple[UrtServiceFacade, list[dict[str, object]]]:
    bindings = [
        {
            "kind": "repository",
            "urn": "urn:repo:uritime/urtlog",
            "repository": "uritime/urtlog",
            "lease_ref": "allocation-ticket-106",
            "paths": ["src/urtlog/server.py"],
            "credential_refs": ["urn:tellmesh:cred:git-push"],
        }
    ]
    grants = (
        *grants_from_tellmesh_routes(
            [
                {
                    "grant_id": "route-write",
                    "uri": "proc://tellmesh/repo/write",
                    "side_effects": True,
                    "allowed_roles": ["coder"],
                    "require_lease_for_mutating": True,
                    "require_approval_for_mutating": False,
                }
            ]
        ),
        CapabilityGrant(
            grant_id="grant-cam-read",
            subject_kind="device",
            uri_pattern="tellmesh://device/cam-1/*",
            allowed_effects=frozenset({"read"}),
            allowed_roles=frozenset({"coder", "ops"}),
        ),
    )
    sync_tellmesh_services_and_devices(
        reg,
        services=[{"url": "https://tellmesh.local/v1", "system": "tellmesh", "online": True}],
        credentials=[{"urn": "urn:tellmesh:cred:git-push", "online": True}],
    )
    reg.upsert(
        RegistryEntry(
            entry_id="tellmesh.repo.write",
            kind="uri",
            address="proc://tellmesh/repo/write",
            owner="paxlet-com/tellmesh",
            system="tellmesh",
            description="Write inside leased repository path",
            effects=("write",),
            available=True,
            canonical=True,
            revision="r1",
            metadata={
                "service_url": "https://tellmesh.local/v1",
                "inputSchema": {
                    "type": "object",
                    "required": ["repository", "path", "lease_ref"],
                    "properties": {
                        "repository": {"type": "string"},
                        "path": {"type": "string"},
                        "lease_ref": {"type": "string"},
                    },
                },
            },
        )
    )
    engine = ServicePermissionEngine(grants, store=store)
    return UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, permission_engine=engine), bindings


def test_facade_uribus_task_plan_status_execute_and_brief_boundary(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade, _ = _seeded_facade(tmp_path, store, reg)
        ctx = _ctx()
        handlers = set(facade.uribus_status(ctx)["handlers"])
        assert set(FACADE_URIBUS_HANDLERS) <= handlers
        with pytest.raises(UriBusNotFoundError) as refusal:
            facade.uribus_call(ctx, {"uri": "proc://uribus/brief/get"})
        assert refusal.value.code == "NO_HANDLER"

        dsl = "PLAN URT(at=2026-11-20T18:00:00Z) URI(proc://heyasa/planfile/diagnose/v1) URN_IN(none) URN_OUT(urn:uritime:diag:out) STATUS(planned)"
        plan_res = facade.uribus_call(ctx, {"uri": "proc://uribus/task/plan", "arguments": {"dsl": dsl}, "idempotency_key": "plan-106"})
        assert plan_res["ok"] is True and plan_res["result"]["dag_ok"] is True
        before_replay = store.conn.execute("SELECT COUNT(*) FROM events WHERE source = 'uribus'").fetchone()[0]
        replay = facade.uribus_call(ctx, {"uri": "proc://uribus/task/plan", "arguments": {"dsl": dsl}, "idempotency_key": "plan-106"})
        assert replay == {**plan_res, "replayed": True}
        assert store.conn.execute("SELECT COUNT(*) FROM events WHERE source = 'uribus'").fetchone()[0] == before_replay

        status_res = facade.uribus_call(ctx, {"uri": "proc://uribus/task/status", "arguments": {}})
        assert status_res["ok"] is True and status_res["result"]["dag_ok"] is True
        exec_res = facade.uribus_call(ctx, {"uri": "proc://uribus/task/execute", "arguments": {"max_steps": 5}})
        assert exec_res["ok"] is True
        counts = dict(store.conn.execute("SELECT kind, COUNT(*) FROM events WHERE source = 'uribus' GROUP BY kind").fetchall())
        assert counts.get("intent", 0) >= 3 and counts.get("log", 0) >= 3


def test_facade_uribus_delegation_compile_authorize_and_acl_isolation(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade, bindings = _seeded_facade(tmp_path, store, reg)
        ctx = _ctx()
        assistant_ctx = _ctx("assistant-only", roles=frozenset({"assistant"}), groups=frozenset())

        for restricted in ("proc://uribus/delegation/compile", "proc://uribus/task/execute"):
            with pytest.raises(UriBusAuthError) as denied:
                facade.uribus_call(assistant_ctx, {"uri": restricted, "arguments": {}})
            assert denied.value.status_http == 403

        comp = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/delegation/compile",
                "arguments": {
                    "task_id": "uribus-stage",
                    "phase": "execute",
                    "repository": "uritime/urtlog",
                    "lease_ref": "allocation-ticket-106",
                    "resources": bindings,
                    "ttl_seconds": 60,
                },
            },
        )
        assert comp["ok"] is True
        digest = comp["result"]["registry_digest"]

        auth = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/delegation/authorize",
                "arguments": {
                    "task_id": "uribus-stage",
                    "registry_digest": digest,
                    "operation_ref": "proc://tellmesh/repo/write",
                    "arguments": {"repository": "uritime/urtlog", "path": "src/urtlog/server.py", "lease_ref": "allocation-ticket-106"},
                },
            },
        )
        assert auth["ok"] is True and auth["result"]["allowed"] is True and auth["result"]["uri"] == "proc://tellmesh/repo/write"

        cross = facade.uribus_call(
            _ctx("other-agent"),
            {
                "uri": "proc://uribus/delegation/authorize",
                "arguments": {"task_id": "uribus-stage", "registry_digest": digest, "operation_ref": "proc://tellmesh/repo/write", "arguments": {}},
            },
        )
        assert cross["ok"] is False

        class _Env:
            actor = "spoofed-actor"

        fallback = _resolve_caller_ctx(_Env())
        assert fallback.principal == "spoofed-actor" and fallback.roles == frozenset()


def test_facade_uribus_services_devices_permissions_registry_and_eval(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade, _ = _seeded_facade(tmp_path, store, reg)
        ctx = _ctx()
        handlers = set(facade.uribus_status(ctx)["handlers"])
        assert set(FACADE_URIBUS_HANDLERS) <= handlers
        assert "proc://uribus/telemetry/reuse-summary" in handlers
        with pytest.raises(UriBusNotFoundError):
            facade.uribus_call(ctx, {"uri": "proc://uribus/brief/get"})

        code_perm = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/permissions/check",
                "arguments": {
                    "uri": "proc://tellmesh/repo/write",
                    "effect": "write",
                    "lease_ref": "allocation-ticket-106",
                    "payload": {"repository": "uritime/urtlog", "path": "src/urtlog/server.py"},
                },
            },
        )
        assert code_perm["ok"] is True and code_perm["result"]["allowed"] is True

        cam_read = facade.uribus_call(
            ctx,
            {"uri": "proc://uribus/permissions/check", "arguments": {"uri": "tellmesh://device/cam-1/snapshot", "subject_kind": "device", "effect": "read"}},
        )
        assert cam_read["ok"] is True and cam_read["result"]["allowed"] is True

        cam_mut = facade.uribus_call(
            ctx,
            {"uri": "proc://uribus/permissions/check", "arguments": {"uri": "tellmesh://device/cam-1/snapshot", "subject_kind": "device", "effect": "actuate"}},
        )
        assert cam_mut["ok"] is True and cam_mut["result"]["allowed"] is False

        search = facade.uribus_call(ctx, {"uri": "proc://uribus/registry/search", "arguments": {"query": "tellmesh"}})
        assert search["ok"] is True and search["result"]["count"] >= 1
        poa = facade.uribus_call(ctx, {"uri": "proc://uribus/registry/poa", "arguments": {"limit": 16}})
        assert poa["ok"] is True and poa["result"]["object"] == "poa.registry"

        rec = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/eval/record",
                "arguments": {
                    "subject_event_id": code_perm["log_event_id"],
                    "target_urn": "urn:tellmesh:device:cam-1",
                    "outcome": "succeeded",
                    "executor": "coder-1",
                    "progress_delta": 1,
                    "repository": "uritime/urtlog",
                },
            },
        )
        assert rec["ok"] is True and rec["result"]["recorded"] is True
        cb = facade.uribus_call(ctx, {"uri": "proc://uribus/eval/circuit-breaker", "arguments": {"target_urn": "urn:tellmesh:device:cam-1"}})
        assert cb["ok"] is True and cb["result"]["tripped"] is False
        sc = facade.uribus_call(ctx, {"uri": "proc://uribus/eval/scorecard", "arguments": {"repository": "uritime/urtlog"}})
        assert sc["ok"] is True and "executors" in sc["result"]

        guest = _ctx("guest", roles=frozenset({"guest"}), groups=frozenset())
        assistant = _ctx("assistant", roles=frozenset({"assistant"}), groups=frozenset())
        with pytest.raises(UriBusAuthError) as exc_reg:
            facade.uribus_call(assistant, {"uri": "proc://uribus/delegation/approval/register", "arguments": {}})
        assert exc_reg.value.status_http == 403
        with pytest.raises(UriBusAuthError) as exc_eval:
            facade.uribus_call(guest, {"uri": "proc://uribus/eval/record", "arguments": {}})
        assert exc_eval.value.status_http == 403


def test_facade_uribus_decision_d1_choice_questions_logs_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "urtlog.decision._post_loopback_json",
        lambda _origin, path, payload, _timeout: {
            "model": payload["model"],
            "probabilities": {
                "process_uri": {
                    "proc://tellmesh/repo/write": 0.85,
                    "CLARIFY": 0.1,
                    "NO_MATCH": 0.05,
                }
            },
        },
    )
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade, _ = _seeded_facade(tmp_path, store, reg)
        ctx = _ctx()
        res = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/decision/d1",
                "arguments": {
                    "state": "Kandydat kolejki: ticket-112",
                    "questions": [
                        {
                            "id": "process_uri",
                            "type": "choice",
                            "question": "Wybierz URI",
                            "options": {
                                "proc://tellmesh/repo/write": "Write",
                                "CLARIFY": "Clarify",
                                "NO_MATCH": "None",
                            },
                        }
                    ],
                },
            },
        )
        assert res["ok"] is True
        body = res["result"]
        assert body["advisory_only"] is True
        assert body["execution_allowed"] is False
        assert body["answers"]["process_uri"] == "proc://tellmesh/repo/write"
        assert body["status"] == "proposed"
        row = store.conn.execute(
            "SELECT source, log_type FROM events WHERE event_id = ?",
            (body["decision_event_id"],),
        ).fetchone()
        assert tuple(row) == ("decision-d1", "audit")


def test_facade_uribus_decision_d1_supports_willmux_choice_score_noul_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, object] = {}

    def _fake_post(_origin: str, path: str, payload: dict[str, object], _timeout: float) -> dict[str, object]:
        captured["path"] = path
        captured["payload"] = payload
        return {
            "model": payload["model"],
            "probabilities": {
                "uri_choice": {"dockuri://net/status": 0.91, "dockuri://disk/status": 0.09},
                "risk_score": {"1": 0.72, "2": 0.2, "3": 0.08},
                "execution_allowed": {"true": 0.88, "false": 0.12},
            },
        }

    monkeypatch.setattr("urtlog.decision._post_loopback_json", _fake_post)
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade, _ = _seeded_facade(tmp_path, store, reg)
        res = facade.uribus_call(
            _ctx(),
            {
                "uri": "proc://uribus/decision/d1",
                "arguments": {
                    "state": {"query": "Sprawdź status sieci", "autonomy_mode": "confirm"},
                    "questions": [
                        {
                            "id": "uri_choice",
                            "type": "choice",
                            "question": "Select URI",
                            "options": {"dockuri://net/status": "Net", "dockuri://disk/status": "Disk"},
                        },
                        {"id": "risk_score", "type": "score", "question": "Score risk 1..3", "options": ["1", "2", "3"]},
                        {"id": "execution_allowed", "type": "noul", "question": "Allow?", "options": ["true", "false"]},
                    ],
                },
            },
        )
        assert res["ok"] is True
        assert captured["path"] == "/v1/decide"
        sent = captured["payload"]["questions"]
        assert [(q["id"], q["type"]) for q in sent] == [
            ("uri_choice", "choice"),
            ("risk_score", "score"),
            ("execution_allowed", "noul"),
        ]
        assert isinstance(sent[0]["options"], dict)
        assert sent[1]["options"] == ["1", "2", "3"]
        assert sent[2]["options"] == ["true", "false"]
        body = res["result"]
        assert body["status"] == "proposed"
        assert body["advisory_only"] is True
        assert body["execution_allowed"] is False
        assert body["answers"] == {
            "uri_choice": "dockuri://net/status",
            "risk_score": "1",
            "execution_allowed": "true",
        }
        assert body["probabilities"]["risk_score"] == {"1": 0.72, "2": 0.2, "3": 0.08}
        row = store.conn.execute(
            "SELECT source, log_type FROM events WHERE event_id = ?",
            (body["decision_event_id"],),
        ).fetchone()
        assert tuple(row) == ("decision-d1", "audit")


def test_facade_uribus_decision_d1_list_choice_and_default_noul_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, object] = {}

    def _fake_post(_origin: str, _path: str, payload: dict[str, object], _timeout: float) -> dict[str, object]:
        captured["questions"] = payload["questions"]
        return {
            "model": payload["model"],
            "probabilities": {
                "op": {"op_0": 0.82, "CLARIFY": 0.18},
                "safe": {"true": 0.76, "false": 0.24},
            },
        }

    monkeypatch.setattr("urtlog.decision._post_loopback_json", _fake_post)
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade, _ = _seeded_facade(tmp_path, store, reg)
        res = facade.uribus_call(
            _ctx(),
            {
                "uri": "proc://uribus/decision/d1",
                "arguments": {
                    "state": "check",
                    "questions": [
                        {"id": "op", "type": "choice", "question": "Pick", "options": ["op_0", "CLARIFY"]},
                        {"id": "safe", "type": "noul", "question": "Safe?"},
                    ],
                },
            },
        )
        assert res["ok"] is True
        assert captured["questions"][0]["options"] == ["op_0", "CLARIFY"]
        assert captured["questions"][1]["options"] == ["true", "false"]
        assert res["result"]["answers"] == {"op": "op_0", "safe": "true"}


def test_facade_uribus_decision_d1_rejects_invalid_question_types_and_bounds(tmp_path: Path) -> None:
    invalid_cases = [
        [{"id": "q1", "type": "freeform", "question": "Bad?", "options": ["a", "b"]}],
        [{"id": "s1", "type": "score", "question": "Too many?", "options": [str(i) for i in range(11)]}],
        [{"id": "n1", "type": "noul", "question": "Bad noul?", "options": ["yes", "no"]}],
        [{"id": "c1", "type": "choice", "question": "Dupes?", "options": ["op_a", "op_a"]}],
    ]
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade, _ = _seeded_facade(tmp_path, store, reg)
        for questions in invalid_cases:
            res = facade.uribus_call(
                _ctx(),
                {"uri": "proc://uribus/decision/d1", "arguments": {"state": "x", "questions": questions}},
            )
            assert res["ok"] is False
            assert res["error"]["code"] == "EXECUTION_ERROR"
