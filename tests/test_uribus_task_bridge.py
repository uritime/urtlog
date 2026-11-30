"""Tests for UriBus facade task and delegation/permission bridge handlers."""
from __future__ import annotations

from contextlib import closing
from pathlib import Path

import pytest

from urtlog import (
    AccessContext,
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
from urtlog.uribus_task_bridge import FACADE_URIBUS_HANDLERS, _resolve_caller_ctx


def _ctx(
    principal: str = "coder-1",
    *,
    roles: frozenset[str] = frozenset({"coder", "ops"}),
    groups: frozenset[str] = frozenset({"tellmesh"}),
) -> AccessContext:
    return AccessContext(principal=principal, roles=roles, groups=groups, max_sensitivity="secret")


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
    grants = grants_from_tellmesh_routes(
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
        plan_res = facade.uribus_call(
            ctx,
            {"uri": "proc://uribus/task/plan", "arguments": {"dsl": dsl}, "idempotency_key": "plan-106"},
        )
        assert plan_res["ok"] is True
        assert plan_res["result"]["dag_ok"] is True
        before_replay = store.conn.execute("SELECT COUNT(*) FROM events WHERE source = 'uribus'").fetchone()[0]
        replay = facade.uribus_call(
            ctx,
            {"uri": "proc://uribus/task/plan", "arguments": {"dsl": dsl}, "idempotency_key": "plan-106"},
        )
        after_replay = store.conn.execute("SELECT COUNT(*) FROM events WHERE source = 'uribus'").fetchone()[0]
        assert replay == {**plan_res, "replayed": True}
        assert after_replay == before_replay

        status_res = facade.uribus_call(ctx, {"uri": "proc://uribus/task/status", "arguments": {}})
        assert status_res["ok"] is True
        assert status_res["result"]["dag_ok"] is True

        exec_res = facade.uribus_call(ctx, {"uri": "proc://uribus/task/execute", "arguments": {"max_steps": 5}})
        assert exec_res["ok"] is True
        uribus_rows = store.conn.execute(
            "SELECT kind, COUNT(*) FROM events WHERE source = 'uribus' GROUP BY kind"
        ).fetchall()
        counts = dict(uribus_rows)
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
                    "arguments": {
                        "repository": "uritime/urtlog",
                        "path": "src/urtlog/server.py",
                        "lease_ref": "allocation-ticket-106",
                    },
                },
            },
        )
        assert auth["ok"] is True
        assert auth["result"]["allowed"] is True
        assert auth["result"]["uri"] == "proc://tellmesh/repo/write"

        other_ctx = _ctx("other-agent")
        cross = facade.uribus_call(
            other_ctx,
            {
                "uri": "proc://uribus/delegation/authorize",
                "arguments": {
                    "task_id": "uribus-stage",
                    "registry_digest": digest,
                    "operation_ref": "proc://tellmesh/repo/write",
                    "arguments": {},
                },
            },
        )
        assert cross["ok"] is False

        class _Env:
            actor = "spoofed-actor"

        fallback = _resolve_caller_ctx(_Env())
        assert fallback.principal == "spoofed-actor" and fallback.roles == frozenset()
