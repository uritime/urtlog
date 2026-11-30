"""End-to-end tests for unified Stage 1-3 delegation exports and REST BrokenPipeError handling."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import socket
import threading
import time
import urllib.error
import urllib.request

import pytest

import urtlog
from urtlog import (
    AccessContext,
    ArgumentConstraintError,
    DELEGATION_RUNTIME_SCHEMA,
    OperationUnavailableError,
    RegistryEntry,
    RegistryExpiredError,
    ServicePermissionEngine,
    TaskRegistryEnforcer,
    UnifiedRegistry,
    UrtLogStore,
    UrtMcpServer,
    UrtServiceFacade,
    UrnVault,
    build_rest_server,
    collect_change_leases,
    fetch_task_registry,
    grants_from_tellmesh_routes,
    sync_tellmesh_services_and_devices,
)


def _ctx(
    principal: str = "coder-e2e",
    *,
    roles: frozenset[str] = frozenset({"coder", "ops"}),
    groups: frozenset[str] = frozenset({"tellmesh"}),
    max_sensitivity: str = "secret",
) -> AccessContext:
    return AccessContext(
        principal=principal,
        roles=roles,
        groups=groups,
        max_sensitivity=max_sensitivity,
    )


def test_top_level_exports_and_stage1_to_stage3_closed_loop(tmp_path: Path) -> None:
    expected_exports = {
        "ArgumentConstraintError",
        "DELEGATION_RUNTIME_SCHEMA",
        "OperationNotFoundError",
        "OperationUnavailableError",
        "RUNTIME_ENFORCE_URI",
        "RegistryExpiredError",
        "RegistryValidationError",
        "TaskRegistryEnforcer",
        "collect_change_leases",
        "fetch_task_registry",
        "grants_from_tellmesh_routes",
        "sync_tellmesh_services_and_devices",
        "validate_mcp_registry_document",
    }
    assert expected_exports <= set(urtlog.__all__)

    # 1. Seed claimed wellmanifest.change-lease/v1 + intent.json
    repo = tmp_path / "repo"
    leases_dir = repo / ".subactor" / "leases"
    wt_intent_dir = repo / ".worktrees" / "ticket-094--e2e" / "project" / "ticket-094"
    leases_dir.mkdir(parents=True)
    wt_intent_dir.mkdir(parents=True)

    (leases_dir / "ticket-094--e2e.json").write_text(
        json.dumps(
            {
                "schema": "wellmanifest.change-lease/v1",
                "ticketId": "ticket-094",
                "leaseId": "allocation-ticket-094-e2e",
                "repositoryRef": "uritime/urtlog",
                "worktreeId": "ticket-094--e2e",
                "branchRef": "refs/heads/ticket/094-e2e",
                "ownerActor": "coder-e2e",
                "ownerSession": "sess-e2e",
                "leaseRevision": 1,
                "fencingToken": 1,
                "phase": "claimed",
                "expiresAt": "2099-01-01T01:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    (wt_intent_dir / "intent.json").write_text(
        json.dumps(
            {
                "schema": "new-project.intent/v3",
                "ticket": "ticket-094",
                "allowedPaths": [
                    "project/TICKETS.md",
                    "src/urtlog/server.py",
                    "tests/test_delegation_end_to_end.py",
                ],
            }
        ),
        encoding="utf-8",
    )

    lease_bindings = collect_change_leases([repo], now_us=1_700_000_000_000_000)
    assert len(lease_bindings) == 1
    assert lease_bindings[0]["paths"] == ["src/urtlog/server.py", "tests/test_delegation_end_to_end.py"]

    # Attach an opaque URN credential reference (raw placeholder rejected fail-closed)
    with pytest.raises(ValueError, match="invalid URN/ni reference"):
        sync_tellmesh_services_and_devices(
            UnifiedRegistry(tmp_path / "reg-bad"),
            credentials=[{"urn": "example-placeholder-credential"}],
        )
    lease_bindings[0]["credential_refs"] = ["urn:tellmesh:cred:git-push"]

    grants = grants_from_tellmesh_routes(
        [
            {
                "grant_id": "route-write",
                "uri": "proc://tellmesh/repo/write",
                "side_effects": True,
                "allowed_roles": ["coder"],
                "require_lease_for_mutating": True,
                "require_approval_for_mutating": False,
            },
            {
                "grant_id": "route-merge",
                "uri": "proc://tellmesh/repo/pr/merge",
                "allowed_effects": ["deploy"],
                "allowed_roles": ["coder", "validator"],
            },
        ]
    )

    with (
        closing(UrtLogStore(tmp_path / "store")) as store,
        closing(UnifiedRegistry(tmp_path / "reg")) as reg,
    ):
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
                            "credential_ref": {"type": "string"},
                        },
                    },
                },
            )
        )
        reg.upsert(
            RegistryEntry(
                entry_id="tellmesh.pr.merge",
                kind="uri",
                address="proc://tellmesh/repo/pr/merge",
                owner="paxlet-com/tellmesh",
                system="tellmesh",
                description="Protected validator merge boundary",
                effects=("deploy",),
                available=True,
                canonical=True,
                revision="r1",
            )
        )

        engine = ServicePermissionEngine(grants, store=store)
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, permission_engine=engine)
        srv = build_rest_server(facade, port=0, default_ctx=_ctx())
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            enforcer = fetch_task_registry(
                f"http://127.0.0.1:{port}",
                {
                    "task_id": "e2e-task-094",
                    "phase": "execute",
                    "repository": "uritime/urtlog",
                    "lease_ref": lease_bindings[0]["lease_ref"],
                    "resources": lease_bindings,
                    "ttl_seconds": 60,
                },
                principal="coder-e2e",
                roles=["coder", "ops"],
                groups=["tellmesh"],
                clearance="secret",
                store=store,
            )
            assert isinstance(enforcer, TaskRegistryEnforcer)
            res = enforcer.authorize_call(
                "proc://tellmesh/repo/write",
                {
                    "repository": "uritime/urtlog",
                    "path": "src/urtlog/server.py",
                    "lease_ref": lease_bindings[0]["lease_ref"],
                    "credential_ref": "urn:tellmesh:cred:git-push",
                },
            )
            assert res["schema"] == DELEGATION_RUNTIME_SCHEMA
            assert res["allowed"] is True

            # Protected merge denied even with role grant
            with pytest.raises(OperationUnavailableError, match="protected_merge_boundary"):
                enforcer.authorize_call("proc://tellmesh/repo/pr/merge", {})

            # Out-of-scope file path rejected by narrowed enum
            with pytest.raises(ArgumentConstraintError, match="enum"):
                enforcer.authorize_call(
                    "proc://tellmesh/repo/write",
                    {
                        "repository": "uritime/urtlog",
                        "path": "src/urtlog/facts.py",
                        "lease_ref": lease_bindings[0]["lease_ref"],
                    },
                )

            # Raw credential placeholder rejected
            with pytest.raises(ArgumentConstraintError, match="enum"):
                enforcer.authorize_call(
                    "proc://tellmesh/repo/write",
                    {
                        "repository": "uritime/urtlog",
                        "path": "src/urtlog/server.py",
                        "lease_ref": lease_bindings[0]["lease_ref"],
                        "credential_ref": "example-placeholder-credential",
                    },
                )

            # Expired TTL rejected
            with pytest.raises(RegistryExpiredError):
                enforcer.authorize_call(
                    "proc://tellmesh/repo/write",
                    {
                        "repository": "uritime/urtlog",
                        "path": "src/urtlog/server.py",
                        "lease_ref": lease_bindings[0]["lease_ref"],
                    },
                    now_us=enforcer.expires_us + 1,
                )
        finally:
            srv.shutdown()
            srv.server_close()

        assert store.verify_chain()["ok"] is True
        queried = facade.events_query(_ctx(), {"limit": 20})["events"]
        sources = {row["source"] for row in queried}
        assert "delegation-compiler" in sources
        assert "task-registry-enforcer" in sources
        table = facade.events_table(_ctx(), {"limit": 20})
        table_ids = {row["event_id"] for row in table["rows"]}
        assert any(eid.startswith("delreg-") for eid in table_ids)
        assert any(eid.startswith("enfr-") for eid in table_ids)


def test_rest_server_swallows_broken_pipe_without_secondary_write(tmp_path: Path) -> None:
    unhandled: list[BaseException] = []
    orig_hook = threading.excepthook

    def _capture(args: threading.ExceptHookArgs) -> None:
        if args.exc_value is not None:
            unhandled.append(args.exc_value)

    threading.excepthook = _capture
    try:
        with (
            closing(UrtLogStore(tmp_path / "store")) as store,
            closing(UnifiedRegistry(tmp_path / "reg")) as reg,
        ):
            facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg)
            srv = build_rest_server(facade, port=0, default_ctx=_ctx())
            port = srv.server_address[1]
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                # Connect and abruptly reset the socket right after sending GET/POST before reading responses
                for payload in (
                    b"GET /v1/events/table?format=text HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                    b'POST /v1/events/dsl HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}',
                ):
                    with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                        sock.sendall(payload)
                        sock.shutdown(socket.SHUT_RDWR)
                time.sleep(0.1)

                # Verify the server remains completely healthy on normal requests afterwards
                with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                    sock.sendall(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                    chunks: list[bytes] = []
                    while chunk := sock.recv(4096):
                        chunks.append(chunk)
                    reply = b"".join(chunks).decode("utf-8", "replace")
                assert "200 OK" in reply
                assert '"status": "ok"' in reply
            finally:
                srv.shutdown()
                srv.server_close()
    finally:
        threading.excepthook = orig_hook

    assert unhandled == []


def _http_post_json(url: str, body: dict[str, object], *, principal: str = "coder-e2e") -> tuple[int, dict[str, object]]:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Urtlog-Principal": principal,
            "X-Urtlog-Roles": "coder,ops",
            "X-Urtlog-Groups": "tellmesh",
            "X-Urtlog-Clearance": "secret",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        with exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))


def _build_seeded_facade(tmp_path: Path, store: UrtLogStore, reg: UnifiedRegistry) -> tuple[UrtServiceFacade, list[dict[str, object]]]:
    lease_bindings = [
        {
            "kind": "repository",
            "urn": "urn:repo:uritime/urtlog",
            "repository": "uritime/urtlog",
            "lease_ref": "allocation-ticket-098-stage4",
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
            },
            {
                "grant_id": "route-merge",
                "uri": "proc://tellmesh/repo/pr/merge",
                "allowed_effects": ["deploy"],
                "allowed_roles": ["coder", "validator"],
            },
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
                        "credential_ref": {"type": "string"},
                    },
                },
            },
        )
    )
    reg.upsert(
        RegistryEntry(
            entry_id="tellmesh.pr.merge",
            kind="uri",
            address="proc://tellmesh/repo/pr/merge",
            owner="paxlet-com/tellmesh",
            system="tellmesh",
            description="Protected validator merge boundary",
            effects=("deploy",),
            available=True,
            canonical=True,
            revision="r1",
        )
    )
    engine = ServicePermissionEngine(grants, store=store)
    facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, permission_engine=engine)
    return facade, lease_bindings


def test_rest_server_delegation_authorize_enforces_and_audits(tmp_path: Path) -> None:
    with (
        closing(UrtLogStore(tmp_path / "store")) as store,
        closing(UnifiedRegistry(tmp_path / "reg")) as reg,
    ):
        facade, lease_bindings = _build_seeded_facade(tmp_path, store, reg)
        srv = build_rest_server(facade, port=0, default_ctx=_ctx())
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"
            # Empty-surface compile safety (fail-closed sentinel compiles cleanly without error)
            status_empty, empty_surface = _http_post_json(
                f"{base}/v1/delegation/mcp-registry",
                {
                    "task_id": "stage4-empty",
                    "phase": "execute",
                    "repository": "uritime/urtlog",
                    "op_prefixes": ["proc://nonexistent/"],
                },
            )
            assert status_empty == 200
            assert empty_surface["allowed_count"] == 0
            empty_ops = empty_surface["mcp_registry"]["operations"]
            assert len(empty_ops) == 1 and empty_ops[0]["available"] is False
            st_sentinel, _ = _http_post_json(
                f"{base}/v1/delegation/authorize",
                {
                    "task_id": "stage4-empty",
                    "registry_digest": empty_surface["registry_digest"],
                    "operation_ref": empty_ops[0]["id"],
                    "arguments": {},
                },
            )
            assert st_sentinel == 403

            status_c, surface = _http_post_json(
                f"{base}/v1/delegation/mcp-registry",
                {
                    "task_id": "stage4-rest",
                    "phase": "execute",
                    "repository": "uritime/urtlog",
                    "lease_ref": "allocation-ticket-098-stage4",
                    "resources": lease_bindings,
                    "ttl_seconds": 60,
                },
            )
            assert status_c == 200
            digest = surface["registry_digest"]

            # 200 allowed + audit event persisted
            st_ok, res_ok = _http_post_json(
                f"{base}/v1/delegation/authorize",
                {
                    "task_id": "stage4-rest",
                    "registry_digest": digest,
                    "registry_urn": surface["registry_urn"],
                    "operation_ref": "proc://tellmesh/repo/write",
                    "arguments": {
                        "repository": "uritime/urtlog",
                        "path": "src/urtlog/server.py",
                        "lease_ref": "allocation-ticket-098-stage4",
                        "credential_ref": "urn:tellmesh:cred:git-push",
                    },
                },
            )
            assert st_ok == 200
            assert res_ok["allowed"] is True
            assert str(res_ok["audit_event_id"]).startswith("enfr-")

            # 403 unavailable (protected merge boundary)
            st_unavail, err_unavail = _http_post_json(
                f"{base}/v1/delegation/authorize",
                {
                    "task_id": "stage4-rest",
                    "registry_digest": digest,
                    "operation_ref": "proc://tellmesh/repo/pr/merge",
                    "arguments": {},
                },
            )
            assert st_unavail == 403
            assert err_unavail["allowed"] is False

            # 404 unknown operation
            st_404, _ = _http_post_json(
                f"{base}/v1/delegation/authorize",
                {
                    "task_id": "stage4-rest",
                    "registry_digest": digest,
                    "operation_ref": "proc://tellmesh/repo/does/not/exist",
                    "arguments": {},
                },
            )
            assert st_404 == 404

            # 400 out-of-scope argument & forged registry/grants
            st_arg, _ = _http_post_json(
                f"{base}/v1/delegation/authorize",
                {
                    "task_id": "stage4-rest",
                    "registry_digest": digest,
                    "operation_ref": "proc://tellmesh/repo/write",
                    "arguments": {
                        "repository": "uritime/urtlog",
                        "path": "src/urtlog/facts.py",
                        "lease_ref": "allocation-ticket-098-stage4",
                    },
                },
            )
            assert st_arg == 400
            st_forged_reg, _ = _http_post_json(
                f"{base}/v1/delegation/authorize",
                {
                    "task_id": "stage4-rest",
                    "registry_digest": digest,
                    "operation_ref": "proc://tellmesh/repo/write",
                    "registry": {"schema": "forged"},
                },
            )
            assert st_forged_reg == 400
            st_forged_grants, _ = _http_post_json(
                f"{base}/v1/delegation/authorize",
                {
                    "task_id": "stage4-rest",
                    "registry_digest": digest,
                    "operation_ref": "proc://tellmesh/repo/write",
                    "grants": ["deploy"],
                },
            )
            assert st_forged_grants == 400

            # 403 cross-principal reuse
            st_cross, _ = _http_post_json(
                f"{base}/v1/delegation/authorize",
                {
                    "task_id": "stage4-rest",
                    "registry_digest": digest,
                    "operation_ref": "proc://tellmesh/repo/write",
                    "arguments": {
                        "repository": "uritime/urtlog",
                        "path": "src/urtlog/server.py",
                        "lease_ref": "allocation-ticket-098-stage4",
                    },
                },
                principal="other-agent",
            )
            assert st_cross == 403

            # 403 expired TTL + registry_expired audit event
            _, enforcer = facade._task_enforcers[("stage4-rest", digest.lower())]
            enforcer.expires_us = 1
            st_exp, err_exp = _http_post_json(
                f"{base}/v1/delegation/authorize",
                {
                    "task_id": "stage4-rest",
                    "registry_digest": digest,
                    "operation_ref": "proc://tellmesh/repo/write",
                    "arguments": {
                        "repository": "uritime/urtlog",
                        "path": "src/urtlog/server.py",
                        "lease_ref": "allocation-ticket-098-stage4",
                    },
                },
            )
            assert st_exp == 403
            assert err_exp["code"] == "RegistryExpiredError"
            events = facade.events_query(_ctx(), {"source": "task-registry-enforcer", "limit": 20})["events"]
            assert any("registry_expired" in row.get("summary", "") for row in events)
        finally:
            srv.shutdown()
            srv.server_close()


def test_mcp_server_delegation_authorize_closed_loop(tmp_path: Path) -> None:
    with (
        closing(UrtLogStore(tmp_path / "store")) as store,
        closing(UnifiedRegistry(tmp_path / "reg")) as reg,
    ):
        facade, lease_bindings = _build_seeded_facade(tmp_path, store, reg)
        mcp = UrtMcpServer(facade, _ctx())
        tools = {t["name"] for t in mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]}
        assert "urtlog_authorize_task_call" in tools

        comp = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "urtlog_compile_task_registry",
                    "arguments": {
                        "task_id": "stage4-mcp",
                        "phase": "execute",
                        "repository": "uritime/urtlog",
                        "lease_ref": "allocation-ticket-098-stage4",
                        "resources": lease_bindings,
                        "ttl_seconds": 60,
                    },
                },
            }
        )
        surface = comp["result"]["structuredContent"]
        digest = surface["registry_digest"]

        ok = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "urtlog_authorize_task_call",
                    "arguments": {
                        "task_id": "stage4-mcp",
                        "registry_digest": digest,
                        "operation_ref": "proc://tellmesh/repo/write",
                        "arguments": {
                            "repository": "uritime/urtlog",
                            "path": "src/urtlog/server.py",
                            "lease_ref": "allocation-ticket-098-stage4",
                        },
                    },
                },
            }
        )
        assert ok["result"]["structuredContent"]["allowed"] is True

        denied = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "urtlog_authorize_task_call",
                    "arguments": {
                        "task_id": "stage4-mcp",
                        "registry_digest": digest,
                        "operation_ref": "proc://tellmesh/repo/pr/merge",
                        "arguments": {},
                    },
                },
            }
        )
        assert denied["error"]["code"] == -32000

        other_mcp = UrtMcpServer(facade, _ctx(principal="other-agent"))
        cross = other_mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "urtlog_authorize_task_call",
                    "arguments": {
                        "task_id": "stage4-mcp",
                        "registry_digest": digest,
                        "operation_ref": "proc://tellmesh/repo/write",
                        "arguments": {
                            "repository": "uritime/urtlog",
                            "path": "src/urtlog/server.py",
                            "lease_ref": "allocation-ticket-098-stage4",
                        },
                    },
                },
            }
        )
        assert cross["error"]["code"] == -32000
