"""Tests for Stage 2 collectors (`new-project` leases + TellMesh) and Stage 3 MCP registry runtime enforcer."""
from __future__ import annotations

from contextlib import closing
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading

import pytest

from urtlog import (
    AccessContext,
    PermissionRequest,
    ServicePermissionEngine,
    UnifiedRegistry,
    UrtLogStore,
)
from urtlog.delegation_runtime import (
    ArgumentConstraintError,
    DELEGATION_RUNTIME_SCHEMA,
    DELEGATION_SURFACE_SCHEMA,
    MCP_REGISTRY_SCHEMA,
    OperationNotFoundError,
    OperationUnavailableError,
    RegistryExpiredError,
    RegistryValidationError,
    TaskRegistryEnforcer,
    collect_change_leases,
    fetch_task_registry,
    grants_from_tellmesh_routes,
    sync_tellmesh_services_and_devices,
    validate_mcp_registry_document,
)


def _canonical_json(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _ctx(
    principal: str = "coder-1",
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


def _sample_mcp_registry(*, expires_at: str = "2099-01-01T00:05:00Z") -> dict[str, object]:
    return {
        "schema": MCP_REGISTRY_SCHEMA,
        "revision": "sha256:0123456789abcdef",
        "expiresAt": expires_at,
        "operations": [
            {
                "id": "tellmesh_repo_write",
                "uri": "proc://tellmesh/repo/write",
                "description": "Write allowed path in leased repository",
                "owner": "paxlet-com/tellmesh",
                "effect": "mutating",
                "available": True,
                "deploymentRevision": "r2",
                "inputSchema": {
                    "type": "object",
                    "required": ["repository", "path", "lease_ref"],
                    "properties": {
                        "repository": {"type": "string", "const": "uritime/urtlog"},
                        "path": {"type": "string", "enum": ["src/urtlog/delegation_runtime.py"]},
                        "lease_ref": {"type": "string", "const": "urn:wellmanifest:lease:uritime-urtlog:ticket-092"},
                        "credential_ref": {"type": "string", "enum": ["urn:tellmesh:cred:push-key"]},
                        "steps": {"type": "integer", "minimum": -100, "maximum": 100},
                    },
                    "additionalProperties": False,
                },
                "outputSchema": {"type": "object"},
            },
            {
                "id": "tellmesh_pr_merge",
                "uri": "proc://tellmesh/repo/pr/merge",
                "description": "Protected merge operation",
                "owner": "paxlet-com/tellmesh",
                "effect": "mutating",
                "available": False,
                "unavailableReason": "protected_merge_boundary",
                "deploymentRevision": "r1",
                "inputSchema": {"type": "object", "additionalProperties": False},
                "outputSchema": {"type": "object"},
            },
        ],
    }


def test_collect_change_leases_extracts_active_leases_and_intent_paths(tmp_path: Path) -> None:
    repo = tmp_path / "repo-a"
    leases_dir = repo / ".subactor" / "leases"
    wt_intent_dir = repo / ".worktrees" / "ticket-010--demo" / "project" / "ticket-010"
    leases_dir.mkdir(parents=True)
    wt_intent_dir.mkdir(parents=True)

    (leases_dir / "ticket-010--demo.json").write_text(
        json.dumps(
            {
                "schema": "wellmanifest.change-lease/v1",
                "ticketId": "ticket-010",
                "leaseId": "allocation-ticket-010-demo",
                "repositoryRef": "dockuri/mcp",
                "worktreeId": "ticket-010--demo",
                "branchRef": "refs/heads/ticket/010-demo",
                "ownerActor": "agent:antigravity",
                "ownerSession": "sess-1",
                "leaseRevision": 2,
                "fencingToken": 3,
                "phase": "claimed",
                "expiresAt": "2099-01-01T01:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    (leases_dir / "ticket-009--expired.json").write_text(
        json.dumps(
            {
                "schema": "wellmanifest.change-lease/v1",
                "ticketId": "ticket-009",
                "repositoryRef": "dockuri/mcp",
                "ownerActor": "agent:other",
                "phase": "claimed",
                "expiresAt": "2020-01-01T00:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    (leases_dir / "ticket-008--released.json").write_text(
        json.dumps(
            {
                "schema": "wellmanifest.change-lease/v1",
                "ticketId": "ticket-008",
                "repositoryRef": "dockuri/mcp",
                "ownerActor": "agent:other",
                "phase": "released",
                "expiresAt": "2099-01-01T01:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    (wt_intent_dir / "intent.json").write_text(
        json.dumps(
            {
                "schema": "new-project.intent/v3",
                "ticket": "ticket-010",
                "allowedPaths": [
                    "project/ticket-010/**",
                    "TODO.md",
                    "project/TICKETS.md",
                    "src/dockuri_mcp/loader.py",
                    "tests/test_loader.py",
                ],
            }
        ),
        encoding="utf-8",
    )

    bindings = collect_change_leases([repo], now_us=1_700_000_000_000_000)
    assert len(bindings) == 1
    b = bindings[0]
    assert b["urn"] == "urn:wellmanifest:lease:dockuri-mcp:ticket-010"
    assert b["lease_owner"] == "agent:antigravity"
    assert b["paths"] == ["src/dockuri_mcp/loader.py", "tests/test_loader.py"]
    assert b["metadata"]["fencing_token"] == 3

    with_gov = collect_change_leases([repo], include_expired=True, include_governance_paths=True, now_us=1_900_000_000_000_000)
    assert len(with_gov) == 2
    assert "project/TICKETS.md" in with_gov[1]["paths"]


def test_grants_from_tellmesh_routes_and_service_device_sync(tmp_path: Path) -> None:
    grants = grants_from_tellmesh_routes(
        [
            {
                "grant_id": "route-stepper",
                "uri": "stepper://bench/*",
                "side_effects": True,
                "allowed_roles": ["ops"],
                "operations": {"min": {"steps": -50}, "max": {"steps": 50}},
                "require_approval_for_mutating": False,
            },
            {
                "grant_id": "route-runner",
                "uri": "pack://repo/tests/*",
                "side_effects": True,
                "allowed_roles": ["coder"],
                "shell_allow_prefixes": ["pytest"],
                "shell_deny_patterns": ["rm -rf"],
                "require_approval_for_mutating": False,
            },
            {
                "grant_id": "route-repo-write",
                "uri": "proc://repo/*",
                "side_effects": True,
                "allowed_roles": ["coder"],
                "require_lease_for_mutating": True,
            },
        ]
    )
    engine = ServicePermissionEngine(grants)
    ctx = _ctx()

    # Numeric bounds enforced on device route
    ok_move = engine.evaluate(ctx, PermissionRequest(uri="stepper://bench/x", subject_kind="device", effect="actuate", payload={"steps": 10}))
    assert ok_move.allowed is True
    bad_move = engine.evaluate(ctx, PermissionRequest(uri="stepper://bench/x", subject_kind="device", effect="actuate", payload={"steps": 51}))
    assert bad_move.allowed is False and bad_move.reason_code == "param_limit_exceeded"

    # ShellGuardPolicy enforced on code_service route
    ok_test = engine.evaluate(ctx, PermissionRequest(uri="pack://repo/tests/unit", subject_kind="code_service", effect="exec", payload={"command": "pytest -q"}))
    assert ok_test.allowed is True
    bad_test = engine.evaluate(ctx, PermissionRequest(uri="pack://repo/tests/unit", subject_kind="code_service", effect="exec", payload={"command": "rm -rf /"}))
    assert bad_test.allowed is False and bad_test.reason_code == "shell_denied"

    # Lease enforcement on repo write route
    no_lease = engine.evaluate(ctx, PermissionRequest(uri="proc://repo/edit", subject_kind="service", effect="write"))
    assert no_lease.allowed is False and no_lease.reason_code == "lease_required"

    # Registry sync (URLs + devices + opaque URN credentials; raw tokens fail closed)
    with closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        counts = sync_tellmesh_services_and_devices(
            reg,
            services=[{"url": "https://tellmesh.local/v1", "system": "tellmesh", "online": True}],
            devices=[{"urn": "urn:tellmesh:device:bench-1", "device_id": "bench-1", "online": False}],
            credentials=[{"urn": "urn:tellmesh:cred:deploy-key", "online": True}],
        )
        assert counts == {"services": 1, "devices": 1, "credentials": 1}
        url_items = reg.search(ctx, kind="url", only_available=True)
        assert len(url_items) == 1 and url_items[0]["available"] is True
        urn_items = {r["address"]: r for r in reg.search(ctx, kind="urn", only_available=False)}
        assert urn_items["urn:tellmesh:device:bench-1"]["available"] is False
        assert urn_items["urn:tellmesh:cred:deploy-key"]["sensitivity"] == "secret"

        with pytest.raises(ValueError, match="invalid URN/ni reference"):
            sync_tellmesh_services_and_devices(
                reg,
                credentials=[{"urn": "example-placeholder-credential"}],
            )


def test_task_registry_enforcer_validation_expiry_constraints_and_audit(tmp_path: Path) -> None:
    reg = _sample_mcp_registry(expires_at="2099-01-01T00:05:00Z")
    digest = hashlib.sha256(_canonical_json(reg).encode("utf-8")).hexdigest()
    bundle = {
        "schema": DELEGATION_SURFACE_SCHEMA,
        "task_id": "task-runtime-1",
        "mcp_registry": reg,
        "registry_digest": digest,
        "registry_urn": f"ni:///sha-256;{digest}",
    }

    with pytest.raises(RegistryValidationError, match="digest mismatch"):
        validate_mcp_registry_document({**bundle, "registry_digest": "0" * 64})

    tampered = json.loads(json.dumps(reg))
    tampered["operations"][0]["inputSchema"]["$ref"] = "#/$defs/Leak"
    with pytest.raises(RegistryValidationError, match="\\$ref"):
        validate_mcp_registry_document(tampered)

    with closing(UrtLogStore(tmp_path / "store")) as store:
        enforcer = TaskRegistryEnforcer(
            bundle,
            store=store,
            principal="coder-1",
            repository="uritime/urtlog",
        )
        assert len(enforcer.available_operations()) == 1

        # Allowed call with narrowed const/enum/bounds + URN credential ref
        ok = enforcer.authorize_call(
            "tellmesh_repo_write",
            {
                "repository": "uritime/urtlog",
                "path": "src/urtlog/delegation_runtime.py",
                "lease_ref": "urn:wellmanifest:lease:uritime-urtlog:ticket-092",
                "credential_ref": "urn:tellmesh:cred:push-key",
                "steps": 12,
            },
        )
        assert ok["allowed"] is True
        assert ok["audit_event_id"] is not None

        # Unknown & unavailable operations rejected
        with pytest.raises(OperationNotFoundError):
            enforcer.authorize_call("proc://tellmesh/missing", {})
        with pytest.raises(OperationUnavailableError, match="protected_merge_boundary"):
            enforcer.authorize_call("tellmesh_pr_merge", {})

        # Closed schema / const / enum / int-vs-bool / numeric bounds / raw secret rejected
        with pytest.raises(ArgumentConstraintError, match="unexpected arguments"):
            enforcer.authorize_call(
                "tellmesh_repo_write",
                {
                    "repository": "uritime/urtlog",
                    "path": "src/urtlog/delegation_runtime.py",
                    "lease_ref": "urn:wellmanifest:lease:uritime-urtlog:ticket-092",
                    "extra_key": 1,
                },
            )
        with pytest.raises(ArgumentConstraintError, match="const"):
            enforcer.authorize_call(
                "tellmesh_repo_write",
                {
                    "repository": "other/repo",
                    "path": "src/urtlog/delegation_runtime.py",
                    "lease_ref": "urn:wellmanifest:lease:uritime-urtlog:ticket-092",
                },
            )
        with pytest.raises(ArgumentConstraintError, match="integer"):
            enforcer.authorize_call(
                "tellmesh_repo_write",
                {
                    "repository": "uritime/urtlog",
                    "path": "src/urtlog/delegation_runtime.py",
                    "lease_ref": "urn:wellmanifest:lease:uritime-urtlog:ticket-092",
                    "steps": True,
                },
            )
        with pytest.raises(ArgumentConstraintError, match="maximum"):
            enforcer.authorize_call(
                "tellmesh_repo_write",
                {
                    "repository": "uritime/urtlog",
                    "path": "src/urtlog/delegation_runtime.py",
                    "lease_ref": "urn:wellmanifest:lease:uritime-urtlog:ticket-092",
                    "steps": 101,
                },
            )
        with pytest.raises(ArgumentConstraintError, match="enum"):
            enforcer.authorize_call(
                "tellmesh_repo_write",
                {
                    "repository": "uritime/urtlog",
                    "path": "src/urtlog/delegation_runtime.py",
                    "lease_ref": "urn:wellmanifest:lease:uritime-urtlog:ticket-092",
                    "credential_ref": "example-placeholder-credential",
                },
            )

        # Expired registry rejected
        expired_now = enforcer.expires_us + 1
        with pytest.raises(RegistryExpiredError):
            enforcer.authorize_call(
                "tellmesh_repo_write",
                {
                    "repository": "uritime/urtlog",
                    "path": "src/urtlog/delegation_runtime.py",
                    "lease_ref": "urn:wellmanifest:lease:uritime-urtlog:ticket-092",
                },
                now_us=expired_now,
            )

        assert store.verify_chain()["ok"] is True
        logs = store.query(_ctx("coder-1"), kind="log", source="task-registry-enforcer", limit=20)
        assert len(logs) == 9


def test_fetch_task_registry_loopback_only_and_http_roundtrip() -> None:
    with pytest.raises(ValueError, match="loopback hosts only"):
        fetch_task_registry("https://example.com:8443", {"task_id": "t-remote"})

    reg = _sample_mcp_registry()
    digest = hashlib.sha256(_canonical_json(reg).encode("utf-8")).hexdigest()
    bundle = {
        "schema": DELEGATION_SURFACE_SCHEMA,
        "task_id": "http-task-1",
        "principal": "coder-1",
        "mcp_registry": reg,
        "registry_digest": digest,
        "registry_urn": f"ni:///sha-256;{digest}",
    }

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            if self.path != "/v1/delegation/mcp-registry":
                self.send_response(404)
                self.end_headers()
                return
            body = json.dumps(bundle).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        enforcer = fetch_task_registry(
            f"http://127.0.0.1:{port}",
            {"task_id": "http-task-1", "repository": "uritime/urtlog"},
            principal="coder-1",
            roles=["coder"],
        )
        res = enforcer.authorize_call(
            "proc://tellmesh/repo/write",
            {
                "repository": "uritime/urtlog",
                "path": "src/urtlog/delegation_runtime.py",
                "lease_ref": "urn:wellmanifest:lease:uritime-urtlog:ticket-092",
            },
        )
        assert res["schema"] == DELEGATION_RUNTIME_SCHEMA
        assert res["allowed"] is True
    finally:
        srv.shutdown()
        srv.server_close()


def test_task_registry_and_poa_registry_url_guards_redirects_and_size_caps(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import urllib.error
    from urtlog.delegation_runtime import _MAX_TASK_REGISTRY_BYTES
    from urtlog.registry import _MAX_POA_REGISTRY_BYTES

    for bad_url in (
        "http://u:p@127.0.0.1:18799",
        "http://127.0.0.1:18799?q=1",
        "http://127.0.0.1:18799#f",
    ):
        with pytest.raises(ValueError, match="invalid loopback URTLog URL"):
            fetch_task_registry(bad_url, {"task_id": "t-bad"})

    reg_db = UnifiedRegistry(tmp_path / "poa-reg")
    for bad_poa_url in (
        "http://u:p@127.0.0.1:11437/v1/poa/registry",
        "http://127.0.0.1:11437/v1/poa/registry#f",
    ):
        with pytest.raises(ValueError, match="loopback"):
            reg_db.import_poa_registry_url(bad_poa_url)

    mode = {"kind": "ok"}
    reg = _sample_mcp_registry()
    digest = hashlib.sha256(_canonical_json(reg).encode("utf-8")).hexdigest()
    bundle = {
        "schema": DELEGATION_SURFACE_SCHEMA,
        "task_id": "http-task-2",
        "principal": "coder-1",
        "mcp_registry": reg,
        "registry_digest": digest,
        "registry_urn": f"ni:///sha-256;{digest}",
    }

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if mode["kind"] == "redirect":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9999/v1/poa/registry")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"operations":[],"pad":"' + (b"x" * (_MAX_POA_REGISTRY_BYTES + 32)) + b'"}')

        def do_POST(self) -> None:
            _ = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if mode["kind"] == "redirect":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9999/v1/delegation/mcp-registry")
                self.end_headers()
                return
            if mode["kind"] == "oversized":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"schema":"x","pad":"' + (b"x" * (_MAX_TASK_REGISTRY_BYTES + 32)) + b'"}')
                return
            body = json.dumps(bundle).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}"
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
        enforcer = fetch_task_registry(base, {"task_id": "http-task-2"})
        assert enforcer.registry_urn == f"ni:///sha-256;{digest}"

        mode["kind"] = "redirect"
        with pytest.raises(urllib.error.HTTPError) as exc_task_redir:
            fetch_task_registry(base, {"task_id": "http-task-2"})
        assert exc_task_redir.value.code == 302
        with pytest.raises(urllib.error.HTTPError) as exc_poa_redir:
            reg_db.import_poa_registry_url(f"{base}/v1/poa/registry")
        assert exc_poa_redir.value.code == 302

        mode["kind"] = "oversized"
        with pytest.raises(ValueError, match="exceeded 1 MiB"):
            fetch_task_registry(base, {"task_id": "http-task-2"})
        with pytest.raises(ValueError, match="exceeded 1 MiB"):
            reg_db.import_poa_registry_url(f"{base}/v1/poa/registry")
    finally:
        reg_db.close()
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)
