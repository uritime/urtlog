"""Tests for 3-pillar delegation (Permissions x Services x Resources) and task-scoped MCP registry compilation."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import re
import threading
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from urtlog import (
    AccessContext,
    CapabilityGrant,
    DELEGATION_SURFACE_SCHEMA,
    DelegationTask,
    MCP_REGISTRY_SCHEMA,
    NumericLimit,
    RegistryEntry,
    ResourceBinding,
    ServicePermissionEngine,
    ShellGuardPolicy,
    UnifiedRegistry,
    UrtLogStore,
    UrtMcpServer,
    UrtServiceFacade,
    UrnVault,
    build_operation_evaluation,
    build_rest_server,
    compile_task_mcp_registry,
    parse_dsl_line,
    record_operation_evaluation,
)

_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_URI_RE = re.compile(r"^[a-z][a-z0-9+.-]*://[^\s?#]+$")
_CONTRACTS_PATH = Path("/home/tom/github/wellmanifest/mcp/src/wellmanifest_mcp/schemas/contracts.json")


def _ctx(
    principal: str = "coder-1",
    *,
    roles: frozenset[str] = frozenset({"coder", "ops"}),
    groups: frozenset[str] = frozenset({"tellmesh"}),
    max_sensitivity: str = "restricted",
) -> AccessContext:
    return AccessContext(
        principal=principal,
        roles=roles,
        groups=groups,
        max_sensitivity=max_sensitivity,
    )


def _assert_no_refs(node: object) -> None:
    if isinstance(node, list):
        for item in node:
            _assert_no_refs(item)
    elif isinstance(node, dict):
        assert "$ref" not in node
        assert "$dynamicRef" not in node
        assert "$recursiveRef" not in node
        for val in node.values():
            _assert_no_refs(val)


def _assert_valid_wellmanifest_mcp_registry(reg: dict[str, object]) -> None:
    assert set(reg.keys()) == {"schema", "revision", "expiresAt", "operations"}
    assert reg["schema"] == MCP_REGISTRY_SCHEMA
    assert isinstance(reg["revision"], str) and len(reg["revision"]) >= 1
    assert isinstance(reg["expiresAt"], str) and reg["expiresAt"].endswith("Z")
    ops = reg["operations"]
    assert isinstance(ops, list) and 1 <= len(ops) <= 128

    seen_ids: set[str] = set()
    seen_uris: set[str] = set()
    for op in ops:
        assert isinstance(op, dict)
        allowed_keys = {
            "id",
            "uri",
            "description",
            "owner",
            "effect",
            "available",
            "unavailableReason",
            "deploymentRevision",
            "inputSchema",
            "outputSchema",
        }
        required_keys = allowed_keys - {"unavailableReason"}
        assert required_keys <= set(op.keys())
        assert set(op.keys()) <= allowed_keys

        assert isinstance(op["id"], str) and _ID_RE.fullmatch(op["id"])
        assert op["id"] not in seen_ids
        seen_ids.add(op["id"])

        assert isinstance(op["uri"], str) and _URI_RE.fullmatch(op["uri"])
        assert op["uri"] not in seen_uris
        seen_uris.add(op["uri"])

        assert isinstance(op["description"], str) and 1 <= len(op["description"]) <= 2000
        assert isinstance(op["owner"], str) and len(op["owner"]) >= 1
        assert op["effect"] in {"read", "pure", "mutating"}
        assert isinstance(op["available"], bool)
        if op["available"]:
            assert "unavailableReason" not in op
        else:
            assert isinstance(op.get("unavailableReason"), str) and len(op["unavailableReason"]) >= 1
        assert isinstance(op["deploymentRevision"], str) and len(op["deploymentRevision"]) >= 1
        assert isinstance(op["inputSchema"], dict) and op["inputSchema"].get("type") == "object"
        assert isinstance(op["outputSchema"], dict) and op["outputSchema"].get("type") == "object"
        _assert_no_refs(op["inputSchema"])
        _assert_no_refs(op["outputSchema"])

    if _CONTRACTS_PATH.is_file():
        try:
            from jsonschema import Draft202012Validator
        except ImportError:
            Draft202012Validator = None  # type: ignore[assignment]
        if Draft202012Validator is not None:
            contracts = json.loads(_CONTRACTS_PATH.read_text(encoding="utf-8"))
            schema = contracts["$defs"]["registry"]
            Draft202012Validator(schema).validate(reg)


def _seed_registry(reg: UnifiedRegistry) -> None:
    reg.register_url(
        "https://tellmesh.local/v1",
        system="tellmesh",
        description="TellMesh repo service",
        available=True,
    )
    reg.register_url(
        "http://127.0.0.1:9921/bench",
        system="bench",
        description="Stepper bench bridge",
        available=True,
    )
    reg.upsert(
        RegistryEntry(
            entry_id="tellmesh.repo.read",
            kind="uri",
            address="proc://tellmesh/repo/read",
            owner="paxlet-com/tellmesh",
            system="tellmesh",
            description="Read files inside an authorized repository",
            effects=("read",),
            available=True,
            canonical=True,
            revision="r1",
            metadata={
                "service_url": "https://tellmesh.local/v1",
                "inputSchema": {
                    "$ref": "#/$defs/RepoReadInput",
                    "type": "object",
                    "properties": {
                        "repository": {"type": "string"},
                        "path": {"type": "string"},
                    },
                },
                "outputSchema": {
                    "$ref": "#/$defs/RepoReadOutput",
                    "type": "object",
                    "properties": {"content": {"type": "string"}},
                },
            },
        )
    )
    reg.upsert(
        RegistryEntry(
            entry_id="tellmesh.repo.write",
            kind="uri",
            address="proc://tellmesh/repo/write",
            owner="paxlet-com/tellmesh",
            system="tellmesh",
            description="Modify an authorized repository worktree path",
            effects=("write",),
            available=True,
            canonical=True,
            revision="r2",
            metadata={
                "service_url": "https://tellmesh.local/v1",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "repository": {"type": "string"},
                        "path": {"type": "string"},
                        "lease_ref": {"type": "string"},
                        "credential_ref": {"type": "string"},
                    },
                },
                "outputSchema": {"type": "object"},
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
            description="Merge pull request (protected validator boundary)",
            effects=("deploy",),
            available=True,
            canonical=True,
            revision="r1",
            metadata={"inputSchema": {"type": "object", "properties": {"repository": {"type": "string"}}}},
        )
    )
    reg.upsert(
        RegistryEntry(
            entry_id="bench.stepper.move",
            kind="uri",
            address="stepper://bench/axis/move",
            owner="lab-ops",
            system="bench",
            description="Move physical stepper axis",
            effects=("actuate",),
            available=True,
            canonical=True,
            revision="b1",
            metadata={
                "service_url": "http://127.0.0.1:9921/bench",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "device_id": {"type": "string"},
                        "steps": {"type": "integer"},
                    },
                },
            },
        )
    )
    reg.upsert(
        RegistryEntry(
            entry_id="code.tests.run",
            kind="uri",
            address="pack://tellmesh/tests/run",
            owner="paxlet-com/tellmesh",
            system="tellmesh",
            description="Run bounded repository test suite",
            effects=("exec",),
            available=True,
            canonical=True,
            revision="c1",
            metadata={
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "command": {"type": "string", "description": "Test command"},
                        "repository": {"type": "string"},
                    },
                }
            },
        )
    )


def _default_grants() -> tuple[CapabilityGrant, ...]:
    return (
        CapabilityGrant(
            grant_id="grant-tellmesh-read",
            subject_kind="service",
            uri_pattern="proc://tellmesh/repo/read",
            allowed_effects=frozenset({"read"}),
            allowed_roles=frozenset({"coder", "validator"}),
        ),
        CapabilityGrant(
            grant_id="grant-tellmesh-write",
            subject_kind="service",
            uri_pattern="proc://tellmesh/repo/write",
            allowed_effects=frozenset({"write"}),
            allowed_roles=frozenset({"coder"}),
            require_lease_for_mutating=True,
        ),
        CapabilityGrant(
            grant_id="grant-tellmesh-merge",
            subject_kind="service",
            uri_pattern="proc://tellmesh/repo/pr/merge",
            allowed_effects=frozenset({"deploy"}),
            allowed_roles=frozenset({"coder", "validator"}),
        ),
        CapabilityGrant(
            grant_id="grant-bench-stepper",
            subject_kind="device",
            uri_pattern="stepper://bench/*",
            allowed_effects=frozenset({"actuate"}),
            allowed_roles=frozenset({"ops"}),
            numeric_limits=(("steps", NumericLimit(min_value=-500, max_value=500)),),
        ),
        CapabilityGrant(
            grant_id="grant-code-tests",
            subject_kind="code_service",
            uri_pattern="pack://tellmesh/tests/*",
            allowed_effects=frozenset({"exec"}),
            allowed_roles=frozenset({"coder"}),
            shell_policy=ShellGuardPolicy(
                allow_prefixes=("pytest",),
                deny_patterns=("rm -rf", "sudo"),
            ),
            require_approval_for_mutating=False,
        ),
    )


def test_empty_registry_emits_fail_closed_schema_valid_sentinel(tmp_path: Path) -> None:
    with (
        closing(UrtLogStore(tmp_path / "store")) as store,
        closing(UnifiedRegistry(tmp_path / "reg")) as reg,
    ):
        engine = ServicePermissionEngine(store=store)
        task = DelegationTask(task_id="task-empty", repository="uritime/urtlog", phase="execute")
        bundle = compile_task_mcp_registry(store, reg, engine, _ctx(), task)
        _assert_valid_wellmanifest_mcp_registry(bundle.mcp_registry)
        assert bundle.allowed_count == 0
        assert bundle.unavailable_count == 1
        assert bundle.mcp_registry["operations"][0]["available"] is False
        assert bundle.mcp_registry["operations"][0]["unavailableReason"] == "no_eligible_operations"


def test_raw_secret_rejected_and_three_pillar_narrowing_plus_audit(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="invalid URN/ni reference"):
        ResourceBinding(
            urn="urn:tellmesh:repo:uritime/urtlog",
            kind="credential",
            credential_refs=("example-placeholder-credential",),
        )

    with (
        closing(UrtLogStore(tmp_path / "store")) as store,
        closing(UnifiedRegistry(tmp_path / "reg")) as reg,
    ):
        _seed_registry(reg)
        engine = ServicePermissionEngine(_default_grants(), store=store)
        task = DelegationTask(
            task_id="task-compile-1",
            goal="Modify delegation module and run tests",
            phase="execute",
            repository="uritime/urtlog",
            lease_ref="urn:wellmanifest:lease:ticket-091",
            approved=True,
            resources=(
                ResourceBinding(
                    urn="urn:tellmesh:repo:uritime/urtlog",
                    kind="repository",
                    repository="uritime/urtlog",
                    paths=("src/urtlog/delegation.py", "tests/test_delegation.py"),
                    lease_ref="urn:wellmanifest:lease:ticket-091",
                    credential_refs=("urn:tellmesh:cred:github-push-ref",),
                ),
                ResourceBinding(
                    urn="urn:tellmesh:device:bench-1",
                    kind="device",
                    device_id="stepper-bench-1",
                    online=True,
                ),
            ),
            emit_plan_intent=True,
        )
        bundle = compile_task_mcp_registry(store, reg, engine, _ctx("coder-1"), task)
        _assert_valid_wellmanifest_mcp_registry(bundle.mcp_registry)
        assert bundle.audit_event_id is not None
        assert bundle.plan_event_id is not None
        assert store.verify_chain()["ok"] is True

        by_uri = {op["uri"]: op for op in bundle.mcp_registry["operations"]}
        assert by_uri["proc://tellmesh/repo/read"]["available"] is True
        assert by_uri["proc://tellmesh/repo/write"]["available"] is True
        assert by_uri["stepper://bench/axis/move"]["available"] is True
        assert by_uri["pack://tellmesh/tests/run"]["available"] is True
        # Protected merge boundary stays denied for coding agent even when grant role matches.
        assert by_uri["proc://tellmesh/repo/pr/merge"]["available"] is False
        assert by_uri["proc://tellmesh/repo/pr/merge"]["unavailableReason"] == "protected_merge_boundary"

        # Input schema narrowing & $ref stripping
        read_in = by_uri["proc://tellmesh/repo/read"]["inputSchema"]
        assert read_in["properties"]["repository"]["const"] == "uritime/urtlog"
        assert read_in["properties"]["path"]["enum"] == ["src/urtlog/delegation.py", "tests/test_delegation.py"]
        assert read_in["additionalProperties"] is False

        write_in = by_uri["proc://tellmesh/repo/write"]["inputSchema"]
        assert write_in["properties"]["lease_ref"]["const"] == "urn:wellmanifest:lease:ticket-091"
        assert write_in["properties"]["credential_ref"]["enum"] == ["urn:tellmesh:cred:github-push-ref"]

        move_in = by_uri["stepper://bench/axis/move"]["inputSchema"]
        assert move_in["properties"]["device_id"]["enum"] == ["stepper-bench-1"]
        assert move_in["properties"]["steps"]["minimum"] == -500
        assert move_in["properties"]["steps"]["maximum"] == 500

        # Audit LOG and linked PLAN recorded cleanly and visible in table view
        plan_rec = store.get_record(bundle.plan_event_id)
        assert plan_rec is not None and plan_rec.causation_id == bundle.audit_event_id
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, permission_engine=engine)
        table = facade.events_table(_ctx("coder-1"), {"limit": 10})
        assert any(r["event_id"] == bundle.audit_event_id for r in table["rows"])

        # Validator role unlocks protected merge on a clean repository without foreign active plans
        val_bundle = compile_task_mcp_registry(
            store,
            reg,
            engine,
            _ctx("validator-app", roles=frozenset({"validator"})),
            DelegationTask(task_id="task-val-1", phase="deploy", repository="paxlet-com/tellmesh"),
        )
        val_by_uri = {op["uri"]: op for op in val_bundle.mcp_registry["operations"]}
        assert val_by_uri["proc://tellmesh/repo/pr/merge"]["available"] is True


def test_read_only_phase_offline_service_offline_device_and_foreign_lease(tmp_path: Path) -> None:
    with (
        closing(UrtLogStore(tmp_path / "store")) as store,
        closing(UnifiedRegistry(tmp_path / "reg")) as reg,
    ):
        _seed_registry(reg)
        engine = ServicePermissionEngine(_default_grants(), store=store)

        # 1. Read-only phase blocks all mutating operations while allowing read.
        ro_bundle = compile_task_mcp_registry(
            store,
            reg,
            engine,
            _ctx(),
            DelegationTask(task_id="task-ro", phase="investigate", repository="uritime/urtlog"),
        )
        _assert_valid_wellmanifest_mcp_registry(ro_bundle.mcp_registry)
        ro_ops = {op["uri"]: op for op in ro_bundle.mcp_registry["operations"]}
        assert ro_ops["proc://tellmesh/repo/read"]["available"] is True
        assert ro_ops["proc://tellmesh/repo/write"]["available"] is False
        assert ro_ops["proc://tellmesh/repo/write"]["unavailableReason"] == "phase_read_only:investigate"

        # 2. Offline backing URL disables operations on that service (Pillar 2).
        reg.register_url("http://127.0.0.1:9921/bench", system="bench", description="offline", available=False)
        svc_bundle = compile_task_mcp_registry(
            store,
            reg,
            engine,
            _ctx(),
            DelegationTask(task_id="task-svc-down", phase="execute", approved=True),
        )
        svc_ops = {op["uri"]: op for op in svc_bundle.mcp_registry["operations"]}
        assert svc_ops["stepper://bench/axis/move"]["available"] is False
        assert svc_ops["stepper://bench/axis/move"]["unavailableReason"] == "backing_service_unavailable"

        # Restore bench URL, mark device offline (Pillar 3).
        reg.register_url("http://127.0.0.1:9921/bench", system="bench", description="online", available=True)
        dev_bundle = compile_task_mcp_registry(
            store,
            reg,
            engine,
            _ctx(),
            DelegationTask(
                task_id="task-dev-off",
                phase="execute",
                approved=True,
                resources=(ResourceBinding(urn="urn:tellmesh:device:bench-1", kind="device", online=False),),
            ),
        )
        dev_ops = {op["uri"]: op for op in dev_bundle.mcp_registry["operations"]}
        assert dev_ops["stepper://bench/axis/move"]["unavailableReason"] == "device_offline"

        # 3. Foreign active lease blocks mutating repository ops.
        lease_bundle = compile_task_mcp_registry(
            store,
            reg,
            engine,
            _ctx("coder-1"),
            DelegationTask(
                task_id="task-foreign-lease",
                phase="execute",
                approved=True,
                resources=(
                    ResourceBinding(
                        urn="urn:tellmesh:repo:uritime/urtlog",
                        kind="repository",
                        lease_ref="urn:wellmanifest:lease:ticket-099",
                        lease_owner="other-writer",
                    ),
                ),
            ),
        )
        lease_ops = {op["uri"]: op for op in lease_bundle.mcp_registry["operations"]}
        assert lease_ops["proc://tellmesh/repo/write"]["unavailableReason"] == "foreign_active_lease"

        # 4. Explicit shell denial in payload_preview fails closed.
        shell_bundle = compile_task_mcp_registry(
            store,
            reg,
            engine,
            _ctx("coder-1"),
            DelegationTask(
                task_id="task-bad-shell",
                phase="execute",
                payload_preview={"command": "rm -rf /"},
            ),
        )
        shell_ops = {op["uri"]: op for op in shell_bundle.mcp_registry["operations"]}
        assert shell_ops["pack://tellmesh/tests/run"]["unavailableReason"] == "shell_denied"


def test_urtlog_circuit_breaker_and_conflicting_plan_gate_mutating_ops(tmp_path: Path) -> None:
    target_urn = "urn:tellmesh:repo:uritime/urtlog"
    with (
        closing(UrtLogStore(tmp_path / "store")) as store,
        closing(UnifiedRegistry(tmp_path / "reg")) as reg,
    ):
        _seed_registry(reg)
        engine = ServicePermissionEngine(_default_grants(), store=store)
        ctx = _ctx("coder-1")

        # Trip circuit breaker with 2 identical zero-progress failures
        for idx in (1, 2):
            ev = build_operation_evaluation(
                subject_event_id=f"ev-{idx}",
                target_urn=target_urn,
                outcome="failed",
                executor="coder-1",
                duration_ms=120.0,
                progress_delta=0,
                reason_code="tests_failed",
                repository="uritime/urtlog",
            )
            record_operation_evaluation(store, ev, owner_principal="coder-1", actor="coder-1")

        cb_bundle = compile_task_mcp_registry(
            store,
            reg,
            engine,
            ctx,
            DelegationTask(
                task_id="task-cb",
                phase="execute",
                repository="uritime/urtlog",
                lease_ref="urn:wellmanifest:lease:ticket-091",
                resources=(ResourceBinding(urn=target_urn, kind="repository", repository="uritime/urtlog"),),
            ),
        )
        cb_ops = {op["uri"]: op for op in cb_bundle.mcp_registry["operations"]}
        assert cb_ops["proc://tellmesh/repo/read"]["available"] is True
        assert cb_ops["proc://tellmesh/repo/write"]["available"] is False
        assert cb_ops["proc://tellmesh/repo/write"]["unavailableReason"].startswith("circuit_breaker_open:")
        assert target_urn in cb_bundle.history_signals["tripped_urns"]

    # Separate clean store for conflicting active PLAN test
    with (
        closing(UrtLogStore(tmp_path / "store2")) as store2,
        closing(UnifiedRegistry(tmp_path / "reg2")) as reg2,
    ):
        _seed_registry(reg2)
        engine2 = ServicePermissionEngine(_default_grants(), store=store2)
        other_plan = parse_dsl_line(
            'PLAN URT(at=2026-11-29T21:00:00Z) URI(proc://tellmesh/repo/write) '
            'URN_IN(urn:tellmesh:repo:uritime/urtlog) URN_OUT(urn:tellmesh:commit:draft-1) '
            'STATUS(planned) META(repo=uritime/urtlog)',
            actor="other-agent",
            owner_principal="other-agent",
        )
        store2.append(other_plan)
        plan_bundle = compile_task_mcp_registry(
            store2,
            reg2,
            engine2,
            _ctx("coder-1"),
            DelegationTask(
                task_id="task-plan-conflict",
                phase="execute",
                repository="uritime/urtlog",
                lease_ref="urn:wellmanifest:lease:ticket-091",
                resources=(ResourceBinding(urn=target_urn, kind="repository", repository="uritime/urtlog"),),
            ),
        )
        plan_ops = {op["uri"]: op for op in plan_bundle.mcp_registry["operations"]}
        assert plan_ops["proc://tellmesh/repo/write"]["available"] is False
        assert plan_ops["proc://tellmesh/repo/write"]["unavailableReason"] == "conflicting_active_plan"
        assert len(plan_bundle.history_signals["conflicting_plans"]) == 1


def test_rest_and_mcp_compile_task_registry_and_reject_caller_grants(tmp_path: Path) -> None:
    with (
        closing(UrtLogStore(tmp_path / "store")) as store,
        closing(UnifiedRegistry(tmp_path / "reg")) as reg,
    ):
        _seed_registry(reg)
        engine = ServicePermissionEngine(_default_grants(), store=store)
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, permission_engine=engine)
        ctx = _ctx("coder-1")

        # MCP round-trip
        mcp = UrtMcpServer(facade, ctx)
        tools_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
        assert "urtlog_compile_task_registry" in tool_names

        call_resp = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "urtlog_compile_task_registry",
                    "arguments": {
                        "task_id": "mcp-task-1",
                        "phase": "execute",
                        "repository": "uritime/urtlog",
                        "lease_ref": "urn:wellmanifest:lease:ticket-091",
                    },
                },
            }
        )
        bundle = call_resp["result"]["structuredContent"]
        assert bundle["schema"] == DELEGATION_SURFACE_SCHEMA
        _assert_valid_wellmanifest_mcp_registry(bundle["mcp_registry"])

        # Caller-supplied grants must be rejected on both MCP and REST
        bad_mcp = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "urtlog_compile_task_registry",
                    "arguments": {"task_id": "mcp-task-bad", "grants": [{"grant_id": "forged"}]},
                },
            }
        )
        assert bad_mcp["error"]["code"] == -32000
        assert "grants" in bad_mcp["error"]["message"]

        srv = build_rest_server(facade, port=0, default_ctx=ctx)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            req = Request(
                f"http://127.0.0.1:{port}/v1/delegation/mcp-registry",
                data=json.dumps({"task_id": "rest-task-1", "phase": "verify"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(req, timeout=5) as resp:
                rest_data = json.loads(resp.read().decode("utf-8"))
            assert rest_data["schema"] == DELEGATION_SURFACE_SCHEMA
            _assert_valid_wellmanifest_mcp_registry(rest_data["mcp_registry"])

            bad_req = Request(
                f"http://127.0.0.1:{port}/v1/delegation/mcp-registry",
                data=json.dumps({"task_id": "rest-bad", "grants": []}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with pytest.raises(HTTPError) as exc_info:
                urlopen(bad_req, timeout=5)
            assert exc_info.value.code == 400
        finally:
            srv.shutdown()
            srv.server_close()
