"""Tests for unified service, code_service, and device permission evaluation and UriBus integration."""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import threading

from urtlog import (
    AccessAuditEntry,
    AccessContext,
    AclRule,
    CapabilityGrant,
    HttpLoopbackUriTransport,
    InMemoryUriTransport,
    NumericLimit,
    PermissionRequest,
    SERVICE_PERMISSION_SCHEMA,
    SecurityPolicy,
    ServicePermissionEngine,
    ShellGuardPolicy,
    UriBus,
    UriBusSigner,
    UriBusTrustStore,
    UnifiedRegistry,
    UrtLogStore,
    UrtServiceFacade,
    UrnVault,
    build_rest_server,
    infer_subject_kind,
    parse_uriguard_limits,
    register_service_permission_handler,
)


def _ctx(
    principal: str = "heyasa",
    *,
    roles: frozenset[str] = frozenset({"assistant"}),
    groups: frozenset[str] = frozenset(),
    max_sensitivity: str = "internal",
) -> AccessContext:
    return AccessContext(
        principal=principal,
        roles=roles,
        groups=groups,
        max_sensitivity=max_sensitivity,
    )


def test_fail_closed_no_matching_grant_and_scheme_classification(tmp_path: Path) -> None:
    audits: list[AccessAuditEntry] = []
    with closing(UrtLogStore(tmp_path / "fail-closed")) as store:
        engine = ServicePermissionEngine(store=store, audit_sink=audits.append)
        dec = engine.evaluate(
            _ctx("alice"),
            PermissionRequest(uri="proc://billing/invoice/get", subject_kind="service", effect="read"),
        )
        assert dec.allowed is False
        assert dec.reason_code == "no_matching_grant"
        assert dec.matched_grant is None
        assert dec.audit_id and len(audits) == 1
        assert audits[0].decision == "DENY"
        assert audits[0].target_kind == "service"
        assert "redacted:sha256:" in audits[0].target_ref

        rows = store.query_audit(_ctx("auditor", roles=frozenset({"auditor"})), decision="DENY")
        assert len(rows) == 1
        assert rows[0]["audit_id"] == dec.audit_id

    assert infer_subject_kind("stepper://bench-1/move") == "device"
    assert infer_subject_kind("pack://shs/verify/run") == "code_service"
    assert infer_subject_kind("proc://willman/hub/nodes") == "service"


def test_service_grants_tenant_isolation_and_security_policy_deny_precedence() -> None:
    audits: list[AccessAuditEntry] = []
    policy = SecurityPolicy(
        rules=(
            AclRule(
                rule_id="deny-suspended-group",
                target="uri",
                pattern="proc://billing/*",
                allowed_roles=frozenset({"ops"}),
                denied_groups=frozenset({"suspended"}),
                on_deny="drop",
            ),
        )
    )
    grant = CapabilityGrant(
        grant_id="grant-billing-ops",
        subject_kind="service",
        uri_pattern="proc://billing/*",
        allowed_effects=frozenset({"read", "write"}),
        allowed_roles=frozenset({"ops"}),
        sensitivity="restricted",
        tenant="acme",
    )
    engine = ServicePermissionEngine((grant,), security_policy=policy, audit_sink=audits.append)

    wrong_tenant = engine.evaluate(
        _ctx("ops-1", roles=frozenset({"ops"}), max_sensitivity="restricted"),
        PermissionRequest(uri="proc://billing/ledger/read", subject_kind="service", effect="read", tenant="other"),
    )
    assert wrong_tenant.allowed is False
    assert wrong_tenant.reason_code == "tenant_mismatch"

    low_clearance = engine.evaluate(
        _ctx("ops-1", roles=frozenset({"ops"}), max_sensitivity="internal"),
        PermissionRequest(uri="proc://billing/ledger/read", subject_kind="service", effect="read", tenant="acme"),
    )
    assert low_clearance.allowed is False
    assert low_clearance.reason_code == "security_policy_denied"

    denied_group = engine.evaluate(
        _ctx("ops-2", roles=frozenset({"ops"}), groups=frozenset({"suspended"}), max_sensitivity="secret"),
        PermissionRequest(
            uri="proc://billing/ledger/read",
            subject_kind="service",
            effect="read",
            tenant="acme",
            owner_principal="ops-2",
        ),
    )
    assert denied_group.allowed is False
    assert denied_group.reason_code == "security_policy_denied"

    allowed = engine.evaluate(
        _ctx("ops-1", roles=frozenset({"ops"}), max_sensitivity="restricted"),
        PermissionRequest(uri="proc://billing/ledger/write", subject_kind="service", effect="write", tenant="acme"),
    )
    assert allowed.allowed is True
    assert allowed.reason_code == "allowed"
    assert allowed.matched_grant == "grant-billing-ops"
    assert audits[-1].decision == "ALLOW"
    assert audits[-1].target_ref == "proc://billing/ledger/write"


def test_code_service_effect_lease_approval_and_shell_guard() -> None:
    shell_policy = ShellGuardPolicy(
        allow_prefixes=("pytest ", "python -m pytest "),
        deny_patterns=("rm -rf", "sudo ", "&&"),
    )
    grant = CapabilityGrant(
        grant_id="grant-code-runner",
        subject_kind="code_service",
        uri_pattern="pack://shs/*",
        allowed_effects=frozenset({"read", "exec"}),
        allowed_roles=frozenset({"runner"}),
        require_lease_for_mutating=True,
        shell_policy=shell_policy,
    )
    engine = ServicePermissionEngine((grant,))

    # Read does not require approval or lease.
    read_dec = engine.evaluate(
        _ctx("shs-bot", roles=frozenset({"runner"})),
        PermissionRequest(uri="pack://shs/status/get", subject_kind="code_service", effect="read"),
    )
    assert read_dec.allowed is True

    # Mutating deploy is not in allowed_effects.
    deploy_dec = engine.evaluate(
        _ctx("shs-bot", roles=frozenset({"runner"})),
        PermissionRequest(
            uri="pack://shs/service/deploy",
            subject_kind="code_service",
            effect="deploy",
            approved=True,
            lease_ref="lease-1",
        ),
    )
    assert deploy_dec.allowed is False
    assert deploy_dec.reason_code == "effect_not_allowed"

    # Mutating exec defaults to requiring approval on code_service.
    no_approval = engine.evaluate(
        _ctx("shs-bot", roles=frozenset({"runner"})),
        PermissionRequest(
            uri="pack://shs/shell/run",
            subject_kind="code_service",
            effect="exec",
            payload={"command": "pytest -q"},
            lease_ref="lease-1",
        ),
    )
    assert no_approval.allowed is False
    assert no_approval.reason_code == "approval_required"
    assert no_approval.requires_approval is True

    # Missing lease_ref is blocked when require_lease_for_mutating=True.
    no_lease = engine.evaluate(
        _ctx("shs-bot", roles=frozenset({"runner"})),
        PermissionRequest(
            uri="pack://shs/shell/run",
            subject_kind="code_service",
            effect="exec",
            payload={"command": "pytest -q"},
            approved=True,
        ),
    )
    assert no_lease.allowed is False
    assert no_lease.reason_code == "lease_required"

    # Shell denylist and prefix checks block unsafe commands.
    denied_shell = engine.evaluate(
        _ctx("shs-bot", roles=frozenset({"runner"})),
        PermissionRequest(
            uri="pack://shs/shell/run",
            subject_kind="code_service",
            effect="exec",
            payload={"command": "pytest -q && rm -rf /"},
            approved=True,
            lease_ref="lease-1",
        ),
    )
    assert denied_shell.allowed is False
    assert denied_shell.reason_code == "shell_denied"

    bad_prefix = engine.evaluate(
        _ctx("shs-bot", roles=frozenset({"runner"})),
        PermissionRequest(
            uri="pack://shs/shell/run",
            subject_kind="code_service",
            effect="exec",
            payload={"command": "curl http://127.0.0.1:8780/health"},
            approved=True,
            lease_ref="lease-1",
        ),
    )
    assert bad_prefix.allowed is False
    assert bad_prefix.reason_code == "shell_denied"

    # Safe allowlisted command with approval + lease passes.
    ok_exec = engine.evaluate(
        _ctx("shs-bot", roles=frozenset({"runner"})),
        PermissionRequest(
            uri="pack://shs/shell/run",
            subject_kind="code_service",
            effect="exec",
            payload={"command": "pytest -q tests/test_smoke.py"},
            approved=True,
            lease_ref="lease-1",
        ),
    )
    assert ok_exec.allowed is True


def test_device_local_only_cloud_denial_trusted_node_and_uriguard_limits() -> None:
    limits = parse_uriguard_limits({"max": {"steps": 1000}, "min": {"steps": 1}})
    assert limits == (("steps", NumericLimit(min_value=1.0, max_value=1000.0)),)
    assert parse_uriguard_limits({"steps": {"min": 1, "max": 1000}}) == limits
    assert parse_uriguard_limits({"min_steps": 1, "max_steps": 1000}) == limits

    local_device_grant = CapabilityGrant(
        grant_id="grant-stepper-local",
        subject_kind="device",
        uri_pattern="stepper://bench-1/*",
        allowed_effects=frozenset({"read", "actuate"}),
        allowed_principals=frozenset({"operator-1"}),
        require_trusted_node=True,
        numeric_limits=limits,
    )
    cloud_device_grant = CapabilityGrant(
        grant_id="grant-cam-cloud",
        subject_kind="device",
        uri_pattern="cam://lab-1/*",
        allowed_effects=frozenset({"read"}),
        allowed_principals=frozenset({"operator-1"}),
        allow_cloud=True,
    )
    engine = ServicePermissionEngine((local_device_grant, cloud_device_grant))

    # Cloud placement on devices is denied fail-closed unless allow_cloud=True.
    cloud_denied = engine.evaluate(
        _ctx("operator-1"),
        PermissionRequest(
            uri="stepper://bench-1/move",
            subject_kind="device",
            effect="actuate",
            payload={"steps": 250},
            placement="cloud",
            approved=True,
            trusted_node=True,
        ),
    )
    assert cloud_denied.allowed is False
    assert cloud_denied.reason_code == "placement_local_only"

    cloud_ok = engine.evaluate(
        _ctx("operator-1"),
        PermissionRequest(uri="cam://lab-1/frame", subject_kind="device", effect="read", placement="cloud"),
    )
    assert cloud_ok.allowed is True

    # Untrusted node rejected before actuation.
    untrusted = engine.evaluate(
        _ctx("operator-1"),
        PermissionRequest(
            uri="stepper://bench-1/move",
            subject_kind="device",
            effect="actuate",
            payload={"steps": 250},
            placement="local",
            approved=True,
            trusted_node=False,
        ),
    )
    assert untrusted.allowed is False
    assert untrusted.reason_code == "untrusted_node"

    # Numeric parameter limits (uriguard parity).
    too_many = engine.evaluate(
        _ctx("operator-1"),
        PermissionRequest(
            uri="stepper://bench-1/move",
            subject_kind="device",
            effect="actuate",
            payload={"steps": 5000},
            placement="local",
            approved=True,
            trusted_node=True,
        ),
    )
    assert too_many.allowed is False
    assert too_many.reason_code == "param_limit_exceeded"

    # Receipt-based approval + valid steps succeeds.
    ok_move = engine.evaluate(
        _ctx("operator-1"),
        PermissionRequest(
            uri="stepper://bench-1/move",
            subject_kind="device",
            effect="actuate",
            payload={"steps": 250},
            placement="local",
            approval_receipt="rcpt-op-1",
            trusted_node=True,
        ),
    )
    assert ok_move.allowed is True


def test_evaluate_tellmesh_envelope_adapter_parity() -> None:
    grant = CapabilityGrant(
        grant_id="grant-stepper-tellmesh",
        subject_kind="device",
        uri_pattern="stepper://*",
        allowed_effects=frozenset({"read", "actuate"}),
        allowed_roles=frozenset({"operator"}),
        numeric_limits=parse_uriguard_limits({"max": {"steps": 1000}}),
    )
    engine = ServicePermissionEngine((grant,))
    op_ctx = _ctx("tom", roles=frozenset({"operator"}))

    never_dec = engine.evaluate_tellmesh_envelope(
        op_ctx,
        uri="stepper://bench-1/reset",
        side_effects=True,
        approval="never",
    )
    assert never_dec.allowed is False
    assert never_dec.reason_code == "approval_never"

    need_appr = engine.evaluate_tellmesh_envelope(
        op_ctx,
        uri="stepper://bench-1/move",
        payload={"steps": 100},
        context={"environment": "local", "approved": False},
        side_effects=True,
        approval="required",
    )
    assert need_appr.allowed is False
    assert need_appr.reason_code == "approval_required"
    assert need_appr.requires_approval is True

    cloud_env = engine.evaluate_tellmesh_envelope(
        op_ctx,
        uri="stepper://bench-1/move",
        payload={"steps": 100},
        context={"environment": "cloud", "approved": True},
        side_effects=True,
        approval="required",
    )
    assert cloud_env.allowed is False
    assert cloud_env.reason_code == "placement_local_only"

    local_ok = engine.evaluate_tellmesh_envelope(
        op_ctx,
        uri="stepper://bench-1/move",
        payload={"steps": 100},
        context={"environment": "local", "approved": True},
        side_effects=True,
        approval="required",
    )
    assert local_ok.allowed is True


def test_uribus_permission_handler_local_mesh_rest_and_anti_spoof(tmp_path: Path) -> None:
    grant = CapabilityGrant(
        grant_id="grant-device-local",
        subject_kind="device",
        uri_pattern="kvm://*",
        allowed_effects=frozenset({"read", "actuate"}),
        allowed_roles=frozenset({"assistant"}),
        numeric_limits=parse_uriguard_limits({"max": {"x": 1920}}),
    )

    state_a, state_b = tmp_path / "node-a", tmp_path / "node-b"
    net = InMemoryUriTransport()
    trust_a, trust_b = UriBusTrustStore(), UriBusTrustStore()
    key_a, key_b = b"mesh-hmac-node-a-verification-00", b"mesh-hmac-node-b-verification-00"
    signer_a, signer_b = UriBusSigner("node-a", key_a), UriBusSigner("node-b", key_b)
    for ts in (trust_a, trust_b):
        ts.enroll("node-a", key_a, roles=("assistant",))
        ts.enroll("node-b", key_b, roles=("node", "assistant"))

    with (
        closing(UrtLogStore(state_a)) as store_a,
        closing(UrtLogStore(state_b)) as store_b,
        closing(UnifiedRegistry(state_b, policy=store_b.policy)) as reg_b,
    ):
        engine_b = ServicePermissionEngine((grant,), store=store_b)
        bus_a = UriBus(store_a, node_id="node-a", tenant="prod", transport=net, signer=signer_a, trust=trust_a)
        vault_b = UrnVault(state_b / "vault", policy=store_b.policy)
        facade_b = UrtServiceFacade(store_b, vault_b, reg_b)
        bus_b = facade_b.uribus
        bus_b.node_id = "node-b"
        bus_b.tenant = "prod"
        bus_b.signer = signer_b
        bus_b.trust = trust_b
        bus_b.attach(net)
        register_service_permission_handler(bus_b, engine_b)

        # Signed Mesh call: args trying to spoof principal/roles are ignored; ctx comes from verified env.actor.
        mesh_res = bus_a.call(
            "proc://uribus/permissions/evaluate",
            {
                "uri": "kvm://desk-1/click",
                "effect": "actuate",
                "payload": {"x": 800},
                "approved": True,
                "principal": "spoofed-root",
                "roles": ["admin", "system"],
            },
            actor="node-a",
            roles=("assistant",),
            idempotency_key="perm-mesh-1",
        )
        assert mesh_res["ok"] is True
        assert mesh_res["node"] == "node-b"
        assert mesh_res["result"]["schema"] == SERVICE_PERMISSION_SCHEMA
        assert mesh_res["result"]["allowed"] is True
        assert mesh_res["result"]["matched_grant"] == "grant-device-local"

        audits = store_b.query_audit(_ctx("auditor", roles=frozenset({"auditor"})), accessor="node-a")
        assert len(audits) == 1
        assert audits[0]["accessor"] == "node-a"

        # Loopback REST surface test on bus_b.
        srv = build_rest_server(facade_b, host="127.0.0.1", port=0, default_ctx=_ctx("heyasa"))
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            client = HttpLoopbackUriTransport(f"http://127.0.0.1:{port}", principal="heyasa", roles=("assistant",))
            rest_res = client.call(
                "proc://uribus/permissions/evaluate",
                {
                    "uri": "kvm://desk-1/click",
                    "effect": "actuate",
                    "payload": {"x": 2500},
                    "approved": True,
                },
                tenant="prod",
            )
            assert rest_res["ok"] is True
            assert rest_res["result"]["allowed"] is False
            assert rest_res["result"]["reason_code"] == "param_limit_exceeded"
        finally:
            srv.shutdown()
            srv.server_close()
