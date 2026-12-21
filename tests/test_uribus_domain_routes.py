"""Tests for UriBus device, app, code domain routes and profile conformance check."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path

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
    UriBus,
    UriBusAuthError,
    UriBusNotFoundError,
    sync_tellmesh_services_and_devices,
)

from functools import partial
from tests.support import access_context

_ctx = partial(access_context, roles=frozenset({"ops", "coder"}))
from urtlog.tellmesh_resources import register_resources
from urtlog.approval_receipts import ApprovalReceipt, ApprovalReceiptRegistry, hash_command_payload, sign_approval_receipt
from urtlog.contracts import CONTRACT_URIBUS_HANDLERS
from urtlog.uribus_autonomy_diagnostics import AUTONOMY_DIAGNOSTICS_HANDLERS
from urtlog.uribus_autonomy_status import AUTONOMY_STATUS_HANDLERS
from urtlog.uribus_delivery import DELIVERY_HANDLERS
from urtlog.uribus_ticket_preprocess import SCOPE_PREPROCESS_URIBUS_HANDLERS
from urtlog.uribus_vocabulary import VOCABULARY_HANDLERS
from urtlog.uribus_device_queue import DEVICE_QUEUE_HANDLERS
from urtlog.uribus_fleet_observability import FLEET_OBSERVABILITY_HANDLERS
from urtlog.uribus_observability import OBSERVABILITY_URIBUS_HANDLERS
from urtlog.uribus_domain_routes import (
    DOMAIN_URIBUS_HANDLERS,
    FORBIDDEN_BUS_ROUTES,
    REQUIRED_CORE_ROUTES,
    REQUIRED_ROUTE_FAMILIES,
    URIBUS_AUTONOMY_PROFILE_ID,
    evaluate_uribus_autonomy_conformance,
)


def _seeded_domain_facade(tmp_path: Path, store: UrtLogStore, reg: UnifiedRegistry) -> tuple[UrtServiceFacade, list[dict[str, object]]]:
    sync_tellmesh_services_and_devices(
        reg,
        services=[{"url": "https://tellmesh.local/v1", "system": "tellmesh", "online": True}],
        credentials=[],
        devices=[{"urn": "urn:device:host-sensor", "id": "host-sensor", "online": True}],
    )
    entries = (
        RegistryEntry(
            entry_id="dev.host.sensor.read",
            kind="uri",
            address="dev://host/sensor/read",
            owner="heyasa/device",
            system="tellmesh",
            description="Read host sensor telemetry",
            effects=("read",),
            metadata={"service_url": "https://tellmesh.local/v1", "subject_kind": "device"},
        ),
        RegistryEntry(
            entry_id="app.editor.open",
            kind="uri",
            address="app://editor/open",
            owner="heyasa/app",
            system="tellmesh",
            description="Inspect editor state",
            effects=("read",),
            metadata={"service_url": "https://tellmesh.local/v1"},
        ),
        RegistryEntry(
            entry_id="code.repo.check",
            kind="uri",
            address="repo://org/app/check",
            owner="heyasa/code",
            system="tellmesh",
            description="Check repository readiness",
            effects=("read",),
            metadata={"service_url": "https://tellmesh.local/v1"},
        ),
    )
    for entry in entries:
        reg.upsert(entry)

    grants = (
        CapabilityGrant(
            grant_id="grant-dev-read",
            subject_kind="device",
            uri_pattern="dev://host/sensor/*",
            allowed_effects=frozenset({"read"}),
            allowed_roles=frozenset({"ops", "coder"}),
        ),
        CapabilityGrant(
            grant_id="grant-app-read",
            subject_kind="service",
            uri_pattern="app://editor/*",
            allowed_effects=frozenset({"read"}),
            allowed_roles=frozenset({"ops", "coder"}),
        ),
        CapabilityGrant(
            grant_id="grant-code-read",
            subject_kind="service",
            uri_pattern="repo://org/app/*",
            allowed_effects=frozenset({"read"}),
            allowed_roles=frozenset({"ops", "coder"}),
        ),
    )
    bindings = [
        {"kind": "device", "urn": "urn:device:host-sensor", "device_id": "host-sensor", "online": True},
        {"kind": "repository", "urn": "urn:repo:org/app", "repository": "org/app", "lease_ref": "alloc-108"},
    ]
    engine = ServicePermissionEngine(grants, store=store)
    return UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, permission_engine=engine), bindings


_PROACTIVE_PILOT_HANDLERS: tuple[str, ...] = (
    "proc://uribus/template/publish",
    "proc://uribus/template/instantiate",
    "proc://uribus/trigger/register",
    "proc://uribus/sensor/publish",
    "proc://uribus/proactive/list",
)


def test_uribus_autonomy_profile_conformance_all_12_families_and_declared_handlers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("LOCKERLESS_TOKEN", raising=False)
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade, _ = _seeded_domain_facade(tmp_path, store, reg)
        ctx = _ctx()
        handlers = set(facade.uribus_status(ctx)["handlers"])
        assert set(DOMAIN_URIBUS_HANDLERS) <= handlers
        assert set(DELIVERY_HANDLERS) <= handlers
        assert set(VOCABULARY_HANDLERS) <= handlers
        assert set(REQUIRED_CORE_ROUTES) <= handlers
        assert set(_PROACTIVE_PILOT_HANDLERS) <= handlers
        assert set(CONTRACT_URIBUS_HANDLERS) <= handlers
        assert set(SCOPE_PREPROCESS_URIBUS_HANDLERS) <= handlers
        assert not (set(FORBIDDEN_BUS_ROUTES) & handlers)

        conf = facade.uribus_call(ctx, {"uri": "proc://uribus/profile/conformance", "arguments": {}})
        assert conf["ok"] is True
        report = conf["result"]
        assert report["schema"] == "uritime.uribus.autonomy-conformance/v1"
        assert report["profile"] == URIBUS_AUTONOMY_PROFILE_ID
        assert report["compliant"] is True
        assert (
            report["handler_count"]
            == 26
            + len(DEVICE_QUEUE_HANDLERS)
            + len(OBSERVABILITY_URIBUS_HANDLERS)
            + len(AUTONOMY_STATUS_HANDLERS)
            + len(AUTONOMY_DIAGNOSTICS_HANDLERS)
            + len(DELIVERY_HANDLERS)
            + len(VOCABULARY_HANDLERS)
            + len(FLEET_OBSERVABILITY_HANDLERS)
            + len(_PROACTIVE_PILOT_HANDLERS)
            + len(CONTRACT_URIBUS_HANDLERS)
            + len(SCOPE_PREPROCESS_URIBUS_HANDLERS)
        )
        assert set(REQUIRED_ROUTE_FAMILIES) <= set(report["families_present"])
        assert report["missing_families"] == []
        assert report["missing_core_routes"] == []
        assert report["forbidden_routes_present"] == []
        assert report["routes_checked"] == 18
        assert report["shadowed_routes"] == {}

        with pytest.raises(UriBusNotFoundError) as refusal:
            facade.uribus_call(ctx, {"uri": "proc://uribus/brief/get"})
        assert refusal.value.code == "NO_HANDLER"


def test_conformance_checks_all_eighteen_profile_routes_on_a_bare_bus(tmp_path: Path) -> None:
    """A bus without the facade bridges must fail all 18 checks, not a 12-route subset."""
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UriBus(store, register_builtins=False)) as bus:
        report = evaluate_uribus_autonomy_conformance(bus)

    assert report["compliant"] is False
    assert report["routes_checked"] == 18
    assert report["handler_count"] == 0
    assert report["missing_core_routes"] == list(REQUIRED_CORE_ROUTES)


def test_conformance_reports_shadowed_route_instead_of_registration_order(tmp_path: Path) -> None:
    """Two patterns reaching one canonical route must surface as ambiguity, not resolve FIFO silently."""
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UriBus(store, register_builtins=False)) as bus:
        # Distinct patterns only: ticket-173 refuses an identical re-registration outright,
        # so cross-pattern ambiguity is what remains observable at the route level.
        bus.register_handler("proc://uribus/system/*", lambda _a, _e: {"node": "wildcard"}, allowed_roles=("ops",))
        bus.register_handler("proc://uribus/system/ping", lambda _a, _e: {"node": "exact"}, allowed_roles=("ops",))

        report = evaluate_uribus_autonomy_conformance(bus)
        served = bus.call("proc://uribus/system/ping", {}, actor="probe", roles=("ops",))

    assert report["shadowed_routes"] == {
        "proc://uribus/system/ping": ["proc://uribus/system/*", "proc://uribus/system/ping"]
    }
    assert report["compliant"] is False
    assert served["result"] == {"node": "wildcard"}


def test_domain_discover_routes_return_scoped_registry_entries_and_reject_cross_domain(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade, _ = _seeded_domain_facade(tmp_path, store, reg)
        ctx = _ctx()

        dev_res = facade.uribus_call(ctx, {"uri": "proc://uribus/device/discover", "arguments": {}})
        app_res = facade.uribus_call(ctx, {"uri": "proc://uribus/app/discover", "arguments": {"prefix": "app://editor/"}})
        code_res = facade.uribus_call(ctx, {"uri": "proc://uribus/code/discover", "arguments": {}})

        assert dev_res["ok"] is True and [i["address"] for i in dev_res["result"]["items"]] == ["dev://host/sensor/read"]
        assert app_res["ok"] is True and [i["address"] for i in app_res["result"]["items"]] == ["app://editor/open"]
        assert code_res["ok"] is True and [i["address"] for i in code_res["result"]["items"]] == ["repo://org/app/check"]

        bad_cross = facade.uribus_call(ctx, {"uri": "proc://uribus/device/discover", "arguments": {"prefix": "app://editor/"}})
        assert bad_cross["ok"] is False

        counts = dict(store.conn.execute("SELECT kind, COUNT(*) FROM events WHERE source = 'uribus' GROUP BY kind").fetchall())
        assert counts.get("intent", 0) >= 4 and counts.get("log", 0) >= 4


def test_device_domain_sees_mesh_peripherals_registered_by_heyasa_mesh(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade, _ = _seeded_domain_facade(tmp_path, store, reg)
        for entry_id, address in (
            ("mesh.audio.sink", "audio://192.168.1.5/sink/hdmi"),
            ("mesh.lan.root", "lan://192.168.1.9/root/run"),
            ("mesh.docker.run", "docker://host/app/run"),
        ):
            reg.upsert(RegistryEntry(entry_id=entry_id, kind="uri", address=address, owner="heyasa/heyasa",
                                     system="heyasa-mesh", description=entry_id, effects=("read",)))
        ctx = _ctx()
        dev = facade.uribus_call(ctx, {"uri": "proc://uribus/device/discover", "arguments": {}})
        assert dev["ok"] is True
        addresses = sorted(i["address"] for i in dev["result"]["items"])
        assert addresses == ["audio://192.168.1.5/sink/hdmi", "dev://host/sensor/read", "lan://192.168.1.9/root/run"]
        lan_only = facade.uribus_call(ctx, {"uri": "proc://uribus/device/discover", "arguments": {"prefix": "lan://"}})
        assert [i["address"] for i in lan_only["result"]["items"]] == ["lan://192.168.1.9/root/run"]
        app = facade.uribus_call(ctx, {"uri": "proc://uribus/app/discover", "arguments": {}})
        assert "audio://192.168.1.5/sink/hdmi" not in [i["address"] for i in app["result"]["items"]]
        docker_as_device = facade.uribus_call(ctx, {"uri": "proc://uribus/device/discover", "arguments": {"prefix": "docker://"}})
        assert docker_as_device["ok"] is False


def test_domain_invoke_enforces_domain_prefix_delegation_and_fail_closed_roles(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade, bindings = _seeded_domain_facade(tmp_path, store, reg)
        ctx = _ctx()
        assistant_ctx = _ctx("assistant-only", roles=frozenset({"assistant"}), groups=frozenset())

        with pytest.raises(UriBusAuthError) as denied:
            facade.uribus_call(assistant_ctx, {"uri": "proc://uribus/device/invoke", "arguments": {}})
        assert denied.value.status_http == 403

        comp = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/delegation/compile",
                "arguments": {
                    "task_id": "domain-108",
                    "phase": "execute",
                    "repository": "org/app",
                    "lease_ref": "alloc-108",
                    "resources": bindings,
                    "ttl_seconds": 60,
                },
            },
        )
        assert comp["ok"] is True
        digest = comp["result"]["registry_digest"]

        cross_prefix = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/device/invoke",
                "arguments": {"task_id": "domain-108", "registry_digest": digest, "operation_ref": "app://editor/open"},
            },
        )
        assert cross_prefix["ok"] is False

        undelegated = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/code/invoke",
                "arguments": {"task_id": "missing-task", "registry_digest": digest, "operation_ref": "repo://org/app/check"},
            },
        )
        assert undelegated["ok"] is False

        for route, op_ref, domain in (
            ("proc://uribus/device/invoke", "dev://host/sensor/read", "device"),
            ("proc://uribus/app/invoke", "app://editor/open", "app"),
            ("proc://uribus/code/invoke", "repo://org/app/check", "code"),
        ):
            res = facade.uribus_call(
                ctx,
                {
                    "uri": route,
                    "arguments": {"task_id": "domain-108", "registry_digest": digest, "operation_ref": op_ref},
                },
            )
            assert res["ok"] is True, res
            assert res["result"]["domain"] == domain
            assert res["result"]["authorization"]["allowed"] is True
            assert res["result"]["authorization"]["uri"] == op_ref



def test_app_domain_discovers_and_invokes_heyasa_surface_schemes(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        sync_tellmesh_services_and_devices(
            reg,
            services=[{"url": "https://tellmesh.local/v1", "system": "tellmesh", "online": True}],
            credentials=[],
            devices=[],
        )
        surface_addresses = (
            ("surface.heyasa.workspace", "heyasa://app/workspace/list"),
            ("surface.willmux.focus", "willmux://session/focus"),
            ("surface.willgui.window", "willgui://window/focus"),
            ("surface.twinpilot.observe", "twinpilot://desktop/observe"),
            ("surface.shellmux.pane", "shellmux://pane/inspect"),
            ("surface.code.ignored", "repo://heyasa/heyasa/check"),
        )
        for entry_id, address in surface_addresses:
            reg.upsert(
                RegistryEntry(
                    entry_id=entry_id,
                    kind="uri",
                    address=address,
                    owner="heyasa/surfaces",
                    system="tellmesh",
                    description=entry_id,
                    effects=("read",),
                    metadata={"service_url": "https://tellmesh.local/v1"},
                )
            )
        grants = (
            CapabilityGrant(
                grant_id="grant-app-surfaces",
                subject_kind="service",
                uri_pattern="twinpilot://desktop/*",
                allowed_effects=frozenset({"read"}),
                allowed_roles=frozenset({"ops", "coder"}),
            ),
        )
        facade = UrtServiceFacade(
            store,
            UrnVault(tmp_path / "vault"),
            reg,
            permission_engine=ServicePermissionEngine(grants, store=store),
        )
        ctx = _ctx()

        discovered = facade.uribus_call(ctx, {"uri": "proc://uribus/app/discover", "arguments": {}})
        assert discovered["ok"] is True
        found_addresses = sorted(item["address"] for item in discovered["result"]["items"])
        assert found_addresses == [
            "heyasa://app/workspace/list",
            "shellmux://pane/inspect",
            "twinpilot://desktop/observe",
            "willgui://window/focus",
            "willmux://session/focus",
        ]

        twinpilot_only = facade.uribus_call(
            ctx,
            {"uri": "proc://uribus/app/discover", "arguments": {"prefix": "twinpilot://"}},
        )
        assert [item["address"] for item in twinpilot_only["result"]["items"]] == [
            "twinpilot://desktop/observe"
        ]

        compiled = facade.compile_task_registry(
            ctx,
            {
                "task_id": "app-surface-1",
                "goal": "Observe TwinPilot desktop surface",
                "op_prefixes": ["op/twinpilot/"],
                "systems": ["tellmesh"],
                "payload_preview": {"surface": "twinpilot"},
            },
        )
        invoked = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/app/invoke",
                "arguments": {
                    "task_id": "app-surface-1",
                    "registry_digest": compiled["registry_digest"],
                    "operation_ref": "twinpilot://desktop/observe",
                },
            },
        )
        assert invoked["ok"] is True
        assert invoked["result"]["schema"] == "uritime.uribus.domain-invoke/v1"
        assert invoked["result"]["domain"] == "app"
        assert invoked["result"]["operation_ref"] == "twinpilot://desktop/observe"
        assert invoked["result"]["authorization"]["allowed"] is True
        assert invoked["result"]["authorization"]["uri"] == "twinpilot://desktop/observe"


def test_device_domain_discover_prevents_peripheral_starvation_of_proc_device(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade, _ = _seeded_domain_facade(tmp_path, store, reg)
        for idx in range(15):
            reg.upsert(RegistryEntry(entry_id=f"mesh.audio.{idx:02d}", kind="uri", address=f"audio://192.168.1.{idx+10}/sink/hdmi", owner="heyasa/heyasa", system="heyasa-mesh", description="audio", effects=("read",)))
        for idx in range(25):
            reg.upsert(RegistryEntry(entry_id=f"mesh.lan.{idx:02d}", kind="uri", address=f"lan://192.168.1.{idx+40}/root/run", owner="heyasa/heyasa", system="heyasa-mesh", description="lan", effects=("read",)))
        reg.upsert(RegistryEntry(entry_id="mesh.gpu.0", kind="uri", address="gpu://node/0/info", owner="heyasa/heyasa", system="heyasa-mesh", description="gpu", effects=("read",)))
        reg.upsert(RegistryEntry(entry_id="mesh.ipp.0", kind="uri", address="ipp://printer/0/status", owner="heyasa/heyasa", system="heyasa-mesh", description="ipp", effects=("read",)))
        register_resources(
            reg,
            [{
                "schema": "tellmesh.resource-manifest/v1",
                "device_id": "plesk-prototypowanie",
                "urn": "urn:tellmesh:device:plesk-prototypowanie",
                "operations": [
                    {"uri": "proc://device/plesk-prototypowanie/ops.systemd/restart/v1", "effect": "exec", "risk_tier": "high", "summary": "Restart service"},
                    {"uri": "proc://device/plesk-prototypowanie/deploy/user.oqllm.com/v1", "effect": "deploy", "risk_tier": "high", "summary": "Deploy site"},
                ],
            }],
        )
        ctx = _ctx()

        default_res = facade.uribus_call(ctx, {"uri": "proc://uribus/device/discover", "arguments": {}})
        assert default_res["ok"] is True
        default_addrs = {item["address"] for item in default_res["result"]["items"]}
        assert default_res["result"]["count"] == 32
        assert "proc://device/plesk-prototypowanie/ops.systemd/restart/v1" in default_addrs
        assert "proc://device/plesk-prototypowanie/deploy/user.oqllm.com/v1" in default_addrs
        assert "dev://host/sensor/read" in default_addrs
        assert any(a.startswith("lan://") for a in default_addrs)
        assert any(a.startswith("audio://") for a in default_addrs)

        tight_res = facade.uribus_call(ctx, {"uri": "proc://uribus/device/discover", "arguments": {"limit": 5}})
        assert tight_res["ok"] is True
        tight_addrs = {item["address"] for item in tight_res["result"]["items"]}
        assert tight_res["result"]["count"] == 5
        assert any(a.startswith("proc://device/") for a in tight_addrs)

        proc_only = facade.uribus_call(ctx, {"uri": "proc://uribus/device/discover", "arguments": {"prefix": "proc://device/"}})
        assert sorted(item["address"] for item in proc_only["result"]["items"]) == [
            "proc://device/plesk-prototypowanie/deploy/user.oqllm.com/v1",
            "proc://device/plesk-prototypowanie/ops.systemd/restart/v1",
        ]


def test_device_domain_invoke_bridges_proc_device_call_to_device_queue_with_tellmesh_receipt(tmp_path: Path) -> None:
    secret = "placeholder-tellmesh-permissions-secret"
    op_uri = "proc://device/plesk-prototypowanie/ops.systemd/restart/v1"
    op_args = {"unit": "heyasa.service"}
    tm_payload = {"device": "plesk-prototypowanie", "uri": op_uri, "arguments": op_args}
    tm_plan_hash = hashlib.sha256(
        json.dumps({"schema": "tellmesh.proc-plan/v1", **tm_payload}, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    now = datetime.now(timezone.utc)

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        sync_tellmesh_services_and_devices(
            reg,
            services=[{"url": "https://tellmesh.com", "system": "tellmesh", "online": True}],
            credentials=[],
            devices=[{"urn": "urn:tellmesh:device:plesk-prototypowanie", "id": "plesk-prototypowanie", "online": True}],
        )
        register_resources(
            reg,
            [{
                "schema": "tellmesh.resource-manifest/v1",
                "device_id": "plesk-prototypowanie",
                "urn": "urn:tellmesh:device:plesk-prototypowanie",
                "operations": [
                    {"uri": op_uri, "effect": "exec", "risk_tier": "high", "summary": "Restart service"},
                ],
            }],
        )
        verifier = ApprovalReceiptRegistry({"tellmesh-permissions": secret}, store=store)
        grants = (
            CapabilityGrant(
                grant_id="grant-tm-proc",
                subject_kind="device",
                uri_pattern="proc://device/plesk-prototypowanie/*",
                allowed_effects=frozenset({"exec"}),
                allowed_roles=frozenset({"ops"}),
                require_approval_for_mutating=True,
            ),
        )
        engine = ServicePermissionEngine(grants, store=store, receipt_verifier=verifier)
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, permission_engine=engine, receipt_verifier=verifier)
        ctx = _ctx(roles=frozenset({"ops", "coder"}))
        tm_token = sign_approval_receipt(
            ApprovalReceipt(
                receipt_id="rcpt_tm_proc_1",
                issuer="tellmesh-permissions",
                principal="coder-1",
                uri_pattern=op_uri,
                effects=("exec",),
                issued_at=(now - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                expires_at=(now + timedelta(seconds=600)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                approved_by="owner:tom",
                tenant="default",
                plan_hash=tm_plan_hash,
                command_payload_sha256=hash_command_payload(tm_payload),
                single_use=True,
                jti="jti-tm-proc-1",
            ),
            secret,
        ).encode_token()

        compiled_preview = facade.compile_task_registry(
            ctx,
            {
                "task_id": "tm-dev-preview",
                "phase": "execute",
                "op_prefixes": ["op/proc/device/"],
                "systems": ["tellmesh"],
                "approved": True,
                "approval_receipt": tm_token,
                "payload_preview": op_args,
                "resources": [{"kind": "device", "urn": "urn:tellmesh:device:plesk-prototypowanie", "device_id": "plesk-prototypowanie", "online": True}],
            },
        )
        assert any(
            op["uri"] == op_uri and op["available"] is True
            for op in compiled_preview["mcp_registry"]["operations"]
        )

        compiled = facade.compile_task_registry(
            ctx,
            {
                "task_id": "tm-dev-1",
                "phase": "execute",
                "op_prefixes": ["op/proc/device/"],
                "systems": ["tellmesh"],
                "approved": True,
                "approval_receipt": tm_token,
                "resources": [{"kind": "device", "urn": "urn:tellmesh:device:plesk-prototypowanie", "device_id": "plesk-prototypowanie", "online": True}],
            },
        )
        digest = compiled["registry_digest"]

        bad_hash = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/device/invoke",
                "arguments": {
                    "task_id": "tm-dev-1",
                    "registry_digest": digest,
                    "operation_ref": op_uri,
                    "arguments": op_args,
                    "approval_receipt": tm_token,
                    "plan_hash": "0" * 64,
                    "execute": True,
                },
            },
        )
        assert bad_hash["ok"] is False

        bad_args = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/device/invoke",
                "arguments": {
                    "task_id": "tm-dev-1",
                    "registry_digest": digest,
                    "operation_ref": op_uri,
                    "arguments": {"unit": "other.service"},
                    "approval_receipt": tm_token,
                    "execute": True,
                },
            },
        )
        assert bad_args["ok"] is False
        assert any(
            code in str(bad_args.get("error", ""))
            for code in ("approval_receipt_plan_hash_mismatch", "approval_receipt_payload_mismatch")
        )

        invoked = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/device/invoke",
                "arguments": {
                    "task_id": "tm-dev-1",
                    "registry_digest": digest,
                    "operation_ref": op_uri,
                    "arguments": op_args,
                    "approval_receipt": tm_token,
                    "plan_hash": tm_plan_hash,
                    "execute": True,
                    "idempotency_key": "dev-invoke-1",
                },
            },
        )
        assert invoked["ok"] is True, invoked
        executed = invoked["result"]["executed"]
        assert executed["schema"] == "uritime.uribus.device-queue/v1"
        assert executed["enqueued"] is True
        assert executed["device"] == "plesk-prototypowanie"
        assert executed["uri"] == op_uri
        assert executed["plan_hash"] == tm_plan_hash
        assert executed["status"] == "queued"

        queued = facade.uribus_call(ctx, {"uri": "proc://uribus/device/queue/list", "arguments": {"device": "plesk-prototypowanie"}})
        assert queued["ok"] is True
        cmds = queued["result"]["commands"]
        assert len(cmds) == 1
        assert cmds[0]["id"] == executed["command_id"]
        assert cmds[0]["command"] == {
            "type": "proc_call",
            "uri": op_uri,
            "arguments": op_args,
            "plan_hash": tm_plan_hash,
            "grant": tm_token,
        }

        replayed = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/device/invoke",
                "arguments": {
                    "task_id": "tm-dev-1",
                    "registry_digest": digest,
                    "operation_ref": op_uri,
                    "arguments": op_args,
                    "approval_receipt": tm_token,
                    "execute": True,
                },
            },
        )
        assert replayed["ok"] is False
        assert "approval_receipt_replay" in str(replayed.get("error", ""))
