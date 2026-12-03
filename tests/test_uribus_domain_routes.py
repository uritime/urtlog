"""Tests for UriBus device, app, code domain routes and profile conformance check."""
from __future__ import annotations

from contextlib import closing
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
    UriBusAuthError,
    UriBusNotFoundError,
    sync_tellmesh_services_and_devices,
)
from urtlog.uribus_device_queue import DEVICE_QUEUE_HANDLERS
from urtlog.uribus_observability import OBSERVABILITY_URIBUS_HANDLERS
from urtlog.uribus_domain_routes import (
    DOMAIN_URIBUS_HANDLERS,
    FORBIDDEN_BUS_ROUTES,
    REQUIRED_CORE_ROUTES,
    REQUIRED_ROUTE_FAMILIES,
    URIBUS_AUTONOMY_PROFILE_ID,
)


def _ctx(
    principal: str = "coder-1",
    *,
    roles: frozenset[str] = frozenset({"ops", "coder"}),
    groups: frozenset[str] = frozenset({"tellmesh"}),
) -> AccessContext:
    return AccessContext(principal=principal, roles=roles, groups=groups, max_sensitivity="secret")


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


def test_uribus_autonomy_profile_conformance_all_12_families_and_25_handlers(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade, _ = _seeded_domain_facade(tmp_path, store, reg)
        ctx = _ctx()
        handlers = set(facade.uribus_status(ctx)["handlers"])
        assert set(DOMAIN_URIBUS_HANDLERS) <= handlers
        assert set(REQUIRED_CORE_ROUTES) <= handlers
        assert not (set(FORBIDDEN_BUS_ROUTES) & handlers)

        conf = facade.uribus_call(ctx, {"uri": "proc://uribus/profile/conformance", "arguments": {}})
        assert conf["ok"] is True
        report = conf["result"]
        assert report["schema"] == "uritime.uribus.autonomy-conformance/v1"
        assert report["profile"] == URIBUS_AUTONOMY_PROFILE_ID
        assert report["compliant"] is True
        assert report["handler_count"] == 25 + len(DEVICE_QUEUE_HANDLERS) + len(OBSERVABILITY_URIBUS_HANDLERS)
        assert set(REQUIRED_ROUTE_FAMILIES) <= set(report["families_present"])
        assert report["missing_families"] == []
        assert report["missing_core_routes"] == []
        assert report["forbidden_routes_present"] == []

        with pytest.raises(UriBusNotFoundError) as refusal:
            facade.uribus_call(ctx, {"uri": "proc://uribus/brief/get"})
        assert refusal.value.code == "NO_HANDLER"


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
