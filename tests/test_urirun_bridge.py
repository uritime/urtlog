"""Tests for urirun / urirun-contract bridge onto UriBus, UnifiedRegistry, and permission grants."""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass, field
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from urtlog import (
    AccessContext,
    UriBus,
    UriBusAuthError,
    UriBusPlacementError,
    UnifiedRegistry,
    UrtLogStore,
)
from urtlog.urirun_bridge import (
    URIRUN_BRIDGE_SCHEMA,
    build_capability_grants_from_urirun,
    extract_urirun_contracts,
    import_urirun_contracts_into_registry,
    normalize_urirun_uri,
    register_urirun_connector_on_bus,
    urirun_contract_to_grant_spec,
)


@dataclass(frozen=True)
class _FakeContract:
    version: str = "v1"
    effect: str = "query"
    reversible: bool = False
    inverse_route: str = ""
    inp: dict = field(default_factory=dict)
    out: dict = field(default_factory=dict)
    domains: dict = field(default_factory=dict)
    errors: tuple[str, ...] = ()


def _ctx(principal: str = "heyasa") -> AccessContext:
    return AccessContext(
        principal=principal,
        roles=frozenset({"assistant", "ops"}),
        groups=frozenset(),
        max_sensitivity="internal",
    )


def test_extract_urirun_contracts_across_all_canonical_formats() -> None:
    dc_source = {
        "window/query/list": _FakeContract(effect="query", inp={"limit": "?int"}),
        "window/command/close": _FakeContract(
            effect="command",
            reversible=True,
            inverse_route="window/command/restore",
            inp={"id": "str"},
        ),
    }
    dc_out = extract_urirun_contracts(dc_source)
    assert set(dc_out) == {"window/command/close", "window/query/list"}
    assert dc_out["window/command/close"]["reversible"] is True
    assert dc_out["window/command/close"]["inverse_route"] == "window/command/restore"

    neutral_doc = {
        "schemaVersion": 1,
        "contracts": {
            "db/command/put": {
                "version": "v2",
                "effect": "command",
                "reversible": True,
                "inverseRoute": "db/command/restore",
                "inp": {"id": "str"},
                "out": {"action": "const:put"},
                "domains": {"retries": {"min": 0, "max": 5}},
                "errors": ["conflict"],
            }
        },
        "wires": [],
    }
    neutral_out = extract_urirun_contracts(neutral_doc)
    assert neutral_out["db/command/put"]["version"] == "v2"
    assert neutral_out["db/command/put"]["inverse_route"] == "db/command/restore"
    assert neutral_out["db/command/put"]["domains"] == {"retries": {"min": 0, "max": 5}}

    bindings_doc = {
        "kvm://desk-1/mouse/move": {
            "kind": "command",
            "meta": {
                "contract": {
                    "version": "v1",
                    "effect": "command",
                    "reversible": False,
                    "domains": {"x": {"range": [0, 1920]}},
                }
            },
        }
    }
    bindings_out = extract_urirun_contracts(bindings_doc)
    assert bindings_out["kvm://desk-1/mouse/move"]["domains"] == {"x": {"range": [0, 1920]}}


def test_urirun_contract_to_grant_spec_for_service_code_and_device() -> None:
    assert normalize_urirun_uri("status/get", scheme="proc", target="willman") == "proc://willman/status/get"
    assert normalize_urirun_uri("kvm://desk-1/click", scheme="proc", target="ignored") == "kvm://desk-1/click"

    query_spec = urirun_contract_to_grant_spec(
        "status/get",
        _FakeContract(effect="query"),
        scheme="proc",
        target="willman",
    )
    assert query_spec["schema"] == URIRUN_BRIDGE_SCHEMA
    assert query_spec["subject_kind"] == "service"
    assert query_spec["allowed_effects"] == ["read"]
    assert query_spec["side_effects"] is False
    assert query_spec["approval"] == "optional"
    assert query_spec["placement_mode"] == "any"

    device_spec = urirun_contract_to_grant_spec(
        "mouse/move",
        _FakeContract(effect="command", reversible=False, domains={"steps": {"min": 1, "max": 1000}}),
        scheme="kvm",
        target="desk-1",
    )
    assert device_spec["subject_kind"] == "device"
    assert device_spec["uri_pattern"] == "kvm://desk-1/mouse/move"
    assert device_spec["allowed_effects"] == ["actuate"]
    assert device_spec["placement_mode"] == "local-only"
    assert device_spec["allow_cloud"] is False
    assert device_spec["approval"] == "required"
    assert device_spec["numeric_limits"] == {"steps": {"min": 1.0, "max": 1000.0}}

    code_spec = urirun_contract_to_grant_spec(
        "verify/run",
        _FakeContract(effect="command", reversible=False),
        scheme="pack",
        target="shs",
    )
    assert code_spec["subject_kind"] == "code_service"
    assert code_spec["allowed_effects"] == ["exec"]
    assert code_spec["require_lease_for_mutating"] is True
    assert code_spec["approval"] == "required"

    rev_svc_spec = urirun_contract_to_grant_spec(
        "ledger/apply",
        _FakeContract(effect="command", reversible=True, inverse_route="ledger/revert"),
        scheme="proc",
        target="billing",
    )
    assert rev_svc_spec["subject_kind"] == "service"
    assert rev_svc_spec["allowed_effects"] == ["write"]
    assert rev_svc_spec["require_approval_for_mutating"] is False
    assert rev_svc_spec["contract"]["inverse_route"] == "ledger/revert"


def test_import_urirun_contracts_into_unified_registry(tmp_path: Path) -> None:
    contracts = {
        "status/get": _FakeContract(effect="query"),
        "window/close": _FakeContract(effect="command", reversible=True, inverse_route="window/restore"),
    }
    with closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        imported = import_urirun_contracts_into_registry(reg, contracts, scheme="proc", target="desktop")
        assert imported == 2

        rows = reg.search(_ctx(), kind="uri", system="urirun")
        assert len(rows) == 2
        by_addr = {r["address"]: r for r in rows}
        assert by_addr["proc://desktop/status/get"]["effects"] == ["pure"]
        assert by_addr["proc://desktop/window/close"]["effects"] == ["mutating"]
        assert by_addr["proc://desktop/window/close"]["metadata"]["grant_spec"]["subject_kind"] == "service"


def test_register_urirun_connector_on_bus_local_cloud_placement_and_permission_gate(tmp_path: Path) -> None:
    contracts = {
        "kvm://desk-1/click": _FakeContract(effect="command", reversible=False),
        "proc://billing/ledger/get": _FakeContract(effect="query"),
    }
    calls: list[dict] = []

    def _handle_click(args: dict, env) -> dict:
        calls.append({"uri": env.uri.raw, "args": args})
        return {"clicked": args.get("x", 0)}

    def _handle_get(args: dict) -> dict:
        return {"balance": 42, "account": args.get("account", "a1")}

    class _StubPermissionEngine:
        def evaluate_tellmesh_envelope(self, ctx: AccessContext, *, uri: str, context: dict, side_effects: bool, **_: object):
            if side_effects and not context.get("approved"):
                return SimpleNamespace(allowed=False, reason="explicit approval required")
            return SimpleNamespace(allowed=True, reason=f"allowed for {ctx.principal}")

    # Cloud node refuses local-only device connector invocation.
    with closing(UrtLogStore(tmp_path / "cloud")) as cloud_store:
        cloud_bus = UriBus(cloud_store, node_id="cloud-1", site="cloud", register_builtins=False)
        registered = register_urirun_connector_on_bus(
            cloud_bus,
            contracts,
            {"kvm://desk-1/click": _handle_click, "proc://billing/ledger/get": _handle_get},
        )
        assert registered == ["kvm://desk-1/click", "proc://billing/ledger/get"]
        with pytest.raises(UriBusPlacementError):
            cloud_bus.call("kvm://desk-1/click", {"x": 10}, actor="heyasa", roles=("assistant",))
        query_res = cloud_bus.call(
            "proc://billing/ledger/get", {"account": "acct-9"}, actor="heyasa", roles=("assistant",)
        )
        assert query_res["ok"] is True
        assert query_res["result"] == {"balance": 42, "account": "acct-9"}

    # Local node with permission_engine blocks unapproved actuate before running handler and allows approved calls.
    with closing(UrtLogStore(tmp_path / "local")) as local_store:
        local_bus = UriBus(local_store, node_id="desk-1", site="local", register_builtins=False)
        register_urirun_connector_on_bus(
            local_bus,
            contracts,
            {"kvm://desk-1/click": _handle_click},
            permission_engine=_StubPermissionEngine(),
        )
        with pytest.raises(UriBusAuthError):
            local_bus.call("kvm://desk-1/click", {"x": 100}, actor="heyasa", roles=("assistant",))
        assert calls == []

        ok_res = local_bus.call(
            "kvm://desk-1/click",
            {"x": 120, "approved": True},
            actor="heyasa",
            roles=("assistant",),
            idempotency_key="kvm-click-1",
        )
        assert ok_res["ok"] is True
        assert ok_res["result"] == {"clicked": 120}
        assert ok_res["plan_event_id"].startswith("uribus-plan-")
        assert ok_res["log_event_id"].startswith("uribus-log-")
        assert len(calls) == 1


def test_build_capability_grants_from_urirun(monkeypatch: pytest.MonkeyPatch) -> None:
    contracts = {
        "stepper://bench-1/move": _FakeContract(
            effect="command",
            reversible=False,
            domains={"steps": {"min": 1, "max": 500}},
        )
    }
    if importlib.util.find_spec("urtlog.service_permissions") is None:
        fake_mod = SimpleNamespace(
            CapabilityGrant=lambda **kw: SimpleNamespace(**kw),
            parse_uriguard_limits=lambda cfg: tuple(sorted((cfg or {}).items())),
        )
        monkeypatch.setitem(sys.modules, "urtlog.service_permissions", fake_mod)

    grants = build_capability_grants_from_urirun(contracts)
    assert len(grants) == 1
    assert grants[0].subject_kind == "device"
    assert grants[0].uri_pattern == "stepper://bench-1/move"
    assert grants[0].allowed_effects == frozenset({"actuate"})
    assert grants[0].approval == "required"
