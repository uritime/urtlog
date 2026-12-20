"""Direct unit tests for decomposed `compile_task_mcp_registry` helpers."""
from __future__ import annotations

from pathlib import Path
from tests.support import access_context
from urtlog import (
    CapabilityGrant,
    DelegationTask,
    RegistryEntry,
    ServicePermissionEngine,
    UnifiedRegistry,
    UrtLogStore,
    compile_task_mcp_registry,
)
from urtlog.delegation import (
    _check_backing_service_gate,
    _check_resource_and_history_gates,
    _index_backing_services,
    _resolve_entry_sensitivity,
    _select_mcp_operations,
)

_ctx = access_context


def test_index_backing_services_filters_expired_and_unavailable(tmp_path: Path) -> None:
    ctx = _ctx(max_sensitivity="restricted")
    registry = UnifiedRegistry(tmp_path / "reg")
    now_us = 1_700_000_000_000_000
    registry.upsert(
        RegistryEntry(
            entry_id="svc-live",
            kind="url",
            address="https://live.example.invalid/mcp",
            system="tellmesh",
            available=True,
            expires_at="2099-01-01T00:00:00Z",
        )
    )
    registry.upsert(
        RegistryEntry(
            entry_id="svc-expired",
            kind="url",
            address="https://expired.example.invalid/mcp",
            system="tellmesh",
            available=True,
            expires_at="2000-01-01T00:00:00Z",
        )
    )
    registry.upsert(
        RegistryEntry(
            entry_id="svc-down",
            kind="url",
            address="https://down.example.invalid/mcp",
            system="other",
            available=False,
        )
    )

    by_addr, by_sys, active = _index_backing_services(registry, ctx, ts_us=now_us)
    assert by_addr["https://live.example.invalid/mcp"]["active"] is True
    assert by_addr["https://expired.example.invalid/mcp"]["active"] is False
    assert by_addr["https://down.example.invalid/mcp"]["active"] is False
    assert len(by_sys["tellmesh"]) == 2
    assert [s["entry_id"] for s in active] == ["svc-live"]


def test_resolve_entry_sensitivity_never_drops_below_floor() -> None:
    assert _resolve_entry_sensitivity({"sensitivity": "public"}, "secret") == "secret"
    assert _resolve_entry_sensitivity({"sensitivity": "restricted"}, "internal") == "restricted"
    assert _resolve_entry_sensitivity({"sensitivity": "invalid-tag"}, "public") == "internal"


def test_check_backing_service_gate_address_and_system_fallback() -> None:
    by_addr = {
        "https://up.invalid": {"active": True},
        "https://down.invalid": {"active": False},
    }
    by_sys = {
        "sys_up": [{"active": False}, {"active": True}],
        "sys_down": [{"active": False}],
    }
    assert _check_backing_service_gate({"service_url": "https://down.invalid"}, "sys_up", by_addr, by_sys) == "backing_service_unavailable"
    assert _check_backing_service_gate({"backing_url": "https://up.invalid"}, "sys_down", by_addr, by_sys) is None
    assert _check_backing_service_gate({}, "sys_down", by_addr, by_sys) == "backing_service_unavailable"
    assert _check_backing_service_gate({}, "sys_up", by_addr, by_sys) is None


def test_check_resource_and_history_gates_precedence() -> None:
    base_ctx = {
        "device_states": [False],
        "any_non_device_offline": True,
        "any_foreign_lease": True,
        "tripped_breaker_reason": "recent_failures",
    }
    assert _check_resource_and_history_gates("device", False, base_ctx, [{"event_id": "p1"}]) == "device_offline"
    assert _check_resource_and_history_gates("service", False, base_ctx, [{"event_id": "p1"}]) is None
    assert _check_resource_and_history_gates("service", True, base_ctx, [{"event_id": "p1"}]) == "resource_offline"
    no_offline = {**base_ctx, "device_states": [True], "any_non_device_offline": False}
    assert _check_resource_and_history_gates("service", True, no_offline, [{"event_id": "p1"}]) == "foreign_active_lease"
    no_lease = {**no_offline, "any_foreign_lease": False}
    assert _check_resource_and_history_gates("service", True, no_lease, [{"event_id": "p1"}]) == "circuit_breaker_open:recent_failures"
    no_breaker = {**no_lease, "tripped_breaker_reason": None}
    assert _check_resource_and_history_gates("service", True, no_breaker, [{"event_id": "p1"}]) == "conflicting_active_plan"
    assert _check_resource_and_history_gates("service", True, no_breaker, []) is None


def test_select_mcp_operations_sentinel_dedupe_ordering_and_cap() -> None:
    sentinel = _select_mcp_operations([], max_operations=5)
    assert len(sentinel) == 1
    assert sentinel[0]["id"] == "urtlog_no_eligible_operations"
    assert sentinel[0]["available"] is False
    assert sentinel[0]["unavailableReason"] == "no_eligible_operations"

    records = [
        (False, "proc://b", {"id": "op_b", "uri": "proc://b", "available": False}),
        (True, "proc://c", {"id": "dup", "uri": "proc://c", "available": True}),
        (True, "proc://a", {"id": "dup", "uri": "proc://a", "available": True}),
        (True, "proc://a", {"id": "dup_again", "uri": "proc://a", "available": False}),
    ]
    selected = _select_mcp_operations(records, max_operations=2)
    assert [op["uri"] for op in selected] == ["proc://a", "proc://c"]
    assert len({op["id"] for op in selected}) == 2


def test_compile_task_mcp_registry_determinism_parity(tmp_path: Path) -> None:
    ctx = _ctx(max_sensitivity="restricted")
    store = UrtLogStore(tmp_path / "store")
    registry = UnifiedRegistry(tmp_path / "reg")
    registry.upsert(
        RegistryEntry(
            entry_id="read_status",
            kind="uri",
            address="proc://subactor/status/read",
            system="subactor",
            effects=("read_data",),
            available=True,
        )
    )
    engine = ServicePermissionEngine(
        grants=(
            CapabilityGrant(
                grant_id="grant-read",
                subject_kind="service",
                uri_pattern="proc://subactor/status/read",
                allowed_effects=frozenset({"read"}),
                allowed_roles=frozenset(ctx.roles),
            ),
        )
    )
    task = DelegationTask(
        task_id="parity-task",
        goal="Read status deterministically",
        phase="investigate",
        repository="uritime/urtlog",
        record_audit_log=False,
        emit_plan_intent=False,
    )
    b1 = compile_task_mcp_registry(store, registry, engine, ctx, task, now_us=1_700_000_000_000_000)
    b2 = compile_task_mcp_registry(store, registry, engine, ctx, task, now_us=1_700_000_000_000_000)
    assert b1.revision == b2.revision
    assert b1.registry_digest == b2.registry_digest
    assert b1.allowed_count == 1
    assert b1.unavailable_count == 0
