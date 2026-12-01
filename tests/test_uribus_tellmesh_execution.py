"""Tests for TellMesh-granted mutating UriBus execution, domain DSL binding, and /v1/resource-access/catalog."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import threading
import urllib.request

import pytest

from urtlog import (
    AccessContext,
    CapabilityGrant,
    PolyglotUriCatalog,
    RegistryEntry,
    ServicePermissionEngine,
    UnifiedRegistry,
    UrtLogStore,
    UrtServiceFacade,
    UrnVault,
    build_rest_server,
    infer_subject_kind,
)
from urtlog.approval_receipts import ApprovalReceipt, ApprovalReceiptRegistry, sign_approval_receipt
from urtlog.dsl import format_utc_us


def _ts_offset(seconds: int) -> str:
    return format_utc_us(int((datetime.now(timezone.utc) + timedelta(seconds=seconds)).timestamp() * 1_000_000))


def _signed_receipt(
    *,
    receipt_id: str,
    principal: str,
    uri_pattern: str,
    effects: tuple[str, ...] = ("write",),
    plan_hash: str | None = None,
    secret: str = "placeholder-tellmesh-exec-secret",
) -> ApprovalReceipt:
    unsigned = ApprovalReceipt(
        receipt_id=receipt_id,
        issuer="tellmesh.com",
        principal=principal,
        uri_pattern=uri_pattern,
        effects=effects,
        issued_at=_ts_offset(-30),
        expires_at=_ts_offset(600),
        approved_by="owner:tom",
        tenant="default",
        plan_hash=plan_hash,
        single_use=True,
        jti=f"jti-{receipt_id}",
    )
    return sign_approval_receipt(unsigned, secret)


def test_infer_subject_kind_covers_device_peripherals_and_proc_domains() -> None:
    for uri in (
        "dev://host/sensor/read",
        "lan://192.168.1.9/root/run",
        "audio://192.168.1.5/sink/hdmi",
        "gpu://node/0/info",
        "ipp://printer/status",
        "proc://device/gantry/home",
    ):
        assert infer_subject_kind(uri) == "device"
    assert infer_subject_kind("proc://code/repo/test") == "code_service"
    assert infer_subject_kind("repo://org/app/check") == "service"


def test_tellmesh_granted_mutating_plan_executes_only_approved_uri(tmp_path: Path) -> None:
    secret = "placeholder-tellmesh-exec-secret"
    target_uri = "proc://test/mutating/apply"
    other_uri = "proc://test/mutating/other"
    plan_hash = "a" * 64

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        vault = UrnVault(tmp_path / "vault")
        catalog = PolyglotUriCatalog()
        catalog.register_python(
            target_uri,
            lambda _inputs, _ctx: {"applied": True, "uri": target_uri},
            effects=("write",),
        )
        catalog.register_python(
            other_uri,
            lambda _inputs, _ctx: {"applied": True, "uri": other_uri},
            effects=("write",),
        )
        verifier = ApprovalReceiptRegistry({"tellmesh.com": secret}, store=store)
        grants = (
            CapabilityGrant(
                grant_id="grant-mut",
                subject_kind="service",
                uri_pattern="proc://test/mutating/*",
                allowed_effects=frozenset({"write"}),
                allowed_roles=frozenset({"ops"}),
                require_approval_for_mutating=True,
            ),
        )
        engine = ServicePermissionEngine(grants, store=store, receipt_verifier=verifier)
        facade = UrtServiceFacade(store, vault, reg, catalog, permission_engine=engine, receipt_verifier=verifier)
        ctx = AccessContext(principal="agent:heyasa", roles=frozenset({"ops", "assistant"}), groups=frozenset({"ops"}))

        p1 = facade.task_plan(
            ctx,
            {"dsl": f"PLAN URT(at=2025-01-01T00:00:00Z) URI({target_uri}) URN_IN(none) URN_OUT(none) SUMMARY(approved-mutating)"},
        )
        p2 = facade.task_plan(
            ctx,
            {"dsl": f"PLAN URT(at=2025-01-01T00:00:00Z) URI({other_uri}) URN_IN(none) URN_OUT(none) SUMMARY(unapproved-sibling)"},
        )

        # Without receipt -> mutating plans stay blocked
        ungranted = facade.uribus_call(ctx, {"uri": "proc://uribus/task/execute", "arguments": {"now": "2026-12-01T12:00:00Z"}})
        assert ungranted["ok"] is True
        assert ungranted["result"]["executed"] == []
        assert len(ungranted["result"]["failed"]) == 2

        # Plan another target step now and register a TellMesh signed grant bound to plan_hash + target_uri
        p3 = facade.task_plan(
            ctx,
            {"dsl": f"PLAN URT(at=2026-12-01T12:00:01Z) URI({target_uri}) URN_IN(none) URN_OUT(none) SUMMARY(approved-mutating-step-2)"},
        )
        p4 = facade.task_plan(
            ctx,
            {"dsl": f"PLAN URT(at=2026-12-01T12:00:01Z) URI({other_uri}) URN_IN(none) URN_OUT(none) SUMMARY(unapproved-sibling-2)"},
        )
        assert p1["event_id"] != p3["event_id"] and p2["event_id"] != p4["event_id"]

        rcpt = _signed_receipt(
            receipt_id="rcpt-exec-1",
            principal="agent:heyasa",
            uri_pattern="proc://test/mutating/apply",
            effects=("write",),
            plan_hash=plan_hash,
            secret=secret,
        )
        reg_res = facade.uribus_call(
            ctx,
            {"uri": "proc://uribus/delegation/approval/register", "arguments": {"receipt": rcpt.encode_token()}},
        )
        assert reg_res["ok"] is True

        exec_res = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/task/execute",
                "arguments": {
                    "plan_event_id": p3["event_id"],
                    "plan_hash": plan_hash,
                    "uri": target_uri,
                    "principal": "agent:heyasa",
                    "now": "2026-12-01T12:00:05Z",
                },
            },
        )
        assert exec_res["ok"] is True
        executed_ids = [row["plan_id"] for row in exec_res["result"]["executed"]]
        failed_ids = [row["plan_id"] for row in exec_res["result"]["failed"]]
        assert p3["event_id"] in executed_ids
        assert p4["event_id"] not in executed_ids
        assert p4["event_id"] in failed_ids

        # Replaying the single-use grant fails closed
        with pytest.raises(PermissionError, match="approval_receipt_replay"):
            facade.task_execute(
                ctx,
                {
                    "plan_event_id": p3["event_id"],
                    "plan_hash": plan_hash,
                    "uri": target_uri,
                    "principal": "agent:heyasa",
                    "approval_receipt": rcpt.encode_token(),
                },
            )


def test_domain_invoke_rejects_mismatched_dsl_and_rest_exposes_resource_access_catalog(tmp_path: Path) -> None:
    secret = "placeholder-tellmesh-exec-secret"
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        reg.upsert(
            RegistryEntry(
                entry_id="app.heyasa.status",
                kind="uri",
                address="heyasa://app/status",
                owner="heyasa/heyasa",
                system="tellmesh",
                description="Read status",
                effects=("read",),
                metadata={"service_url": "http://127.0.0.1:7080"},
            )
        )
        reg.upsert(
            RegistryEntry(
                entry_id="app.heyasa.write",
                kind="uri",
                address="heyasa://app/config/set",
                owner="heyasa/heyasa",
                system="tellmesh",
                description="Mutate config",
                effects=("write",),
                metadata={"service_url": "http://127.0.0.1:7080"},
            )
        )
        verifier = ApprovalReceiptRegistry({"tellmesh.com": secret}, store=store)
        grants = (
            CapabilityGrant(
                grant_id="grant-app-read",
                subject_kind="service",
                uri_pattern="heyasa://app/*",
                allowed_effects=frozenset({"read", "write"}),
                allowed_roles=frozenset({"ops"}),
                require_approval_for_mutating=True,
            ),
        )
        engine = ServicePermissionEngine(grants, store=store, receipt_verifier=verifier)
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, permission_engine=engine, receipt_verifier=verifier)
        ctx = AccessContext(principal="ops-1", roles=frozenset({"ops", "assistant"}), groups=frozenset({"ops"}))

        comp_ro = facade.compile_task_registry(
            ctx,
            {"task_id": "t-bind-ro", "phase": "plan", "op_prefixes": ["op/heyasa/"], "systems": ["tellmesh"]},
        )
        # Mutating operation without approval receipt fails closed on authorize_task_call
        rcpt_for_compile = _signed_receipt(
            receipt_id="rcpt-comp-1",
            principal="ops-1",
            uri_pattern="heyasa://app/*",
            effects=("read", "write"),
            secret=secret,
        ).encode_token()
        comp_mut = facade.compile_task_registry(
            ctx,
            {"task_id": "t-bind", "phase": "execute", "op_prefixes": ["op/heyasa/"], "systems": ["tellmesh"], "approved": True, "approval_receipt": rcpt_for_compile},
        )
        facade._task_receipts.pop(("t-bind", comp_mut["registry_digest"].lower()), None)
        with pytest.raises(PermissionError, match="approval_receipt_required"):
            facade.authorize_task_call(
                ctx,
                {
                    "task_id": "t-bind",
                    "registry_digest": comp_mut["registry_digest"],
                    "operation_ref": "heyasa://app/config/set",
                },
            )

        read_rcpt = _signed_receipt(
            receipt_id="rcpt-read-1",
            principal="ops-1",
            uri_pattern="heyasa://app/*",
            effects=("read", "write"),
            secret=secret,
        ).encode_token()
        mismatched = facade.uribus_call(
            ctx,
            {
                "uri": "proc://uribus/app/invoke",
                "arguments": {
                    "task_id": "t-bind-ro",
                    "registry_digest": comp_ro["registry_digest"],
                    "operation_ref": "heyasa://app/status",
                    "approval_receipt": read_rcpt,
                    "dsl": "PLAN URT(at=2026-12-01T12:00:00Z) URI(heyasa://app/config/set) URN_IN(none) URN_OUT(none) SUMMARY(confused-deputy)",
                },
            },
        )
        assert mismatched["ok"] is False
        assert "does not match authorized operation_ref" in str(mismatched.get("error", ""))

        # REST GET /v1/resource-access/catalog + proc://uribus/registry/search format=resource-access
        bus_cat = facade.uribus_call(
            ctx,
            {"uri": "proc://uribus/registry/search", "arguments": {"format": "resource-access"}},
        )
        assert bus_cat["ok"] is True
        assert bus_cat["result"]["schema"] == "wellmanifest.resource-access-catalog/v1"

        server = build_rest_server(facade, host="127.0.0.1", port=0)
        thr = threading.Thread(target=server.serve_forever, daemon=True)
        thr.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{server.server_address[1]}/v1/resource-access/catalog", timeout=3.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert data["schema"] == "wellmanifest.resource-access-catalog/v1"
            assert data["boundary"]["acts"] is False
        finally:
            server.shutdown()
            server.server_close()
