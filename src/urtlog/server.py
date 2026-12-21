"""Built-in loopback REST API and JSON-RPC 2.0 MCP Server (aligned with `wellmanifest/mcp`, zero external deps)."""
from __future__ import annotations

from collections import OrderedDict
from contextlib import closing
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from hashlib import sha256
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import threading
from typing import Any, Callable, TextIO
from urllib.parse import parse_qs, urlsplit

from . import sqlite_lifecycle
from .adapters import PolyglotUriCatalog
from .approval_receipts import ApprovalReceiptRegistry
from .decision import UrtDecisionAdvisor, d1_model
from .delegation import DelegationTask, compile_task_mcp_registry
from .delegation_runtime import (
    ArgumentConstraintError,
    OperationNotFoundError,
    OperationUnavailableError,
    RegistryExpiredError,
    RegistryValidationError,
    TaskRegistryEnforcer,
)
from .dsl import UrtEventRecord, parse_dsl_line, parse_utc_us
from .evaluation import (
    build_operation_evaluation,
    evaluate_circuit_breaker,
    executor_scorecard,
    record_operation_evaluation,
)
from .executor import UrtExecutor
from .registry import _DEFAULT_REGISTRY_JOURNAL_SIZE_LIMIT_BYTES, UnifiedRegistry
from .resource_access import export_resource_access_catalog
from .security import AccessContext, UrnVault
from .service_permissions import ServicePermissionEngine
from .store import (
    _DEFAULT_JOURNAL_SIZE_LIMIT_BYTES,
    UrtLogStore,
    _sqlite_journal_size_limit,
    _wal_checkpoint_interval_seconds,
)
from .tellmesh_decisions import TellMeshDecisionClient, register_tellmesh_decision_handlers
from .table_view import (
    TableFilter,
    compute_column_widths,
    extract_table_row,
    fetch_table_events,
    render_event_table,
    resolve_terminal_width,
)
from .uribus import PayloadTooLargeError, UriBus, UriBusConflictError, UriBusError, UriBusNotFoundError
from .uribus_autonomy_diagnostics import AUTONOMY_DIAGNOSTICS_HANDLERS
from .uribus_autonomy_status import AUTONOMY_STATUS_HANDLERS
from .uribus_device_queue import DEVICE_QUEUE_HANDLERS
from .uribus_fleet_observability import FLEET_OBSERVABILITY_HANDLERS
from .uribus_observability import OBSERVABILITY_URIBUS_HANDLERS
from .uribus_plan_ack import PLAN_ACK_MEDIA_TYPE, plan_ack, require_plan_ack_request, wants_plan_ack
from .uribus_task_bridge import active_caller_context, register_facade_uribus_handlers


_POA_DISCOVERY_URI = "proc://uribus/registry/poa"
_POA_READ_PATHS = ("/v1/poa/registry", "/v1/poa/preview")
_CATALOG_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")


def package_version() -> str:
    """Version of this urtlog build: source-tree ``VERSION``, else installed metadata."""
    version_file = Path(__file__).resolve().parents[2] / "VERSION"
    try:
        text = version_file.read_text(encoding="utf-8").strip()
        if text:
            return text
    except OSError:
        pass
    try:
        from importlib.metadata import PackageNotFoundError, version

        return version("uritime-urtlog")
    except PackageNotFoundError:
        return "0.0.0+unknown"


def register_lockerless_bus_handlers(bus: Any, environ: Any) -> list[str]:
    """Register `proc://lockerless/*` when `LOCKERLESS_TOKEN` (an `lk_svc_` token) is set.

    The handlers come from the `lockerless` package (lockerless/lockerless-py) and are
    generated from the lockerless.com contract, so this server never re-implements the
    vault. Secret-carrying operations register as `secret` + ephemeral, so neither their
    arguments nor their results reach URTLog. Without the token or the package nothing
    is registered and the node starts unchanged.
    """
    if not str(environ.get("LOCKERLESS_TOKEN", "")).strip():
        return []
    try:
        from lockerless.client import Client as LockerlessClient
        from lockerless.uribus import register_lockerless_handlers
    except ImportError:
        print("urtlog: LOCKERLESS_TOKEN is set but the lockerless package is not installed; "
              "proc://lockerless/* stays unregistered", file=sys.stderr)
        return []
    return register_lockerless_handlers(
        bus, LockerlessClient(environ.get("LOCKERLESS_URL") or None, str(environ["LOCKERLESS_TOKEN"]).strip()))


def _now_us() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1_000_000)


class _SingleApprovedUriCatalog:
    """Delegate catalog that unlocks mutating effects only for the single granted URI."""

    def __init__(self, inner: Any, *, approved_uri: str, base_effects: frozenset[str]) -> None:
        self._inner = inner
        self._approved_uri = approved_uri
        self._base_effects = base_effects

    def resolve(self, uri: str, strict: bool = False) -> Any:
        cap = self._inner.resolve(uri, strict=strict)
        if cap is None:
            return None
        if uri == self._approved_uri:
            return cap
        if any(str(eff).strip().lower() not in self._base_effects for eff in getattr(cap, "effects", ())):
            return replace(cap, effects=("__unapproved_mutating__",))
        return cap

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class UrtServiceFacade:
    """Shared fail-closed operation surface used identically by REST API, MCP server, SDK, and CLI."""

    def __init__(
        self,
        store: UrtLogStore,
        vault: UrnVault,
        registry: UnifiedRegistry,
        catalog: PolyglotUriCatalog | None = None,
        *,
        allowed_effects: frozenset[str] = frozenset({"pure", "read"}),
        advisory_effects: frozenset[str] | None = None,
        include_mutating_proposals: bool = False,
        decision_model: str | None = None,
        decision_transport: str = "oqllm",
        decision_url: str | None = None,
        permission_engine: ServicePermissionEngine | None = None,
        receipt_verifier: ApprovalReceiptRegistry | None = None,
    ) -> None:
        self.store = store
        self.vault = vault
        self.registry = registry
        self.catalog = catalog or PolyglotUriCatalog()
        self.allowed_effects = frozenset(allowed_effects)
        self.advisory_effects = self.allowed_effects if advisory_effects is None else advisory_effects
        self.include_mutating_proposals = bool(include_mutating_proposals)
        self.decision_model = decision_model or d1_model()
        self.decision_transport = decision_transport
        self.decision_url = decision_url
        eff_verifier = receipt_verifier or ApprovalReceiptRegistry.from_env(store=self.store)
        if permission_engine is None:
            self.permission_engine = ServicePermissionEngine(
                security_policy=self.store.policy,
                store=self.store,
                receipt_verifier=eff_verifier,
            )
        else:
            self.permission_engine = permission_engine
            if eff_verifier is not None and self.permission_engine.receipt_verifier is None:
                self.permission_engine.receipt_verifier = eff_verifier
        self.receipt_verifier = eff_verifier or self.permission_engine.receipt_verifier
        self._store_lock = threading.RLock()
        self.uribus = UriBus(store, vault=vault, catalog=self.catalog, node_id="urtlog-rest", store_lock=self._store_lock)
        self.uribus.register_handler(
            "proc://uribus/system/ping",
            lambda args, env: {"pong": True, "node": "urtlog-rest", "echo": args},
            concurrent_io=True,
        )
        register_facade_uribus_handlers(self)
        self._task_enforcers: OrderedDict[tuple[str, str], tuple[str, TaskRegistryEnforcer]] = OrderedDict()
        self._task_receipts: dict[tuple[str, str], str] = {}
        self._max_task_enforcers = 64
        if os.environ.get("URTLOG_TELLMESH_DECISIONS", "").strip() == "1" or bool(
            os.environ.get("TELLMESH_DECISION_TOKEN", "").strip()
        ):
            def _evict_on_revoke(_rid: str) -> None:
                with self._store_lock:
                    self._task_enforcers.clear()
                    self._task_receipts.clear()

            register_tellmesh_decision_handlers(
                self.uribus,
                self.permission_engine,
                TellMeshDecisionClient(),
                receipt_verifier=self.receipt_verifier,
                on_revoke=_evict_on_revoke,
            )
        from .oqllm_shares import OqllmShareClient, register_oqllm_share_handlers

        oqllm_shares_client = OqllmShareClient.from_env()
        if oqllm_shares_client is not None:
            # TellMesh grants for llm://generate/* -> oqllm model shares (proc://oqllm/shares/sync).
            register_oqllm_share_handlers(self.uribus, self.permission_engine, oqllm_shares_client)
        # Secrets live in lockerless (proc://lockerless/*); this node keeps no vault copy.
        register_lockerless_bus_handlers(self.uribus, os.environ)
        # External HTTP / D1 handlers acquire _store_lock only around short SQLite ops,
        # never across network/LLM waits.
        self.uribus.mark_concurrent_io(
            "proc://uribus/system/ping",
            "proc://uribus/profile/conformance",
            "proc://uribus/decision/d1",
            "proc://tellmesh/decisions/request",
            "proc://tellmesh/decisions/sync",
            "proc://tellmesh/resources/sync",
            "proc://tellmesh/events/sync",
            *DEVICE_QUEUE_HANDLERS,
            *OBSERVABILITY_URIBUS_HANDLERS,
            *AUTONOMY_STATUS_HANDLERS,
            *AUTONOMY_DIAGNOSTICS_HANDLERS,
            *FLEET_OBSERVABILITY_HANDLERS,
        )

    def uribus_status(self, ctx: AccessContext) -> dict[str, Any]:
        return {**self.uribus.status(), "principal": ctx.principal}

    def uribus_call(
        self,
        ctx: AccessContext,
        params: dict[str, Any],
        *,
        requires_explicit_execution: bool = False,
    ) -> dict[str, Any]:
        uri = str(params.get("uri") or "").strip()
        if not uri:
            raise ValueError("uri is required")
        args = params.get("arguments")
        if args is not None and not isinstance(args, dict):
            raise ValueError("arguments must be an object")
        with active_caller_context(ctx):
            return self.uribus.call(
                uri,
                args or {},
                actor=ctx.principal,
                roles=ctx.roles,
                tenant=params.get("tenant"),
                idempotency_key=params.get("idempotency_key") or params.get("idempotencyKey"),
                sensitivity=params.get("sensitivity"),
                placement_mode=params.get("placement_mode"),
                causation_id=params.get("causation_id"),
                parent_run_id=params.get("parent_run_id"),
                plan_only=bool(params.get("plan_only") or params.get("planOnly", False)),
                requires_explicit_execution=requires_explicit_execution,
            )

    def uribus_recover(self, ctx: AccessContext, params: dict[str, Any]) -> dict[str, Any]:
        return self.uribus.recover_unsettled_plans(
            ctx,
            tenant=params.get("tenant"),
            reexecute=bool(params.get("reexecute", False)),
            limit=int(params.get("limit", 200)),
        )

    def poa_registry(self, ctx: AccessContext, *, limit: int = 64, view: str = "poa") -> dict[str, Any]:
        if view == "apifit":
            return self.registry.export_apifit_catalog(
                ctx, self.catalog, allowed_effects=self.advisory_effects, limit=limit,
            )
        if view != "poa":
            raise ValueError("unknown POA registry view")
        return self.registry.export_poa_registry(
            ctx, catalog=self.catalog, allowed_effects=self.advisory_effects,
            include_mutating_proposals=self.include_mutating_proposals, limit=limit,
        )

    def preview_catalog_operation(
        self, ctx: AccessContext, *, uri: str, operation_id: str, catalog_digest: str, limit: int = 64,
    ) -> dict[str, Any]:
        """Verify one current discovery binding without planning or invoking it."""
        self.uribus.authorize_handler_roles(_POA_DISCOVERY_URI, ctx.roles)
        if not (uri and operation_id and _CATALOG_DIGEST.fullmatch(catalog_digest) and 1 <= limit <= 64):
            raise ValueError("invalid_catalog_preview")
        catalog = self.poa_registry(ctx, limit=limit, view="apifit")
        if not catalog["expiresAt"] or catalog["catalogDigest"] != catalog_digest:
            raise UriBusConflictError("CATALOG_CHANGED", "Refresh the caller's ApiFit catalog")
        operation = next(
            (row for row in catalog["operations"] if row["uri"] == uri and row["id"] == operation_id), None,
        )
        if operation is None:
            raise UriBusNotFoundError("OPERATION_NOT_FOUND", "Operation unavailable in the caller's catalog")
        return {
            "schema": "urtlog.apifit-operation-preview/v1",
            "catalogDigest": catalog["catalogDigest"],
            "revision": catalog["revision"],
            "expiresAt": catalog["expiresAt"],
            "operation": operation,
            "executed": False,
            "executionAllowed": False,
        }

    def compile_task_registry(self, ctx: AccessContext, params: dict[str, Any]) -> dict[str, Any]:
        if "grants" in params or "capability_grants" in params:
            raise ValueError("caller-supplied grants are forbidden; host permission_engine is authoritative")
        task = DelegationTask.from_dict(params)
        if task.approved and not (task.approval_receipt or "").strip():
            raise PermissionError("caller-asserted approved=True without signed approval_receipt is forbidden")
        if self.receipt_verifier is not None and (task.approval_receipt or "").strip():
            rem_s = self.receipt_verifier.remaining_ttl_seconds(task.approval_receipt)
            if rem_s is not None and 0 < rem_s < task.ttl_seconds:
                task = replace(task, ttl_seconds=rem_s)
        surface = compile_task_mcp_registry(
            self.store, self.registry, self.permission_engine, ctx, task
        )
        payload = surface.to_dict()
        ops = surface.mcp_registry.get("operations", ())
        if 1 <= len(ops) <= 128:
            enforcer = TaskRegistryEnforcer(
                payload,
                expected_digest=surface.registry_digest,
                expected_urn=surface.registry_urn,
                store=self.store,
                principal=ctx.principal,
                task_id=surface.task_id,
                repository=task.repository,
            )
            now_us = _now_us()
            expired_keys = [
                key for key, (_, existing) in self._task_enforcers.items()
                if existing.is_expired(now_us=now_us)
            ]
            for key in expired_keys:
                self._task_enforcers.pop(key, None)
                self._task_receipts.pop(key, None)
            cache_key = (surface.task_id, surface.registry_digest.lower())
            self._task_enforcers[cache_key] = (ctx.principal, enforcer)
            bound_receipt = (task.approval_receipt or "").strip()
            if bound_receipt:
                self._task_receipts[cache_key] = bound_receipt
            else:
                self._task_receipts.pop(cache_key, None)
            self._task_enforcers.move_to_end(cache_key)
            while len(self._task_enforcers) > self._max_task_enforcers:
                evicted_key, _ = self._task_enforcers.popitem(last=False)
                self._task_receipts.pop(evicted_key, None)
        return payload

    def authorize_task_call(self, ctx: AccessContext, params: dict[str, Any]) -> dict[str, Any]:
        for forbidden in ("grants", "capability_grants", "registry", "mcp_registry"):
            if forbidden in params:
                raise ValueError(f"caller-supplied {forbidden} is forbidden; server-compiled registry is authoritative")
        task_id = str(params.get("task_id") or "").strip()
        registry_digest = str(params.get("registry_digest") or "").strip().lower()
        operation_ref = str(
            params.get("operation_ref") or params.get("operation_id") or params.get("uri") or ""
        ).strip()
        if not task_id or not registry_digest or not operation_ref:
            raise ValueError("task_id, registry_digest, and operation_ref are required")
        arguments = params.get("arguments")
        if arguments is not None and not isinstance(arguments, dict):
            raise ArgumentConstraintError("arguments must be an object mapping")
        cache_key = (task_id, registry_digest)
        entry = self._task_enforcers.get(cache_key)
        if entry is None:
            raise PermissionError("compiled task registry not found for task_id and registry_digest")
        owner_principal, enforcer = entry
        if owner_principal != ctx.principal:
            raise PermissionError("compiled task registry belongs to a different principal")
        expected_urn = str(params.get("registry_urn") or "").strip().lower()
        if expected_urn and expected_urn != enforcer.registry_urn.lower():
            raise PermissionError("registry_urn does not match compiled task registry")
        auth_result = enforcer.authorize_call(operation_ref, arguments or {})
        bound_receipt = (
            params.get("approval_receipt")
            or params.get("receipt")
            or params.get("grant")
            or self._task_receipts.get(cache_key)
        )
        op_effect = str(auth_result.get("effect") or "").strip().lower()
        requires_receipt = op_effect in {
            "mutating",
            "write",
            "exec",
            "actuate",
            "deploy",
        } or bool(auth_result.get("requires_approval"))
        canonical_uri = str(auth_result.get("uri") or operation_ref)
        consume_flag = bool(params.get("consume", True))
        if self.receipt_verifier is not None and requires_receipt:
            if not bound_receipt:
                raise PermissionError("approval_receipt_required: signed approval receipt is required")
            from .uribus_domain_routes import verify_proc_device_receipt

            res = verify_proc_device_receipt(
                self.receipt_verifier,
                bound_receipt,
                principal=ctx.principal,
                uri=canonical_uri,
                effect=op_effect,
                arguments=arguments or {},
                consume=consume_flag,
            )
            if not res.valid:
                raise PermissionError(f"{res.reason_code}: {res.reason}")
        return auth_result

    def register_approval_receipt(self, ctx: AccessContext, params: dict[str, Any]) -> dict[str, Any]:
        if self.receipt_verifier is None:
            raise PermissionError("approval receipt verifier is not configured")
        raw_receipt = params["receipt"] if "receipt" in params else (
            params["token"] if "token" in params else params
        )
        receipt = self.receipt_verifier.register_receipt(raw_receipt, actor=ctx.principal)
        return {
            "registered": True,
            "receipt": receipt.to_dict(include_signature=True),
            "token": receipt.encode_token(),
        }

    def revoke_approval_receipt(self, ctx: AccessContext, params: dict[str, Any]) -> dict[str, Any]:
        if self.receipt_verifier is None:
            raise PermissionError("approval receipt verifier is not configured")
        receipt_id = str(params.get("receipt_id") or "").strip()
        if not receipt_id:
            raise ValueError("receipt_id is required")
        existing = self.receipt_verifier.get_receipt(receipt_id)
        if not (ctx.roles & frozenset({"admin", "ops", "owner", "system"})) and not (
            existing is not None and existing.principal == ctx.principal
        ):
            raise PermissionError("caller is not authorized to revoke this approval receipt")
        reason = str(params.get("reason") or "revoked").strip() or "revoked"
        record = self.receipt_verifier.revoke(receipt_id, revoked_by=ctx.principal, reason=reason)
        evicted = len(self._task_enforcers)
        self._task_enforcers.clear()
        self._task_receipts.clear()
        return {**record, "evicted_registries": evicted}

    @staticmethod
    def _parse_query_bool(value: Any, *, default: bool = False) -> bool:
        if value is None:
            return default
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return bool(value)
        text = str(value).strip().lower()
        if text in {"1", "true", "yes", "on"}:
            return True
        if text in {"0", "false", "no", "off", ""}:
            return False
        raise ValueError(f"invalid boolean query value: {value!r}")

    def registry_search(self, ctx: AccessContext, params: dict[str, Any]) -> dict[str, Any]:
        fmt = str(params.get("format") or "").strip().lower()
        if fmt in {"resource-access", "resource_access", "wellmanifest.resource-access-catalog/v1"}:
            return export_resource_access_catalog(
                self.registry,
                ctx,
                catalog=self.catalog,
                allowed_effects=self.allowed_effects,
                limit=int(params.get("limit", 256)),
            )
        raw_avail = params["only_available"] if "only_available" in params else params.get("available_only")
        page = self.registry.search_page(
            ctx,
            cursor=params.get("cursor") or None,
            kind=params.get("kind"),
            prefix=params.get("prefix"),
            system=params.get("system"),
            effect=params.get("effect"),
            only_available=self._parse_query_bool(raw_avail),
            only_canonical=self._parse_query_bool(params.get("only_canonical")),
            text=params.get("query") or params.get("text"),
            limit=int(params.get("limit", 32)),
        )
        return {"schema": "wellmanifest.mcp/search-result/v1", "count": page["count"], "items": page["items"],
                "next_cursor": page["next_cursor"]}

    @staticmethod
    def _plan_execution_binding(plan: UrtEventRecord) -> dict[str, str]:
        record = json.dumps(plan.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return {
            "schema": "uritime.urtlog.task-execution-binding/v1",
            "plan_event_id": plan.event_id,
            "uri": plan.uri.raw,
            "principal": plan.owner_principal or plan.actor,
            "tenant": plan.metadata.get("tenant") or "default",
            "record_sha256": sha256(record.encode("utf-8")).hexdigest(),
        }

    def task_plan(self, ctx: AccessContext, params: dict[str, Any]) -> dict[str, Any]:
        dsl = str(params.get("dsl") or "").strip()
        if not dsl.startswith("PLAN "):
            raise ValueError("task_plan requires a 'PLAN ...' DSL statement")
        rec = parse_dsl_line(dsl, source="mcp", actor=ctx.principal, owner_principal=ctx.principal, commissioned_by=ctx.principal)
        if rec.owner_principal != ctx.principal or rec.actor != ctx.principal:
            raise PermissionError("task_plan_principal_mismatch")
        inserted = self.store.append(rec, strict=True)
        persisted = self.store.get_record(rec.event_id)
        projection = self.store.policy.project_record(persisted, ctx) if persisted is not None else None
        can_bind = (
            persisted is not None and (persisted.owner_principal or persisted.actor) == ctx.principal
            and projection is not None and not projection.get("redacted_fields")
        )
        dag = self.store.plan_dag(ctx, repository=rec.repository)
        return {
            "schema": "wellmanifest.mcp/task-plan/v1",
            "inserted": inserted,
            "event_id": rec.event_id,
            "dsl": rec.to_dsl(),
            "dag_ok": dag["ok"],
            "pending_steps": len(dag["steps"]),
            **({"execution_binding": self._plan_execution_binding(persisted)} if can_bind else {}),
        }

    def _find_registered_plan_receipt(self, scope: dict[str, Any]) -> Any:
        verifier = self.receipt_verifier
        if verifier is None:
            return None
        with verifier._lock:
            candidates = list(verifier._receipts.values())
        matches = [
            candidate for candidate in candidates
            if candidate.effective_single_use
            and candidate.command_payload_sha256
            and (candidate.plan_hash or "").lower() == scope["plan_hash"]
            and verifier.verify_for_request(candidate, **scope).valid
        ]
        if len(matches) > 1:
            raise PermissionError("ambiguous_approval_receipt: multiple registered receipts match execution target")
        return matches[0] if matches else None

    def task_execute(
        self, ctx: AccessContext, params: dict[str, Any], *, require_approval: bool = False,
    ) -> dict[str, Any]:
        now_us = parse_utc_us(params["now"]) if params.get("now") else _now_us()
        plan_event_id = str(params.get("plan_event_id") or "").strip()
        plan_hash = str(params.get("plan_hash") or "").strip().lower()
        tenant = str(params.get("tenant") or "default").strip() or "default"
        target_uri = str(params.get("uri") or "").strip()
        requested_principal = str(params.get("principal") or ctx.principal).strip()
        receipt_fields = ("approval_receipt", "receipt", "grant")
        supplied = [params[key] for key in receipt_fields if key in params]
        granted = require_approval or bool(supplied) or "plan_hash" in params
        repository = params.get("repository")
        effective_effects = set(self.allowed_effects)
        effective_catalog: Any = self.catalog
        before_execute = None

        if granted and not plan_event_id:
            raise PermissionError("approval_receipt_plan_required: grant execution requires an exact plan")
        if "plan_event_id" in params and not plan_event_id:
            raise ValueError("invalid plan_event_id")

        with self._store_lock:
            if plan_event_id:
                record = self.store.get_record(plan_event_id)
                projection = self.store.policy.project_record(record, ctx) if record is not None else None
                if (record is None or record.kind != "intent" or record.status != "planned"
                        or projection is None or projection.get("redacted_fields")
                        or (record.metadata.get("tenant") or "default") != tenant):
                    raise PermissionError("task_plan_unavailable")
                if (target_uri and target_uri != record.uri.raw) or (repository is not None and repository != record.repository):
                    raise PermissionError("task_plan_scope_mismatch")
                if record.metadata.get("requires_explicit_execution") is True:
                    raise PermissionError("task_plan_uses_uribus_execution")

            if granted:
                verifier = self.receipt_verifier
                if verifier is None:
                    raise PermissionError("approval_receipt_verifier_unavailable")
                if not re.fullmatch(r"[a-f0-9]{64}", plan_hash):
                    raise PermissionError("approval_receipt_plan_hash_required")
                if len(supplied) > 1 or (supplied and not supplied[0]):
                    raise PermissionError("approval_receipt_ambiguous")
                binding = self._plan_execution_binding(record)
                if ctx.principal != binding["principal"] or requested_principal != ctx.principal:
                    raise PermissionError("approval_receipt_principal_mismatch")
                if any(not ref.digest for ref in record.inputs):
                    raise PermissionError("approval_receipt_immutable_inputs_required")
                scope = {
                    "principal": ctx.principal, "uri": record.uri.raw, "effect": "mutating",
                    "tenant": tenant, "plan_hash": plan_hash, "payload": binding,
                }
                candidate = supplied[0] if supplied else self._find_registered_plan_receipt(scope)
                verified = verifier.verify_for_request(candidate, **scope)
                if not verified.valid or verified.receipt is None:
                    raise PermissionError(f"{verified.reason_code}: {verified.reason}")
                receipt = verified.receipt
                if (not receipt.effective_single_use or not receipt.command_payload_sha256
                        or (receipt.plan_hash or "").lower() != plan_hash):
                    raise PermissionError("approval_receipt_exact_binding_required")

                def consume_approval() -> None:
                    consumed = verifier.verify_and_consume_for_request(receipt, **scope)
                    if not consumed.valid:
                        raise PermissionError(f"{consumed.reason_code}: {consumed.reason}")

                before_execute = consume_approval
                now_us = min(now_us, _now_us())
                for effect in receipt.effects:
                    low = effect.strip().lower()
                    if low:
                        effective_effects.add(low)
                        if low in {"write", "exec", "actuate", "deploy", "mutating"}:
                            effective_effects.add("mutating")
                effective_catalog = _SingleApprovedUriCatalog(
                    self.catalog, approved_uri=record.uri.raw, base_effects=self.allowed_effects,
                )

            prior_status = (
                self.store.settled_plan_statuses([plan_event_id]).get(plan_event_id) if plan_event_id else None
            )
            executor = UrtExecutor(
                self.store, self.vault, effective_catalog, allowed_effects=frozenset(effective_effects),
            )
            result = executor.run_due(
                ctx, now_us=now_us, repository=repository, max_steps=int(params.get("max_steps", 20)),
                plan_event_id=plan_event_id or None, before_execute=before_execute,
            )
            if plan_event_id:
                result["plan_event_id"] = plan_event_id
                settled_status = self.store.settled_plan_statuses([plan_event_id]).get(plan_event_id)
                result["status"] = "already_settled" if prior_status else (settled_status or "pending")
                if settled_status:
                    result["settled_status"] = settled_status
            return result

    def task_status(self, ctx: AccessContext, params: dict[str, Any]) -> dict[str, Any]:
        event_id = params.get("event_id")
        if event_id:
            rec = self.store.get_record(str(event_id))
            if rec is None:
                return {"found": False, "event_id": event_id}
            proj = self.store.policy.project_record(rec, ctx)
            settled = self.store.settled_plan_statuses()
            return {"found": proj is not None, "event": proj, "settled_status": settled.get(str(event_id))}
        dag = self.store.plan_dag(ctx, repository=params.get("repository"))
        return {"dag_ok": dag["ok"], "pending_steps": dag["steps"][:20]}

    def decide_d1(
        self,
        ctx: AccessContext,
        params: dict[str, Any],
        *,
        store_lock: threading.RLock | None = None,
    ) -> dict[str, Any]:
        goal = str(params.get("goal") or "").strip()
        if not goal:
            raise ValueError("goal is required")
        advisor = UrtDecisionAdvisor(
            self.store,
            self.registry,
            catalog=self.catalog,
            allowed_effects=self.advisory_effects,
            include_mutating_proposals=self.include_mutating_proposals,
            model=str(params.get("model") or self.decision_model),
            transport=str(params.get("transport") or self.decision_transport),
            base_url=params.get("base_url") or self.decision_url,
        )
        return advisor.decide_next_operation(
            ctx,
            goal,
            window_seconds=int(params.get("window_seconds", 7200)),
            repository=params.get("repository"),
            op_prefix=params.get("op_prefix"),
            timeout_seconds=float(params.get("timeout_seconds", 30.0)),
            store_lock=store_lock if store_lock is not None else self._store_lock,
        )

    def eval_record(self, ctx: AccessContext, params: dict[str, Any]) -> dict[str, Any]:
        subject_event_id = str(params.get("subject_event_id") or "").strip()
        target_urn = str(params.get("target_urn") or "").strip()
        outcome = str(params.get("outcome") or "").strip()
        executor = str(params.get("executor") or "").strip()
        if not subject_event_id or not target_urn or not outcome or not executor:
            raise ValueError("subject_event_id, target_urn, outcome, and executor are required")
        diag_raw = params.get("diagnosis_accurate")
        if isinstance(diag_raw, bool):
            diagnosis_accurate: bool | None = diag_raw
        elif isinstance(diag_raw, str) and diag_raw.strip().lower() in {"true", "false"}:
            diagnosis_accurate = diag_raw.strip().lower() == "true"
        else:
            diagnosis_accurate = None
        ev = build_operation_evaluation(
            subject_event_id=subject_event_id,
            target_urn=target_urn,
            outcome=outcome,
            executor=executor,
            duration_ms=float(params.get("duration_ms", 0.0)),
            progress_delta=int(params.get("progress_delta", 0)),
            state_clean=bool(params.get("state_clean", True)),
            diagnosis_accurate=diagnosis_accurate,
            reason_code=str(params.get("reason_code") or ""),
            detail=str(params.get("detail") or ""),
            failure_class=params.get("failure_class"),
            repository=params.get("repository"),
        )
        rec = record_operation_evaluation(
            self.store,
            ev,
            owner_principal=ctx.principal,
            actor=ctx.principal,
        )
        return {"recorded": True, "event_id": rec.event_id, "evaluation": ev.to_dict()}

    def eval_circuit_breaker(self, ctx: AccessContext, params: dict[str, Any]) -> dict[str, Any]:
        target_urn = str(params.get("target_urn") or "").strip()
        if not target_urn:
            raise ValueError("target_urn is required")
        return evaluate_circuit_breaker(
            self.store,
            ctx,
            target_urn=target_urn,
            failure_fingerprint=params.get("failure_fingerprint"),
            repository=params.get("repository"),
            window_seconds=int(params.get("window_seconds", 86400)),
            max_zero_progress_repeats=int(params.get("max_repeats", params.get("max_zero_progress_repeats", 2))),
            now_us=_now_us(),
        )

    def eval_scorecard(self, ctx: AccessContext, params: dict[str, Any]) -> dict[str, Any]:
        return executor_scorecard(
            self.store,
            ctx,
            repository=params.get("repository"),
            window_seconds=int(params.get("window_seconds", 86400)),
            now_us=_now_us(),
        )

    def events_query(self, ctx: AccessContext, params: dict[str, Any]) -> dict[str, Any]:
        since_raw = params.get("since")
        until_raw = params.get("until")
        page = self.store.query_page(
            ctx,
            cursor=params.get("cursor") or None,
            kind=params.get("kind"),
            source=params.get("source"),
            repository=params.get("repository") or params.get("repo"),
            op_prefix=params.get("op_prefix"),
            res_prefix=params.get("res_prefix"),
            time_prefix=params.get("time_prefix"),
            call_prefix=params.get("call_prefix"),
            stage=params.get("stage"),
            log_type=params.get("log_type"),
            status=params.get("status"),
            input_urn=params.get("input_urn"),
            output_urn=params.get("output_urn"),
            since_us=parse_utc_us(str(since_raw)) if since_raw else None,
            until_us=parse_utc_us(str(until_raw)) if until_raw else None,
            text_query=params.get("text") or params.get("text_query"),
            limit=int(params.get("limit", 100)),
        )
        return {"count": page["count"], "events": page["items"], "next_cursor": page["next_cursor"]}

    def events_table(self, ctx: AccessContext, params: dict[str, Any]) -> dict[str, Any]:
        since_raw = params.get("since")
        until_raw = params.get("until")
        filters = TableFilter(
            kind=params.get("kind"),
            source=params.get("source"),
            repository=params.get("repository") or params.get("repo"),
            op_prefix=params.get("op_prefix"),
            res_prefix=params.get("res_prefix"),
            time_prefix=params.get("time_prefix"),
            call_prefix=params.get("call_prefix"),
            stage=params.get("stage"),
            log_type=params.get("log_type"),
            status=params.get("status"),
            input_urn=params.get("input_urn"),
            output_urn=params.get("output_urn"),
            since_us=parse_utc_us(str(since_raw)) if since_raw else None,
            until_us=parse_utc_us(str(until_raw)) if until_raw else None,
            text_query=params.get("text") or params.get("text_query"),
        )
        after_raw = params.get("after_seq")
        after_seq = int(after_raw) if after_raw is not None and str(after_raw).strip() != "" else None
        limit = max(1, min(500, int(params.get("limit", 20))))
        width_raw = params.get("width")
        resolved_width = resolve_terminal_width(int(width_raw) if width_raw is not None and str(width_raw).strip() != "" else 120)
        ascii_raw = params.get("ascii", False)
        ascii_mode = ascii_raw if isinstance(ascii_raw, bool) else str(ascii_raw).strip().lower() in {"1", "true", "on", "yes"}

        items, next_seq = fetch_table_events(self.store, ctx, filters=filters, after_seq=after_seq, limit=limit)
        widths = compute_column_widths(resolved_width)
        rows = [extract_table_row(evt, seq=seq, urt_width=widths[1]) for seq, evt in items]
        rendered = render_event_table(items, width=resolved_width, ascii_mode=ascii_mode, use_color=False)
        return {
            "schema": "uritime.urtlog.table/v1",
            "count": len(rows),
            "last_seq": next_seq,
            "width": resolved_width,
            "rows": rows,
            "table": rendered,
        }


class _LoopbackHTTPServer(ThreadingHTTPServer):
    """Bound multithreaded loopback HTTP server with daemon worker threads."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def process_request_thread(self, request, client_address):
        """Reclaim this handler thread's persistent SQLite readers on exit.

        ``sqlite_lifecycle.persistent_reader`` caches one reader per thread and
        keeps a strong reference in its module-level registry. A connection runs
        on its own thread here, so without this cleanup the reader outlives the
        thread and every idempotent UriBus request leaks one or two SQLite
        connections until the process exhausts its file-descriptor limit; the
        server then busy-spins on failed ``accept`` calls.

        A keep-alive connection still reuses its readers: cleanup runs only when
        the connection thread ends.
        """
        try:
            super().process_request_thread(request, client_address)
        finally:
            sqlite_lifecycle.close_persistent_readers()


_KNOWN_POST_PATHS: tuple[str, ...] = (
    "/v1/decide",
    "/v1/uribus/call",
    "/v1/uribus/plans",
    "/v1/events/dsl",
    "/v1/plans/run-due",
    "/v1/evaluation/record",
    "/v1/uribus/recover",
    "/v1/delegation/mcp-registry",
    "/v1/delegation/approvals/register",
    "/v1/delegation/approvals/revoke",
    "/v1/delegation/authorize",
)


def _rest_root_index(
    known_get_paths: frozenset[str],
    *,
    host: str,
    port: int,
    uribus_handlers_count: int,
) -> dict[str, Any]:
    return {
        "schema": "uritime.urtlog.rest-index/v1",
        "service": "uritime-urtlog-rest",
        "status": "ok",
        "read_only": True,
        "grants_authority": False,
        "bind": f"http://{host}:{port}",
        "endpoints": {
            "GET": ["/", "/health", "/v1/uribus/status", *sorted(known_get_paths)],
            "POST": list(_KNOWN_POST_PATHS),
        },
        "uribus": {
            "status_path": "/v1/uribus/status",
            "call_path": "/v1/uribus/call",
            "handlers_count": int(uribus_handlers_count),
        },
    }


def _render_rest_root_html(index_doc: dict[str, Any]) -> bytes:
    esc = lambda v: html.escape(str(v), quote=True)
    get_paths = index_doc["endpoints"]["GET"]
    post_paths = index_doc["endpoints"]["POST"]
    uribus = index_doc["uribus"]

    get_items = "".join(
        f'<li><a href="{esc(path)}"><code>{esc(path)}</code></a></li>'
        if path in ("/", "/health", "/v1/uribus/status")
        else f"<li><code>{esc(path)}</code></li>"
        for path in get_paths
    )
    post_items = "".join(f"<li><code>{esc(path)}</code></li>" for path in post_paths)
    body = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<title>URTLog / UriBus REST API</title>"
        "<style>"
        "body{font:15px/1.5 system-ui,sans-serif;max-width:920px;margin:32px auto;padding:0 16px;"
        "background:#0f172a;color:#e2e8f0}"
        "header,section{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px 20px;margin-bottom:16px}"
        "h1,h2{margin:0 0 10px 0;color:#f8fafc}a{color:#38bdf8;text-decoration:none}"
        "a:hover{text-decoration:underline}code{background:#0f172a;padding:2px 6px;border-radius:4px}"
        ".badge{display:inline-block;padding:2px 8px;border-radius:999px;background:#065f46;color:#d1fae5;font-size:12px}"
        ".note{color:#fcd34d;font-size:13px}ul{margin:8px 0;padding-left:20px}"
        "</style></head><body>"
        "<header>"
        f"<h1>URTLog / UriBus REST API <span class=\"badge\">{esc(index_doc['status'])}</span></h1>"
        f"<p>Bind: <code>{esc(index_doc['bind'])}</code> &middot; "
        f"UriBus handlers: <strong>{esc(uribus['handlers_count'])}</strong></p>"
        "<p class=\"note\">Read-only endpoint index (grants_authority=false). "
        "Quick links: <a href=\"/health\">/health</a> &middot; "
        "<a href=\"/v1/uribus/status\">/v1/uribus/status</a> &middot; "
        "<a href=\"/?format=json\">/?format=json</a></p>"
        "</header>"
        f"<section><h2>GET endpoints</h2><ul>{get_items}</ul></section>"
        f"<section><h2>POST endpoints</h2><ul>{post_items}</ul>"
        "<p>Calls to <code>/v1/uribus/call</code> expect loopback HTTP plus "
        "<code>X-Urtlog-Principal</code>, <code>X-Urtlog-Roles</code>, and "
        "<code>X-Urtlog-Clearance</code> headers.</p></section>"
        "</body></html>"
    )
    return body.encode("utf-8")


_KNOWN_LOCKED_GET_PATHS: frozenset[str] = frozenset(
    {
        *_POA_READ_PATHS,
        "/v1/mcp/registry",
        "/v1/resource-access/catalog",
        "/v1/registry",
        "/v1/events",
        "/v1/events/table",
        "/v1/logic-tree",
        "/v1/brief",
        "/v1/custody",
        "/v1/hil-timeline",
        "/v1/insights",
        "/v1/evaluation/circuit-breaker",
        "/v1/evaluation/scorecard",
    }
)


@dataclass
class _RestServerState:
    """Shared dependencies and locks accessed by _UrtRestHandler requests."""

    facade: UrtServiceFacade
    host: str
    port: int
    fallback_ctx: AccessContext
    req_lock: Any
    replay_conn: sqlite3.Connection | None
    replay_lock: threading.Lock


def _open_replay_conn(db_path: str | Path) -> sqlite3.Connection | None:
    """Open a read-only SQLite connection for fast idempotent UriBus replay checks."""
    try:
        conn = sqlite3.connect(
            f"file:{db_path}?mode=ro", uri=True, timeout=5.0, check_same_thread=False
        )
        conn.row_factory = sqlite3.Row
        return conn
    except sqlite3.Error:
        return None


def _is_plan_only(body: dict[str, Any]) -> bool:
    """Return True when a UriBus call requests dry-run planning without execution."""
    return bool(body.get("plan_only") or body.get("planOnly"))


def _extract_replay_key_and_args(body: dict[str, Any]) -> tuple[str, Any, dict[str, Any]] | None:
    """Return (uri, idempotency_key, args) for replay lookup, or None if missing/invalid."""
    uri = str(body.get("uri") or "").strip()
    args = body.get("arguments", {})
    idem_key = body.get("idempotency_key") or body.get("idempotencyKey")
    resolved_args = {} if args is None else args
    if not uri or not idem_key or not isinstance(resolved_args, dict):
        return None
    return uri, idem_key, resolved_args


def _try_fast_uribus_replay(
    state: _RestServerState, ctx: AccessContext, body: dict[str, Any]
) -> dict[str, Any] | None:
    """Return a cached idempotent UriBus response without acquiring req_lock when available."""
    if state.replay_conn is None or _is_plan_only(body):
        return None
    extracted = _extract_replay_key_and_args(body)
    if extracted is None:
        return None
    uri, idem_key, resolved_args = extracted
    try:
        with state.replay_lock:
            return state.facade.uribus.try_fast_replay(
                uri,
                resolved_args,
                actor=ctx.principal,
                tenant=body.get("tenant"),
                idempotency_key=idem_key,
                conn=state.replay_conn,
                roles=ctx.roles,
            )
    except sqlite3.Error:
        return None


def _preflight_uribus_rbac(
    facade: UrtServiceFacade, ctx: AccessContext, body: dict[str, Any]
) -> None:
    """Validate UriBus handler role permissions before fast replay or dispatch."""
    if _is_plan_only(body):
        return
    uri = str(body.get("uri") or "").strip()
    if uri:
        facade.uribus.authorize_handler_roles(uri, ctx.roles)


def _run_wal_checkpoint_pass(targets: tuple[tuple[str | Path, str, int], ...]) -> None:
    """Execute one passive SQLite WAL checkpoint pass across target databases."""
    for db_path, env_var, default_bytes in targets:
        try:
            with closing(sqlite3.connect(db_path, timeout=5.0)) as cp_conn:
                cp_conn.execute("PRAGMA busy_timeout=1000")
                cp_conn.execute(
                    f"PRAGMA journal_size_limit={_sqlite_journal_size_limit(env_var, default_bytes)}"
                )
                cp_conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
        except sqlite3.Error:
            pass


def _start_wal_checkpoint_thread(
    facade: UrtServiceFacade,
) -> tuple[threading.Event, threading.Thread | None]:
    """Start background WAL checkpointing when configured by wal_checkpoint_interval_seconds."""
    stop_event = threading.Event()
    wal_interval = _wal_checkpoint_interval_seconds()
    if wal_interval <= 0:
        return stop_event, None
    facade.store.inline_wal_checkpoint = False
    facade.registry.inline_wal_checkpoint = False
    targets = (
        (facade.store.db_path, "URTLOG_SQLITE_JOURNAL_SIZE_LIMIT", _DEFAULT_JOURNAL_SIZE_LIMIT_BYTES),
        (
            facade.registry.db_path,
            "URTLOG_REGISTRY_JOURNAL_SIZE_LIMIT",
            _DEFAULT_REGISTRY_JOURNAL_SIZE_LIMIT_BYTES,
        ),
    )

    def _loop() -> None:
        while not stop_event.wait(wal_interval):
            _run_wal_checkpoint_pass(targets)

    thread = threading.Thread(target=_loop, name="urtlog-wal-checkpoint", daemon=True)
    thread.start()
    return stop_event, thread


def _parse_header_set(raw: str | None, fallback: frozenset[str]) -> frozenset[str]:
    """Parse a comma-separated header into a non-empty frozenset or return fallback."""
    if not raw:
        return fallback
    values = frozenset(item.strip() for item in raw.split(",") if item.strip())
    return values or fallback


def _parse_access_context(headers: Any, fallback_ctx: AccessContext) -> AccessContext:
    """Build AccessContext from X-Urtlog-* headers using fallback defaults."""
    principal = (headers.get("X-Urtlog-Principal") or fallback_ctx.principal).strip()
    roles = _parse_header_set(headers.get("X-Urtlog-Roles"), fallback_ctx.roles)
    groups = _parse_header_set(headers.get("X-Urtlog-Groups"), fallback_ctx.groups)
    clearance = (headers.get("X-Urtlog-Clearance") or fallback_ctx.max_sensitivity).strip()
    return AccessContext(principal=principal, roles=roles, groups=groups, max_sensitivity=clearance)


def _wants_html_response(q: dict[str, str], accept_header: str | None) -> bool:
    """Determine whether GET / prefers HTML or JSON based on query format and Accept header."""
    fmt = (q.get("format") or "").strip().lower()
    if fmt == "json":
        return False
    if fmt == "html":
        return True
    accept = (accept_header or "").lower()
    if "text/html" not in accept:
        return False
    if "application/json" not in accept:
        return True
    return accept.find("text/html") < accept.find("application/json")


def _get_poa_registry(facade: UrtServiceFacade, ctx: AccessContext, q: dict[str, str]) -> tuple[int, Any]:
    view = q.get("view", "poa")
    if view == "apifit":
        facade.uribus.authorize_handler_roles(_POA_DISCOVERY_URI, ctx.roles)
    return 200, facade.poa_registry(ctx, limit=int(q.get("limit", 64)), view=view)


def _get_poa_preview(facade: UrtServiceFacade, ctx: AccessContext, q: dict[str, str]) -> tuple[int, Any]:
    if set(q) - {"uri", "operation_id", "catalog_digest", "limit"}:
        raise ValueError("invalid_catalog_preview")
    payload = facade.preview_catalog_operation(
        ctx,
        uri=q.get("uri", ""),
        operation_id=q.get("operation_id", ""),
        catalog_digest=q.get("catalog_digest", ""),
        limit=int(q.get("limit", 64)),
    )
    return 200, payload


def _get_custody(facade: UrtServiceFacade, ctx: AccessContext, q: dict[str, str]) -> tuple[int, Any]:
    if "urn" not in q:
        return 400, {"error": "urn query param required"}
    return 200, facade.store.custody_chain(q["urn"], ctx)


def _get_hil_timeline(facade: UrtServiceFacade, ctx: AccessContext, q: dict[str, str]) -> tuple[int, Any]:
    if "run_id" not in q or not str(q["run_id"]).strip():
        return 400, {"error": "run_id query param required"}
    return 200, facade.store.hil_timeline(str(q["run_id"]).strip(), ctx, limit=int(q.get("limit", 500)))


_LockedGetHandler = Callable[[UrtServiceFacade, AccessContext, dict[str, str]], tuple[int, Any]]

_LOCKED_GET_HANDLERS: dict[str, _LockedGetHandler] = {
    "/v1/poa/registry": _get_poa_registry,
    "/v1/poa/preview": _get_poa_preview,
    "/v1/mcp/registry": lambda f, c, q: (200, f.registry.export_wellmanifest_mcp_registry(c, limit=int(q.get("limit", 64)))),
    "/v1/resource-access/catalog": lambda f, c, q: (
        200,
        export_resource_access_catalog(
            f.registry,
            c,
            catalog=f.catalog,
            uribus=f.uribus,
            allowed_effects=f.allowed_effects,
            limit=int(q.get("limit", 512)),
        ),
    ),
    "/v1/registry": lambda f, c, q: (200, f.registry_search(c, q)),
    "/v1/events": lambda f, c, q: (200, f.events_query(c, q)),
    "/v1/logic-tree": lambda f, c, q: (
        200,
        f.store.logic_tree(
            c,
            call_prefix=q.get("call_prefix"),
            op_prefix=q.get("op_prefix"),
            res_prefix=q.get("res_prefix"),
            time_prefix=q.get("time_prefix"),
            repository=q.get("repository"),
            limit=int(q.get("limit", 200)),
        ),
    ),
    "/v1/brief": lambda f, c, q: (
        200,
        f.store.heyasa_brief(
            c,
            now_us=_now_us(),
            window_seconds=int(q.get("window_seconds", 7200)),
            repository=q.get("repository"),
        ),
    ),
    "/v1/custody": _get_custody,
    "/v1/hil-timeline": _get_hil_timeline,
    "/v1/insights": lambda f, c, q: (200, f.store.access_insights(c, deny_threshold=int(q.get("deny_threshold", 2)))),
    "/v1/evaluation/circuit-breaker": lambda f, c, q: (200, f.eval_circuit_breaker(c, q)),
    "/v1/evaluation/scorecard": lambda f, c, q: (200, f.eval_scorecard(c, q)),
}


def _post_events_dsl(facade: UrtServiceFacade, ctx: AccessContext, body: dict[str, Any]) -> tuple[int, Any]:
    rec = parse_dsl_line(str(body.get("dsl") or ""), actor=ctx.principal, owner_principal=ctx.principal)
    inserted = facade.store.append(rec)
    return 200, {"inserted": inserted, "event_id": rec.event_id, "dsl": rec.to_dsl()}


def _post_with_permission_flag(
    flag_key: str, fn: Callable[[], dict[str, Any]]
) -> tuple[int, dict[str, Any]]:
    try:
        return 200, fn()
    except PermissionError as exc:
        return 403, {flag_key: False, "code": "PermissionError", "error": str(exc)}


def _post_delegation_authorize(
    facade: UrtServiceFacade, ctx: AccessContext, body: dict[str, Any]
) -> tuple[int, dict[str, Any]]:
    try:
        return 200, facade.authorize_task_call(ctx, body)
    except (RegistryExpiredError, OperationUnavailableError, PermissionError) as exc:
        return 403, {"allowed": False, "code": type(exc).__name__, "error": str(exc)}
    except OperationNotFoundError as exc:
        return 404, {"allowed": False, "code": type(exc).__name__, "error": str(exc)}
    except (ArgumentConstraintError, RegistryValidationError, ValueError) as exc:
        return 400, {"allowed": False, "code": type(exc).__name__, "error": str(exc)}


def _post_plans_run_due(
    facade: UrtServiceFacade, ctx: AccessContext, body: dict[str, Any]
) -> tuple[int, Any]:
    try:
        return 200, facade.task_execute(ctx, body)
    except PermissionError as exc:
        return 403, {"error": str(exc)}


_LockedPostHandler = Callable[[UrtServiceFacade, AccessContext, dict[str, Any]], tuple[int, Any]]

_LOCKED_POST_HANDLERS: dict[str, _LockedPostHandler] = {
    "/v1/events/dsl": _post_events_dsl,
    "/v1/plans/run-due": _post_plans_run_due,
    "/v1/evaluation/record": lambda f, c, b: (200, f.eval_record(c, b)),
    "/v1/uribus/recover": lambda f, c, b: (200, f.uribus_recover(c, b)),
    "/v1/delegation/mcp-registry": lambda f, c, b: _post_with_permission_flag(
        "allowed", lambda: f.compile_task_registry(c, b)
    ),
    "/v1/delegation/approvals/register": lambda f, c, b: _post_with_permission_flag(
        "registered", lambda: f.register_approval_receipt(c, b)
    ),
    "/v1/delegation/approvals/revoke": lambda f, c, b: _post_with_permission_flag(
        "revoked", lambda: f.revoke_approval_receipt(c, b)
    ),
    "/v1/delegation/authorize": _post_delegation_authorize,
}


def _dispatch_locked_get(
    path: str, facade: UrtServiceFacade, ctx: AccessContext, q: dict[str, str]
) -> tuple[int, Any]:
    handler = _LOCKED_GET_HANDLERS.get(path)
    if handler is None:
        return 404, {"error": "not_found", "path": path}
    return handler(facade, ctx, q)


def _dispatch_locked_post(
    path: str, facade: UrtServiceFacade, ctx: AccessContext, body: dict[str, Any]
) -> tuple[int, Any]:
    handler = _LOCKED_POST_HANDLERS.get(path)
    if handler is None:
        return 404, {"error": "not_found", "path": path}
    return handler(facade, ctx, body)


class _UrtRestHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving read-only URTLog/POA queries and authorized writes."""

    timeout = 15.0

    def _state(self) -> _RestServerState:
        return self.server.rest_state  # type: ignore[attr-defined]

    def _ctx(self) -> AccessContext:
        return _parse_access_context(self.headers, self._state().fallback_ctx)

    def _send(self, code: int, obj: Any, *, media_type: str = "application/json") -> None:
        body = json.dumps(obj, ensure_ascii=False, sort_keys=True).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", f"{media_type}; charset=utf-8")
            route = self.path.partition("?")[0]
            if route in _POA_READ_PATHS or route in ("/v1/uribus/call", "/v1/uribus/plans"):
                self.send_header("Cache-Control", "no-store")
            if route == "/v1/uribus/call":
                self.send_header("Vary", "Accept")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            return

    def _send_html(self, code: int, body: bytes) -> None:
        try:
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            return

    def _send_events_table_text(self, result: dict[str, Any]) -> None:
        body = (result["table"] + "\n").encode("utf-8")
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("X-Urtlog-Last-Seq", str(result["last_seq"]))
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            return

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length > 2 * 1024 * 1024:
            raise ValueError("request body exceeds 2 MiB")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def _handle_root_get(self, q: dict[str, str], state: _RestServerState) -> None:
        handlers_count = len((state.facade.uribus.status() or {}).get("handlers") or ())
        bound_port = self.server.server_address[1] if hasattr(self.server, "server_address") else state.port
        doc = _rest_root_index(
            _KNOWN_LOCKED_GET_PATHS,
            host=state.host,
            port=bound_port,
            uribus_handlers_count=handlers_count,
        )
        if _wants_html_response(q, self.headers.get("Accept")):
            return self._send_html(200, _render_rest_root_html(doc))
        return self._send(200, doc)

    def _handle_locked_get(
        self, path: str, q: dict[str, str], ctx: AccessContext, state: _RestServerState
    ) -> None:
        with state.req_lock:
            if path == "/v1/events/table":
                result = state.facade.events_table(ctx, q)
                if q.get("format") == "text":
                    return self._send_events_table_text(result)
                return self._send(200, result)
            code, payload = _dispatch_locked_get(path, state.facade, ctx, q)
            return self._send(code, payload)

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        q = {k: v[-1] for k, v in parse_qs(parsed.query).items() if v}
        state = self._state()
        try:
            if parsed.path == "/health":
                return self._send(200, {"status": "ok", "schema": "uritime.urtlog.rest/v1"})
            if parsed.path == "/":
                return self._handle_root_get(q, state)
            ctx = self._ctx()
            if parsed.path == "/v1/uribus/status":
                return self._send(200, state.facade.uribus_status(ctx))
            if parsed.path not in _KNOWN_LOCKED_GET_PATHS:
                return self._send(404, {"error": "not_found", "path": parsed.path})
            return self._handle_locked_get(parsed.path, q, ctx, state)
        except (BrokenPipeError, ConnectionResetError):
            return
        except UriBusError as exc:
            return self._send(exc.status_http, exc.as_dict())
        except Exception as exc:
            return self._send(400, {"error": str(exc)})

    def do_POST(self) -> None:
        parsed = urlsplit(self.path)
        state = self._state()
        try:
            ctx = self._ctx()
            body = self._read_json()
            if parsed.path == "/v1/decide":
                return self._send(200, state.facade.decide_d1(ctx, body, store_lock=state.req_lock))
            accept = ",".join(self.headers.get_all("Accept", []))
            if parsed.path == "/v1/uribus/plans" or (
                parsed.path == "/v1/uribus/call" and wants_plan_ack(accept)
            ):
                uri = require_plan_ack_request(body)
                result = state.facade.uribus_call(ctx, body, requires_explicit_execution=True)
                return self._send(202, plan_ack(result, uri), media_type=PLAN_ACK_MEDIA_TYPE)
            if parsed.path == "/v1/uribus/call":
                _preflight_uribus_rbac(state.facade, ctx, body)
                if (fast := _try_fast_uribus_replay(state, ctx, body)) is not None:
                    return self._send(200, fast)
                return self._send(200, state.facade.uribus_call(ctx, body))
            with state.req_lock:
                code, payload = _dispatch_locked_post(parsed.path, state.facade, ctx, body)
                return self._send(code, payload)
        except (BrokenPipeError, ConnectionResetError):
            return
        except PayloadTooLargeError as exc:
            return self._send(413, {"code": exc.code, "message": str(exc)})
        except UriBusError as exc:
            return self._send(exc.status_http, exc.as_dict())
        except Exception as exc:
            return self._send(400, {"error": str(exc)})

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class _ClosingLoopbackHTTPServer(_LoopbackHTTPServer):
    """Loopback HTTP server that cleanly closes WAL checkpoint thread and replay connection."""

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        *,
        rest_state: _RestServerState,
        stop_wal_checkpoint: threading.Event,
        wal_thread: threading.Thread | None,
    ) -> None:
        self.rest_state = rest_state
        self._stop_wal_checkpoint = stop_wal_checkpoint
        self._wal_thread = wal_thread
        super().__init__(server_address, handler_cls)

    def server_close(self) -> None:
        try:
            self._stop_wal_checkpoint.set()
            if self._wal_thread is not None:
                self._wal_thread.join(timeout=1.0)
            if self.rest_state.replay_conn is not None:
                self.rest_state.replay_conn.close()
        finally:
            super().server_close()


def build_rest_server(
    facade: UrtServiceFacade,
    *,
    host: str = "127.0.0.1",
    port: int = 18799,
    default_ctx: AccessContext | None = None,
) -> ThreadingHTTPServer:
    """Create a loopback-only REST API server exposing URTLog, UnifiedRegistry (`/v1/poa/registry`), and Liquid D1."""
    check_host = "127.0.0.1" if host == "localhost" else host
    if not ipaddress.ip_address(check_host).is_loopback:
        raise ValueError(f"UrtRestServer binds loopback only (refused host={host})")
    fallback_ctx = default_ctx or AccessContext(
        principal="heyasa", roles=frozenset({"assistant"}), groups=frozenset({"ops"})
    )
    req_lock = getattr(facade, "_store_lock", None) or threading.RLock()
    state = _RestServerState(
        facade=facade,
        host=host,
        port=port,
        fallback_ctx=fallback_ctx,
        req_lock=req_lock,
        replay_conn=_open_replay_conn(facade.store.db_path),
        replay_lock=threading.Lock(),
    )
    stop_wal_checkpoint, wal_thread = _start_wal_checkpoint_thread(facade)
    return _ClosingLoopbackHTTPServer(
        (host, port),
        _UrtRestHandler,
        rest_state=state,
        stop_wal_checkpoint=stop_wal_checkpoint,
        wal_thread=wal_thread,
    )


MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "registry_search",
        "description": "Search registered URI processes, URL services, and URN resources via O(log N) prefix families (wellmanifest/mcp).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["uri", "url", "urn"]},
                "prefix": {"type": "string"},
                "system": {"type": "string"},
                "effect": {"type": "string"},
                "query": {"type": "string"},
                "limit": {"type": "integer"},
            },
        },
    },
    {
        "name": "task_plan",
        "description": "Append a governed PLAN DSL statement (URT x URI x URN_IN x URN_OUT) without executing it (wellmanifest/mcp).",
        "inputSchema": {"type": "object", "required": ["dsl"], "properties": {"dsl": {"type": "string"}}},
    },
    {
        "name": "task_execute",
        "description": "Execute due, ACL-authorized, effect-bounded PLAN statements and emit causal LOG records (wellmanifest/mcp).",
        "inputSchema": {"type": "object", "properties": {"now": {"type": "string"}, "repository": {"type": "string"}, "max_steps": {"type": "integer"}}},
    },
    {
        "name": "task_status",
        "description": "Inspect execution/settlement status of a planned task or active DAG (wellmanifest/mcp).",
        "inputSchema": {"type": "object", "properties": {"event_id": {"type": "string"}, "repository": {"type": "string"}}},
    },
    {
        "name": "urtlog_logic_tree",
        "description": "Render chronological Logic Tree in Time over op_prefix/res_prefix/call_prefix/time_prefix under caller ACLs.",
        "inputSchema": {"type": "object", "properties": {"op_prefix": {"type": "string"}, "call_prefix": {"type": "string"}, "res_prefix": {"type": "string"}, "limit": {"type": "integer"}}},
    },
    {
        "name": "urtlog_brief",
        "description": "Generate compact temporal hotspot, DAG, and access-audit brief for Heyasa.",
        "inputSchema": {"type": "object", "properties": {"repository": {"type": "string"}, "window_seconds": {"type": "integer"}}},
    },
    {
        "name": "urtlog_custody",
        "description": "Trace full SOA/POA/URN chain of custody (commissioned_by, recipients, in-flight logs, allowed/denied readers).",
        "inputSchema": {"type": "object", "required": ["urn"], "properties": {"urn": {"type": "string"}}},
    },
    {
        "name": "urtlog_access_insights",
        "description": "Summarize group ALLOW/DENY audit hotspots and advisory ACL recommendations.",
        "inputSchema": {"type": "object", "properties": {"deny_threshold": {"type": "integer"}}},
    },
    {
        "name": "urtlog_decide_d1",
        "description": "Ask local Liquid AI D1 (d1:2b/d1-ultra) for an advisory operation selection over live URTLog + UnifiedRegistry.",
        "inputSchema": {"type": "object", "required": ["goal"], "properties": {"goal": {"type": "string"}, "repository": {"type": "string"}, "op_prefix": {"type": "string"}}},
    },
    {
        "name": "urtlog_eval_record",
        "description": "Record a closed-loop operation evaluation (`uritime.urtlog.operation-evaluation/v1`) into URTLog.",
        "inputSchema": {
            "type": "object",
            "required": ["subject_event_id", "target_urn", "outcome", "executor"],
            "properties": {
                "subject_event_id": {"type": "string"},
                "target_urn": {"type": "string"},
                "outcome": {"type": "string", "enum": ["succeeded", "failed", "blocked", "canceled"]},
                "executor": {"type": "string"},
                "duration_ms": {"type": "number"},
                "progress_delta": {"type": "integer"},
                "state_clean": {"type": "boolean"},
                "diagnosis_accurate": {"type": ["boolean", "null"]},
                "reason_code": {"type": "string"},
                "detail": {"type": "string"},
                "repository": {"type": "string"},
            },
        },
    },
    {
        "name": "urtlog_eval_breaker",
        "description": "Query the per-target failure circuit-breaker state from URTLog evaluations.",
        "inputSchema": {
            "type": "object",
            "required": ["target_urn"],
            "properties": {
                "target_urn": {"type": "string"},
                "repository": {"type": "string"},
                "max_repeats": {"type": "integer"},
                "window_seconds": {"type": "integer"},
            },
        },
    },
    {
        "name": "urtlog_eval_scorecard",
        "description": "Return ranked executor performance metrics from recent URTLog evaluations.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repository": {"type": "string"},
                "window_seconds": {"type": "integer"},
            },
        },
    },
    {
        "name": "uribus_status",
        "description": "Inspect the unified UriBus status, registered URI handlers, and priority-lane queue stats.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "uribus_call",
        "description": "Invoke or PLAN a process URI over the unified UriBus with idempotency and causal PLAN->LOG persistence.",
        "inputSchema": {
            "type": "object",
            "required": ["uri"],
            "properties": {
                "uri": {"type": "string"},
                "arguments": {"type": "object"},
                "tenant": {"type": "string"},
                "idempotency_key": {"type": "string"},
                "plan_only": {"type": "boolean"},
            },
        },
    },
    {
        "name": "uribus_recover",
        "description": "Inspect or re-execute unsettled UriBus PLAN intents lacking terminal LOG settlements.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tenant": {"type": "string"},
                "reexecute": {"type": "boolean"},
                "limit": {"type": "integer"},
            },
        },
    },
    {
        "name": "urtlog_query",
        "description": "Query URTLog events under caller ACLs via URT/URI/URN prefix families and status filters.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["log", "intent", "template", "trigger", "sensor"]},
                "source": {"type": "string"},
                "repository": {"type": "string"},
                "op_prefix": {"type": "string"},
                "res_prefix": {"type": "string"},
                "time_prefix": {"type": "string"},
                "call_prefix": {"type": "string"},
                "stage": {"type": "string"},
                "status": {"type": "string"},
                "text": {"type": "string"},
                "limit": {"type": "integer"},
            },
        },
    },
    {
        "name": "urtlog_table",
        "description": "Render or incrementally tail the 2-line-per-event URTLog table (Line 1 addresses, Line 2 clamped values).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "after_seq": {"type": "integer"},
                "limit": {"type": "integer"},
                "width": {"type": "integer"},
                "ascii": {"type": "boolean"},
                "kind": {"type": "string", "enum": ["log", "intent", "template", "trigger", "sensor"]},
                "source": {"type": "string"},
                "repository": {"type": "string"},
                "op_prefix": {"type": "string"},
                "status": {"type": "string"},
                "stage": {"type": "string"},
                "text": {"type": "string"},
            },
        },
    },
    {
        "name": "urtlog_compile_task_registry",
        "description": "Compile a short-lived, fail-closed wellmanifest.mcp/registry/v1 from URTLog history, ServicePermissionEngine, backing URLs, and bound URN resources.",
        "inputSchema": {
            "type": "object",
            "required": ["task_id"],
            "properties": {
                "task_id": {"type": "string"},
                "goal": {"type": "string"},
                "phase": {"type": "string", "enum": ["investigate", "plan", "execute", "verify", "review", "deploy"]},
                "repository": {"type": "string"},
                "op_prefixes": {"type": "array", "items": {"type": "string"}},
                "systems": {"type": "array", "items": {"type": "string"}},
                "resources": {"type": "array", "items": {"type": "object"}},
                "placement": {"type": "string", "enum": ["local", "lan", "mesh", "cloud"]},
                "tenant": {"type": "string"},
                "lease_ref": {"type": "string"},
                "approved": {"type": "boolean"},
                "approval_receipt": {"type": "string"},
                "trusted_node": {"type": "boolean"},
                "ttl_seconds": {"type": "integer"},
                "max_operations": {"type": "integer"},
                "emit_plan_intent": {"type": "boolean"},
            },
        },
    },
    {
        "name": "urtlog_authorize_task_call",
        "description": "Validate an operation invocation fail-closed against the server-cached TaskRegistryEnforcer compiled by urtlog_compile_task_registry.",
        "inputSchema": {
            "type": "object",
            "required": ["task_id", "registry_digest", "operation_ref"],
            "properties": {
                "task_id": {"type": "string"},
                "registry_digest": {"type": "string"},
                "registry_urn": {"type": "string"},
                "operation_ref": {"type": "string"},
                "arguments": {"type": "object"},
            },
        },
    },
    {
        "name": "urtlog_register_approval_receipt",
        "description": "Verify and register a signed tellmesh.grant-receipt/v1 human/owner approval receipt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt": {"type": ["object", "string"]},
                "token": {"type": "string"},
            },
        },
    },
    {
        "name": "urtlog_revoke_approval_receipt",
        "description": "Revoke an approval receipt by ID and invalidate cached compiled task registries.",
        "inputSchema": {
            "type": "object",
            "required": ["receipt_id"],
            "properties": {
                "receipt_id": {"type": "string"},
                "reason": {"type": "string"},
            },
        },
    },
]


class UrtMcpServer:
    """Zero-dependency JSON-RPC 2.0 MCP server (stdio) implementing `wellmanifest/mcp` + URTLog tools."""

    def __init__(self, facade: UrtServiceFacade, ctx: AccessContext) -> None:
        self.facade = facade
        self.ctx = ctx

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any]:
        req_id = request.get("id")
        method = str(request.get("method") or "")
        params = request.get("params") if isinstance(request.get("params"), dict) else {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}, "resources": {}},
                    "serverInfo": {"name": "uritime-urtlog", "version": package_version()},
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}
        if method == "resources/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "resources": [
                        {"uri": "urtlog://registry/poa", "name": "POA URI Operation Registry", "mimeType": "application/json"},
                        {"uri": "urtlog://registry/mcp", "name": "wellmanifest/mcp Registry", "mimeType": "application/json"},
                        {"uri": "urtlog://brief/latest", "name": "Heyasa Temporal Brief", "mimeType": "application/json"},
                    ]
                },
            }
        if method == "resources/read":
            uri = str(params.get("uri") or "")
            if uri == "urtlog://registry/poa":
                content = self.facade.poa_registry(self.ctx)
            elif uri == "urtlog://registry/mcp":
                content = self.facade.registry.export_wellmanifest_mcp_registry(self.ctx)
            elif uri == "urtlog://brief/latest":
                content = self.facade.store.heyasa_brief(self.ctx, now_us=_now_us())
            else:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"unknown resource: {uri}"}}
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps(content, ensure_ascii=False)}]},
            }
        if method == "tools/call":
            name = str(params.get("name") or "")
            args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            try:
                if name == "registry_search":
                    data = self.facade.registry_search(self.ctx, args)
                elif name == "task_plan":
                    data = self.facade.task_plan(self.ctx, args)
                elif name == "task_execute":
                    data = self.facade.task_execute(self.ctx, args)
                elif name == "task_status":
                    data = self.facade.task_status(self.ctx, args)
                elif name == "urtlog_logic_tree":
                    data = self.facade.store.logic_tree(
                        self.ctx,
                        op_prefix=args.get("op_prefix"),
                        call_prefix=args.get("call_prefix"),
                        res_prefix=args.get("res_prefix"),
                        limit=int(args.get("limit", 200)),
                    )
                elif name == "urtlog_brief":
                    data = self.facade.store.heyasa_brief(
                        self.ctx,
                        now_us=_now_us(),
                        window_seconds=int(args.get("window_seconds", 7200)),
                        repository=args.get("repository"),
                    )
                elif name == "urtlog_custody":
                    data = self.facade.store.custody_chain(str(args["urn"]), self.ctx)
                elif name == "urtlog_access_insights":
                    data = self.facade.store.access_insights(self.ctx, deny_threshold=int(args.get("deny_threshold", 2)))
                elif name == "urtlog_decide_d1":
                    data = self.facade.decide_d1(self.ctx, args)
                elif name == "urtlog_eval_record":
                    data = self.facade.eval_record(self.ctx, args)
                elif name == "urtlog_eval_breaker":
                    data = self.facade.eval_circuit_breaker(self.ctx, args)
                elif name == "urtlog_eval_scorecard":
                    data = self.facade.eval_scorecard(self.ctx, args)
                elif name == "uribus_status":
                    data = self.facade.uribus_status(self.ctx)
                elif name == "uribus_call":
                    data = self.facade.uribus_call(self.ctx, args)
                elif name == "uribus_recover":
                    data = self.facade.uribus_recover(self.ctx, args)
                elif name == "urtlog_query":
                    data = self.facade.events_query(self.ctx, args)
                elif name == "urtlog_table":
                    data = self.facade.events_table(self.ctx, args)
                elif name == "urtlog_compile_task_registry":
                    data = self.facade.compile_task_registry(self.ctx, args)
                elif name == "urtlog_authorize_task_call":
                    data = self.facade.authorize_task_call(self.ctx, args)
                elif name == "urtlog_register_approval_receipt":
                    data = self.facade.register_approval_receipt(self.ctx, args)
                elif name == "urtlog_revoke_approval_receipt":
                    data = self.facade.revoke_approval_receipt(self.ctx, args)
                else:
                    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"unknown tool: {name}"}}
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}], "structuredContent": data},
                }
            except Exception as exc:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"unsupported method: {method}"}}

    def serve_stdio(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> None:
        inp = stdin or sys.stdin
        out = stdout or sys.stdout
        for line in inp:
            text = line.strip()
            if not text:
                continue
            try:
                req = json.loads(text)
            except json.JSONDecodeError as exc:
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            else:
                resp = self.handle_request(req)
            out.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out.flush()
