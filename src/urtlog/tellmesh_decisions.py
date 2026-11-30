"""TellMesh `tellmesh.autonomy-decision/v1` client and fail-closed CapabilityGrant sync for UriBus."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
import threading
import time
from typing import Any, Iterable, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

from .delegation_runtime import grants_from_tellmesh_routes
from .dsl import Custody, OperationUri, UrtEventRecord, UrtTime, parse_utc_us
from .mesh_comm import CommandEnvelope
from .service_permissions import CapabilityGrant, PermissionDecision, PermissionRequest, ServicePermissionEngine
from .store import UrtLogStore
from .uribus import UriBus

TELLMESH_DECISION_SCHEMA = "tellmesh.autonomy-decision/v1"
DEFAULT_TELLMESH_ORIGIN = "https://tellmesh.com"
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class TellMeshDecisionError(RuntimeError):
    """Structured error raised when communicating with TellMesh decisions API."""

    def __init__(self, code: str, message: str, *, status_http: int = 502, retryable: bool = False) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.status_http = int(status_http)
        self.retryable = bool(retryable)


def validate_tellmesh_origin(origin: str) -> str:
    """Validate TellMesh portal origin: require HTTPS off-host, allow HTTP only on loopback."""
    raw = str(origin or "").strip().rstrip("/")
    if not raw:
        raise ValueError("TellMesh origin must be a non-empty URL")
    parsed = urlsplit(raw)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower()
    if scheme not in {"http", "https"} or not host:
        raise ValueError(f"Invalid TellMesh origin: {origin!r}")
    if parsed.port == 0:
        raise ValueError(f"Invalid TellMesh port in origin: {origin!r}")
    is_loopback = host in _LOOPBACK_HOSTS
    if not is_loopback:
        try:
            is_loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loopback = False
    if scheme == "http" and not is_loopback:
        raise ValueError(f"Non-loopback TellMesh origin requires HTTPS: {origin!r}")
    return raw


def _parse_epoch(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str) and value.strip():
        try:
            return parse_utc_us(value.strip()) / 1_000_000.0
        except (ValueError, TypeError):
            return None
    return None


class TellMeshDecisionClient:
    """Zero-dependency HTTP client for `/login/permissions-api.php` (`tellmesh.autonomy-decision/v1`)."""

    def __init__(
        self,
        origin: str | None = None,
        *,
        token: str | None = None,
        timeout_seconds: float = 8.0,
    ) -> None:
        raw_origin = origin or os.environ.get("TELLMESH_ORIGIN") or DEFAULT_TELLMESH_ORIGIN
        self.origin = validate_tellmesh_origin(raw_origin)
        self.endpoint = f"{self.origin}/login/permissions-api.php"
        self.token = (
            token
            if token is not None
            else (os.environ.get("TELLMESH_DECISION_TOKEN") or os.environ.get("HEYASA_MESH_TOKEN") or "").strip()
        )
        self.timeout_seconds = float(timeout_seconds)

    def _request(self, method: str, query: dict[str, Any], body: Mapping[str, Any] | None = None) -> dict[str, Any]:
        qs = urlencode({k: v for k, v in query.items() if v is not None})
        url = f"{self.endpoint}?{qs}" if qs else self.endpoint
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        raw_body = None
        if body is not None:
            raw_body = json.dumps(dict(body), ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = Request(url, data=raw_body, method=method, headers=headers)
        try:
            with urlopen(req, timeout=self.timeout_seconds) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except HTTPError as exc:
            try:
                err_data = json.loads(exc.read().decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                err_data = {}
            code = str(err_data.get("code") or f"HTTP_{exc.code}")
            msg = str(err_data.get("error") or err_data.get("message") or f"HTTP {exc.code}")
            raise TellMeshDecisionError(code, msg, status_http=exc.code, retryable=exc.code >= 500) from None
        except (URLError, TimeoutError, OSError) as exc:
            raise TellMeshDecisionError("TELLMESH_UNREACHABLE", str(exc), status_http=503, retryable=True) from None
        if not isinstance(data, dict):
            raise TellMeshDecisionError("TELLMESH_BAD_RESPONSE", "Expected JSON object from TellMesh", status_http=502)
        return data

    def request_decision(
        self,
        *,
        uri: str,
        summary: str,
        subject_kind: str = "service",
        effect: str = "write",
        risk_tier: str = "medium",
        source: str = "urtlog",
        repository: str | None = None,
        ticket: str | None = None,
        tenant: str = "default",
        requested_by: str | None = None,
        payload: Mapping[str, Any] | None = None,
        ttl_s: int = 86400,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "source": source,
            "uri": uri,
            "subject_kind": subject_kind,
            "effect": effect,
            "risk_tier": risk_tier,
            "summary": summary,
            "tenant": tenant,
            "ttl_s": int(ttl_s),
            "payload": dict(payload or {}),
        }
        if repository:
            body["repository"] = repository
        if ticket:
            body["ticket"] = ticket
        if requested_by:
            body["requested_by"] = requested_by
        if idempotency_key:
            body["idempotency_key"] = idempotency_key
        return self._request("POST", {"action": "request"}, body)

    def list_decisions(
        self,
        *,
        status: str | None = None,
        source: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        res = self._request("GET", {"action": "list", "status": status, "source": source, "limit": int(limit)})
        items = res.get("items")
        return [dict(item) for item in items if isinstance(item, Mapping)] if isinstance(items, list) else []

    def get_decision(self, request_id: str) -> dict[str, Any]:
        res = self._request("GET", {"action": "get", "id": request_id})
        item = res.get("item")
        return dict(item) if isinstance(item, Mapping) else {}


def _deterministic_idempotency_key(
    *,
    source: str,
    uri: str,
    subject_kind: str,
    effect: str,
    tenant: str,
    repository: str | None,
    ticket: str | None,
) -> str:
    raw = "|".join((source, uri, subject_kind, effect, tenant, repository or "", ticket or ""))
    return "idem_urt_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def escalate_permission_denial(
    decision: PermissionDecision,
    request: PermissionRequest,
    client: TellMeshDecisionClient,
    *,
    source: str = "urtlog",
    repository: str | None = None,
    ticket: str | None = None,
    summary: str | None = None,
    risk_tier: str = "medium",
    store: UrtLogStore | None = None,
    actor: str = "urn:uritime:urtlog:service:permissions",
) -> dict[str, Any] | None:
    """Escalate an approval-required denial to TellMesh; ignore hard policy denials."""
    if decision.allowed or not decision.requires_approval:
        return None
    idem_key = _deterministic_idempotency_key(
        source=source,
        uri=request.uri,
        subject_kind=request.subject_kind,
        effect=request.effect,
        tenant=request.tenant,
        repository=repository,
        ticket=ticket,
    )
    text_summary = summary or f"Zgoda na {request.effect} dla {request.uri} ({decision.reason_code})"
    res = client.request_decision(
        uri=request.uri,
        summary=text_summary,
        subject_kind=request.subject_kind,
        effect=request.effect,
        risk_tier=risk_tier,
        source=source,
        repository=repository,
        ticket=ticket,
        tenant=request.tenant,
        requested_by=actor,
        payload=request.payload,
        idempotency_key=idem_key,
    )
    item = res.get("item") if isinstance(res.get("item"), Mapping) else {}
    req_id = str(item.get("request_id") or "")
    if store is not None and req_id:
        now_us = int(datetime.now(timezone.utc).timestamp() * 1_000_000)
        rec = UrtEventRecord(
            event_id=f"tellmesh-req-{hashlib.sha256(req_id.encode('utf-8')).hexdigest()[:16]}",
            kind="log",
            source="tellmesh",
            urt=UrtTime(at_us=now_us),
            uri=OperationUri.parse("proc://tellmesh/decisions/request"),
            status="succeeded",
            stage="completed",
            actor=actor,
            owner_principal=actor,
            repository=repository,
            summary=f"TellMesh decision requested {req_id} for {request.uri}",
            metadata={"request_id": req_id, "target_uri": request.uri, "idempotency_key": idem_key},
            custody=Custody(commissioned_by=actor, executed_by="tellmesh:permissions-hub"),
        )
        store.append(rec)
    return res


def grants_from_approved_decisions(
    items: Iterable[Mapping[str, Any]],
    *,
    now_epoch: float | None = None,
    default_tenant: str = "default",
) -> tuple[tuple[CapabilityGrant, ...], dict[str, str]]:
    """Convert non-expired approved TellMesh decision records into `(grants, {request_id: receipt})`."""
    now = float(time.time() if now_epoch is None else now_epoch)
    routes: list[Mapping[str, Any]] = []
    receipts: dict[str, str] = {}
    for item in items:
        if not isinstance(item, Mapping):
            continue
        if str(item.get("status") or "").strip().lower() != "approved":
            continue
        req_id = str(item.get("request_id") or "").strip()
        receipt = str(item.get("approval_receipt") or "").strip()
        if not req_id or not receipt.startswith("rcpt_tm_"):
            continue
        exp = _parse_epoch(item.get("grant_expires_at"))
        route = item.get("route_grant")
        if not isinstance(route, Mapping):
            continue
        route_exp = _parse_epoch(route.get("expires_at"))
        eff_exp = min(x for x in (exp, route_exp) if x is not None) if (exp is not None or route_exp is not None) else None
        if eff_exp is None or eff_exp <= now:
            continue
        uri_pattern = str(route.get("uri_pattern") or route.get("uri") or "").strip()
        if not uri_pattern:
            continue
        routes.append(route)
        receipts[req_id] = receipt
    grants = grants_from_tellmesh_routes(routes, default_tenant=default_tenant) if routes else ()
    return grants, receipts


def register_tellmesh_decision_handlers(
    bus: UriBus,
    engine: ServicePermissionEngine,
    client: TellMeshDecisionClient,
    *,
    base_grants: Iterable[CapabilityGrant] | None = None,
    allowed_roles: tuple[str, ...] = ("assistant", "ops", "admin", "node", "system"),
) -> None:
    """Register `proc://tellmesh/decisions/sync` and `proc://tellmesh/decisions/request` on UriBus."""
    pinned_base = tuple(engine.grants if base_grants is None else base_grants)
    sync_lock = threading.Lock()

    def _sync(args: dict[str, Any], env: CommandEnvelope) -> dict[str, Any]:
        tenant = str(args.get("tenant") or env.tenant or "default").strip() or "default"
        items = client.list_decisions(status="approved", source=args.get("source"), limit=int(args.get("limit", 100)))
        dynamic_grants, receipts = grants_from_approved_decisions(items, default_tenant=tenant)
        with sync_lock:
            merged: dict[str, CapabilityGrant] = {g.grant_id: g for g in pinned_base}
            for grant in dynamic_grants:
                merged[grant.grant_id] = grant
            engine.grants = tuple(merged.values())
        return {
            "schema": "tellmesh.autonomy-sync/v1",
            "ok": True,
            "portal_url": f"{client.origin}/login/permissions.html",
            "active_grants": len(dynamic_grants),
            "total_grants": len(engine.grants),
            "receipts": receipts,
            "synced_at": int(time.time()),
        }

    def _request(args: dict[str, Any], env: CommandEnvelope) -> dict[str, Any]:
        uri = str(args.get("uri") or "").strip()
        summary = str(args.get("summary") or "").strip()
        if not uri or not summary:
            raise ValueError("uri and summary are required")
        return client.request_decision(
            uri=uri,
            summary=summary,
            subject_kind=str(args.get("subject_kind") or "service"),
            effect=str(args.get("effect") or "write"),
            risk_tier=str(args.get("risk_tier") or "medium"),
            source=str(args.get("source") or "uribus"),
            repository=args.get("repository"),
            ticket=args.get("ticket"),
            tenant=str(args.get("tenant") or env.tenant or "default"),
            requested_by=str(args.get("requested_by") or env.actor),
            payload=args.get("payload") if isinstance(args.get("payload"), Mapping) else {},
            ttl_s=int(args.get("ttl_s", 86400)),
            idempotency_key=args.get("idempotency_key"),
        )

    bus.register_handler("proc://tellmesh/decisions/sync", _sync, allowed_roles=allowed_roles, sensitivity="internal")
    bus.register_handler("proc://tellmesh/decisions/request", _request, allowed_roles=allowed_roles, sensitivity="internal")


__all__ = [
    "DEFAULT_TELLMESH_ORIGIN",
    "TELLMESH_DECISION_SCHEMA",
    "TellMeshDecisionClient",
    "TellMeshDecisionError",
    "escalate_permission_denial",
    "grants_from_approved_decisions",
    "register_tellmesh_decision_handlers",
    "validate_tellmesh_origin",
]
