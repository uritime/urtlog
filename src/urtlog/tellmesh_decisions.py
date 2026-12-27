"""TellMesh `tellmesh.autonomy-decision/v1` client and fail-closed CapabilityGrant sync for UriBus."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
import threading
import time
from typing import Any, Callable, Iterable, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .approval_receipts import (
    APPROVAL_RECEIPT_TOKEN_PREFIX,
    SUBACTOR_APPLY_GRANT_ALG,
    VALID_RISK_CLASSES,
    ApprovalReceipt,
    ApprovalReceiptRegistry,
    _b64url_decode,
    hash_command_payload,
    is_subactor_apply_grant_token,
)
from .delegation_runtime import grants_from_tellmesh_routes
from .dsl import Custody, OperationUri, UrtEventRecord, UrtTime, parse_utc_us
from .mesh_comm import CommandEnvelope
from .registry import UnifiedRegistry
from .tellmesh_resources import fetch_all_resources, register_resources, resource_tokens
from .service_permissions import (
    MUTATING_EFFECTS,
    VALID_EFFECT_CLASSES,
    CapabilityGrant,
    PermissionDecision,
    PermissionRequest,
    ServicePermissionEngine,
)
from .store import UrtLogStore
from .uribus import UriBus

TELLMESH_DECISION_SCHEMA = "tellmesh.autonomy-decision/v1"
DEFAULT_TELLMESH_ORIGIN = "https://tellmesh.com"
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_SECRET_PAYLOAD_KEYS = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "password",
        "passwd",
        "secret",
        "secret_value",
        "api_key",
        "private_key",
        "credential_value",
    }
)


def infer_risk_class(effect: str, subject_kind: str = "service") -> str:
    """Classify an operation request into ADR-003 risk classes (`read_only|reversible|boundary|governance`)."""
    eff = str(effect or "read").strip().lower()
    kind = str(subject_kind or "service").strip().lower()
    if eff == "read":
        return "read_only"
    if eff in {"deploy", "merge", "actuate", "exec"} or kind in {"device", "code_service"}:
        return "boundary"
    return "reversible"


def _sanitize_payload(value: Any) -> Any:
    """Recursively strip/redact secret-bearing keys so escalation metadata is safe for TellMesh."""
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for raw_key, item in value.items():
            key = str(raw_key)
            if key == "secret_value_visible":
                cleaned[key] = False
                continue
            if key.lower() in _SECRET_PAYLOAD_KEYS:
                cleaned[f"{key}_redacted"] = "[REDACTED]"
                continue
            cleaned[key] = _sanitize_payload(item)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [_sanitize_payload(item) for item in value]
    return value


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


_MAX_TELLMESH_RESPONSE_BYTES = 1_048_576
_MAX_TELLMESH_ERROR_BYTES = 65_536


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def _is_loopback_origin(origin: str) -> bool:
    host = (urlsplit(origin).hostname or "").strip().lower()
    if host == "localhost":
        return True
    try:
        return bool(ipaddress.ip_address(host).is_loopback)
    except ValueError:
        return False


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
        self._opener = (
            build_opener(ProxyHandler({}), _NoRedirect())
            if _is_loopback_origin(self.origin)
            else build_opener(_NoRedirect())
        )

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
            with self._opener.open(req, timeout=self.timeout_seconds) as resp:
                raw_bytes = resp.read(_MAX_TELLMESH_RESPONSE_BYTES + 1)
            if len(raw_bytes) > _MAX_TELLMESH_RESPONSE_BYTES:
                raise TellMeshDecisionError(
                    "TELLMESH_RESPONSE_TOO_LARGE",
                    f"TellMesh response exceeded {_MAX_TELLMESH_RESPONSE_BYTES} bytes",
                    status_http=502,
                )
            data = json.loads(raw_bytes.decode("utf-8"))
        except HTTPError as exc:
            try:
                err_data = json.loads(exc.read(_MAX_TELLMESH_ERROR_BYTES).decode("utf-8", errors="replace"))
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
        risk_class: str | None = None,
        command_payload_sha256: str | None = None,
        source: str = "urtlog",
        repository: str | None = None,
        ticket: str | None = None,
        tenant: str = "default",
        requested_by: str | None = None,
        payload: Mapping[str, Any] | None = None,
        ttl_s: int = 86400,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        safe_payload = _sanitize_payload(dict(payload or {}))
        body: dict[str, Any] = {
            "source": source,
            "uri": uri,
            "subject_kind": subject_kind,
            "effect": effect,
            "risk_tier": risk_tier,
            "summary": summary,
            "tenant": tenant,
            "ttl_s": int(ttl_s),
            "payload": safe_payload,
        }
        if risk_class:
            body["risk_class"] = risk_class
        if command_payload_sha256:
            body["command_payload_sha256"] = command_payload_sha256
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

    def claim_decision(self, request_id: str) -> dict[str, Any]:
        """Claim full signed grant material for an approved TellMesh decision."""
        res = self._request("POST", {"action": "claim"}, {"request_id": str(request_id).strip()})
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
    risk_class: str | None = None,
    store: UrtLogStore | None = None,
    actor: str = "urn:uritime:urtlog:service:permissions",
) -> dict[str, Any] | None:
    """Escalate an approval-required denial to TellMesh with secret-free payload hashing and ADR-003 risk class."""
    if decision.allowed or not decision.requires_approval:
        return None
    eff_risk_class = str(risk_class or infer_risk_class(request.effect, request.subject_kind)).strip()
    if eff_risk_class not in VALID_RISK_CLASSES:
        raise ValueError(f"invalid risk_class: {eff_risk_class!r}")
    safe_payload = _sanitize_payload(dict(request.payload or {}))
    payload_hash = hash_command_payload(safe_payload)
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
        risk_class=eff_risk_class,
        command_payload_sha256=payload_hash,
        source=source,
        repository=repository,
        ticket=ticket,
        tenant=request.tenant,
        requested_by=actor,
        payload=safe_payload,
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
            metadata={
                "request_id": req_id,
                "target_uri": request.uri,
                "idempotency_key": idem_key,
                "risk_class": eff_risk_class,
                "command_payload_sha256": payload_hash,
            },
            custody=Custody(commissioned_by=actor, executed_by="tellmesh:permissions-hub"),
        )
        store.append(rec)
    return res


def _is_supported_receipt_token(receipt: str) -> bool:
    return (
        receipt.startswith("rcpt_tm_")
        or receipt.startswith(APPROVAL_RECEIPT_TOKEN_PREFIX)
        or receipt.startswith("{")
        or is_subactor_apply_grant_token(receipt)
    )


def _extract_receipt_principal_fallback(receipt: str) -> str:
    try:
        return ApprovalReceipt.parse(receipt).principal
    except ValueError:
        pass
    if is_subactor_apply_grant_token(receipt):
        try:
            payload = json.loads(_b64url_decode(receipt.split(".")[1]).decode("utf-8"))
            return str(payload.get("actor") or "").strip()
        except Exception:
            return ""
    return ""


def _extract_revoked_receipt_id(item: Mapping[str, Any]) -> str | None:
    explicit = str(item.get("receipt_id") or "").strip()
    if explicit:
        return explicit
    raw_receipt = str(item.get("approval_receipt") or "").strip()
    if not raw_receipt:
        return None
    try:
        return ApprovalReceipt.parse(raw_receipt).receipt_id
    except ValueError:
        pass
    if is_subactor_apply_grant_token(raw_receipt):
        try:
            payload = json.loads(_b64url_decode(raw_receipt.split(".")[1]).decode("utf-8"))
            jti = str(payload.get("jti") or "").strip()
            if jti:
                return jti
        except Exception:
            return None
    return raw_receipt


def _allows_ambient_grant(receipt: str, decision: Mapping[str, Any], route: Mapping[str, Any]) -> bool:
    if decision.get("plan_hash") or route.get("plan_hash") or is_subactor_apply_grant_token(receipt):
        return False
    if receipt.startswith("rcpt_tm_"):
        return True
    try:
        return not ApprovalReceipt.parse(receipt).plan_hash
    except ValueError:
        return False


def _first_text(*values: Any, default: str = "") -> str:
    for value in values:
        if value:
            text = str(value).strip()
            if text:
                return text
    return default


def _effective_grant_expiry(item: Mapping[str, Any], route: Mapping[str, Any]) -> float | None:
    exp = _parse_epoch(item.get("grant_expires_at"))
    route_exp = _parse_epoch(route.get("expires_at"))
    candidates = [x for x in (exp, route_exp) if x is not None]
    return min(candidates) if candidates else None


def _parse_valid_route(
    item: Mapping[str, Any],
    receipt: str,
    now: float,
) -> tuple[Mapping[str, Any], str, str] | None:
    route = item.get("route_grant")
    # A reusable route grant cannot enforce a plan digest.
    if not isinstance(route, Mapping) or not _allows_ambient_grant(receipt, item, route):
        return None
    eff_exp = _effective_grant_expiry(item, route)
    if eff_exp is None or eff_exp <= now:
        return None
    uri_pattern = _first_text(route.get("uri_pattern"), route.get("uri"))
    if not uri_pattern:
        return None
    return route, uri_pattern, _first_text(route.get("approval"))


def _parse_approved_candidate(
    item: Any,
    now: float,
) -> tuple[str, str, Mapping[str, Any], str, str] | None:
    if not isinstance(item, Mapping) or _first_text(item.get("status")).lower() != "approved":
        return None
    req_id = _first_text(item.get("request_id"))
    receipt = _first_text(item.get("approval_receipt"))
    if not req_id or not receipt or not _is_supported_receipt_token(receipt):
        return None
    parsed_route = _parse_valid_route(item, receipt, now)
    if parsed_route is None:
        return None
    route, uri_pattern, route_approval = parsed_route
    return req_id, receipt, route, uri_pattern, route_approval


def _resolve_grant_principal(item: Mapping[str, Any], route: Mapping[str, Any], receipt: str) -> str:
    raw_principals = route.get("allowed_principals")
    if isinstance(raw_principals, (list, tuple)) and raw_principals:
        principal = _first_text(raw_principals[0])
        if principal:
            return principal
    return _first_text(item.get("principal"), item.get("requested_by")) or _extract_receipt_principal_fallback(receipt)


def _resolve_grant_effect(item: Mapping[str, Any], route: Mapping[str, Any]) -> str:
    item_effect = _first_text(item.get("effect")).lower()
    if item_effect in VALID_EFFECT_CLASSES:
        return item_effect
    for raw in route.get("allowed_effects") or ():
        eff = _first_text(raw).lower()
        if eff in MUTATING_EFFECTS:
            return eff
    return "mutating"


def _verify_decision_receipt(
    item: Mapping[str, Any],
    route: Mapping[str, Any],
    receipt: str,
    uri_pattern: str,
    *,
    default_tenant: str,
    now_us: int,
    receipt_verifier: ApprovalReceiptRegistry,
    register_receipts: bool,
) -> bool:
    if receipt.startswith("rcpt_tm_"):
        return False
    principal = _resolve_grant_principal(item, route, receipt)
    if not principal:
        return False
    ver = receipt_verifier.verify_for_request(
        receipt,
        principal=principal,
        uri=uri_pattern,
        effect=_resolve_grant_effect(item, route),
        tenant=_first_text(route.get("tenant"), item.get("tenant"), default_tenant, default=default_tenant),
        subject_kind=_first_text(route.get("subject_kind"), item.get("subject_kind")) or None,
        grant_id=_first_text(route.get("grant_id")) or None,
        now_us=now_us,
    )
    if not ver.valid:
        return False
    if register_receipts:
        try:
            receipt_verifier.register_receipt(receipt, actor="tellmesh:permissions-hub", now_us=now_us)
        except PermissionError:
            return False
    return True


def _extract_approved_route(
    item: Any,
    *,
    now: float,
    now_us: int,
    default_tenant: str,
    receipt_verifier: ApprovalReceiptRegistry | None,
    register_receipts: bool,
) -> tuple[str, str, Mapping[str, Any]] | None:
    parsed = _parse_approved_candidate(item, now)
    if parsed is None:
        return None
    req_id, receipt, route, uri_pattern, route_approval = parsed
    if route_approval == "verified_signed_grant" and receipt_verifier is None:
        return None
    if receipt_verifier is not None and not _verify_decision_receipt(
        item,
        route,
        receipt,
        uri_pattern,
        default_tenant=default_tenant,
        now_us=now_us,
        receipt_verifier=receipt_verifier,
        register_receipts=register_receipts,
    ):
        return None
    normalized_route = {**route, "approval": "optional"} if route_approval == "verified_signed_grant" else route
    return req_id, receipt, normalized_route


def grants_from_approved_decisions(
    items: Iterable[Mapping[str, Any]],
    *,
    now_epoch: float | None = None,
    default_tenant: str = "default",
    receipt_verifier: ApprovalReceiptRegistry | None = None,
    register_receipts: bool = False,
) -> tuple[tuple[CapabilityGrant, ...], dict[str, str]]:
    """Convert non-expired route approvals into `(grants, {request_id: receipt})`."""
    now = float(time.time() if now_epoch is None else now_epoch)
    now_us = int(now * 1_000_000)
    routes: list[Mapping[str, Any]] = []
    receipts: dict[str, str] = {}
    for item in items:
        extracted = _extract_approved_route(
            item,
            now=now,
            now_us=now_us,
            default_tenant=default_tenant,
            receipt_verifier=receipt_verifier,
            register_receipts=register_receipts,
        )
        if extracted is None:
            continue
        req_id, receipt, normalized_route = extracted
        routes.append(normalized_route)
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
    receipt_verifier: ApprovalReceiptRegistry | None = None,
    on_revoke: Callable[[str], None] | None = None,
) -> None:
    """Register `proc://tellmesh/decisions/{sync,request}` and `proc://tellmesh/resources/sync` on UriBus."""
    def _resources(args: dict[str, Any], env: CommandEnvelope) -> dict[str, Any]:
        resources, failures = fetch_all_resources(client.origin, resource_tokens(client.token))
        with UnifiedRegistry(bus.store.state_dir) as registry:
            return {**register_resources(registry, resources, ttl_s=int(args.get("ttl_s", 3600))), "failed_tokens": failures}

    bus.register_handler("proc://tellmesh/resources/sync", _resources, allowed_roles=("ops", "admin", "system"),
                         sensitivity="internal", store_result_in_vault=False)
    from .tellmesh_events import register_tellmesh_event_handlers
    from .uribus_attach import register_urirun_framework_discovery_handler

    register_tellmesh_event_handlers(bus, client, allowed_roles=("ops", "admin", "system"))
    register_urirun_framework_discovery_handler(bus, getattr(bus, "registry", None))
    pinned_base = tuple(engine.grants if base_grants is None else base_grants)
    sync_lock = threading.Lock()
    verifier = receipt_verifier if receipt_verifier is not None else getattr(engine, "receipt_verifier", None)

    def _sync(args: dict[str, Any], env: CommandEnvelope) -> dict[str, Any]:
        tenant = str(args.get("tenant") or env.tenant or "default").strip() or "default"
        revoked_ids: list[str] = []
        if verifier is not None:
            revoked_items = client.list_decisions(
                status="revoked", source=args.get("source"), limit=int(args.get("limit", 100))
            )
            for item in revoked_items:
                rid = _extract_revoked_receipt_id(item)
                if not rid:
                    continue
                if not verifier.is_revoked(rid):
                    verifier.revoke(
                        rid,
                        revoked_by=str(item.get("revoked_by") or "tellmesh:permissions-hub"),
                        reason=str(item.get("revoke_reason") or "tellmesh_revoked"),
                    )
                if on_revoke is not None:
                    on_revoke(rid)
                revoked_ids.append(rid)

        items = client.list_decisions(status="approved", source=args.get("source"), limit=int(args.get("limit", 100)))
        hydrated: list[Mapping[str, Any]] = []
        for item in items:
            if (
                isinstance(item, Mapping)
                and not str(item.get("approval_receipt") or "").strip()
                and item.get("grant_available") is True
            ):
                req_id = str(item.get("request_id") or "").strip()
                if req_id and hasattr(client, "claim_decision"):
                    try:
                        claimed = client.claim_decision(req_id)
                    except TellMeshDecisionError:
                        continue
                    if isinstance(claimed, Mapping) and str(claimed.get("approval_receipt") or "").strip():
                        hydrated.append(claimed)
                    continue
            hydrated.append(item)
        dynamic_grants, receipts = grants_from_approved_decisions(
            hydrated,
            default_tenant=tenant,
            receipt_verifier=verifier,
            register_receipts=(verifier is not None),
        )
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
            "revoked_count": len(revoked_ids),
            "revoked_receipts": revoked_ids,
            "strict_receipt_verification": verifier is not None,
            "synced_at": int(time.time()),
        }

    def _request(args: dict[str, Any], env: CommandEnvelope) -> dict[str, Any]:
        uri = str(args.get("uri") or "").strip()
        summary = str(args.get("summary") or "").strip()
        if not uri or not summary:
            raise ValueError("uri and summary are required")
        effect = str(args.get("effect") or "write")
        subject_kind = str(args.get("subject_kind") or "service")
        payload = args.get("payload") if isinstance(args.get("payload"), Mapping) else {}
        safe_payload = _sanitize_payload(dict(payload))
        return client.request_decision(
            uri=uri,
            summary=summary,
            subject_kind=subject_kind,
            effect=effect,
            risk_tier=str(args.get("risk_tier") or "medium"),
            risk_class=args.get("risk_class") or infer_risk_class(effect, subject_kind),
            command_payload_sha256=args.get("command_payload_sha256") or hash_command_payload(safe_payload),
            source=str(args.get("source") or "uribus"),
            repository=args.get("repository"),
            ticket=args.get("ticket"),
            tenant=str(args.get("tenant") or env.tenant or "default"),
            # TellMesh accepts requested_by only when it equals the subject of this service's token, so it is sent
            # only when the caller names it; the UriBus caller stays recorded as the actor of this call's log event.
            requested_by=(str(args.get("requested_by") or "").strip() or None),
            payload=safe_payload,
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
    "infer_risk_class",
    "register_tellmesh_decision_handlers",
    "validate_tellmesh_origin",
]
