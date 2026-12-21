"""Opt-in HTTP representation and normalization of a persisted UriBus plan."""

from __future__ import annotations

import re
from typing import Any

from .uribus import UriBusConflictError, UriBusError


PLAN_ACK_MEDIA_TYPE = "application/vnd.wellmanifest.uribus.plan-ack.v1+json"
PLAN_ACK_SCHEMA = "uritime.uribus.plan-ack/v1"
_LEGACY_MEDIA_TYPE = "application/json"
_QUALITY = re.compile(r"(?:0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?)")
_ROUTE = re.compile(r"proc://uribus/[a-z][a-z0-9/_-]*")
_ACK_FIELDS = {
    "schema",
    "ok",
    "status",
    "uri",
    "tenant",
    "command_id",
    "plan_event_id",
    "node",
    "replayed",
}
_REQUEST_FIELDS = {
    "uri",
    "arguments",
    "tenant",
    "plan_only",
    "planOnly",
    "idempotency_key",
    "idempotencyKey",
    "sensitivity",
    "placement_mode",
    "causation_id",
    "parent_run_id",
}
_IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}")
_TERMINAL_STATUSES = frozenset({"succeeded", "failed", "canceled"})


def wants_plan_ack(accept: str) -> bool:
    """Select the closed plan acknowledgement media type only when explicitly preferred."""
    qualities: dict[str, float] = {}
    for entry in accept.split(","):
        media, *params = entry.strip().split(";")
        media = media.strip().lower()
        if media not in (PLAN_ACK_MEDIA_TYPE, _LEGACY_MEDIA_TYPE):
            continue
        quality = 1.0
        seen_quality = False
        for param in params:
            name, separator, value = param.partition("=")
            if name.strip().lower() != "q":
                if media == PLAN_ACK_MEDIA_TYPE:
                    raise UriBusError(
                        "PLAN_ACK_ACCEPT_INVALID",
                        "unsupported plan acknowledgement media parameter",
                    )
                continue
            if seen_quality or not separator or not _QUALITY.fullmatch(value.strip()):
                if media == PLAN_ACK_MEDIA_TYPE:
                    raise UriBusError(
                        "PLAN_ACK_ACCEPT_INVALID",
                        "invalid plan acknowledgement quality",
                    )
                quality = 0.0
                break
            seen_quality = True
            quality = float(value.strip())
        qualities[media] = max(qualities.get(media, 0.0), quality)
    typed = qualities.get(PLAN_ACK_MEDIA_TYPE, 0.0)
    return typed > 0 and typed >= qualities.get(_LEGACY_MEDIA_TYPE, 0.0)


def require_plan_ack_request(body: dict[str, Any]) -> str:
    """Refuse execution-shaped or incompatible requests before dispatch."""
    if body.keys() - _REQUEST_FIELDS or not isinstance(body.get("arguments"), dict):
        raise UriBusError(
            "PLAN_ACK_REQUEST_INVALID",
            "expected a closed call body with object arguments",
        )
    flags = [body[key] for key in ("plan_only", "planOnly") if key in body]
    if not flags or any(value is not True for value in flags):
        raise UriBusError(
            "PLAN_ACK_REQUIRES_PLAN_ONLY",
            "a plan acknowledgement requires explicit plan_only=true",
        )
    uri = body.get("uri")
    if not isinstance(uri, str) or len(uri) > 320 or not _ROUTE.fullmatch(uri):
        raise UriBusError(
            "PLAN_ACK_URI_UNSUPPORTED",
            "the plan acknowledgement requires a UriBus route",
        )
    tenant = body.get("tenant")
    if "tenant" in body and (not isinstance(tenant, str) or not 1 <= len(tenant) <= 64):
        raise UriBusError(
            "PLAN_ACK_TENANT_INVALID",
            "invalid tenant for plan acknowledgement",
        )
    keys = [body[key] for key in ("idempotency_key", "idempotencyKey") if key in body]
    if (
        any(not isinstance(key, str) or not _IDEMPOTENCY_KEY.fullmatch(key) for key in keys)
        or len(set(keys)) > 1
    ):
        raise UriBusError(
            "PLAN_ACK_IDEMPOTENCY_INVALID",
            "invalid or conflicting idempotency keys",
        )
    return uri


def plan_ack(result: dict[str, Any], uri: str) -> dict[str, Any]:
    """Represent only the persisted plan; a prior terminal receipt is a conflict."""
    if result.get("status") in _TERMINAL_STATUSES and result.get("replayed") is True:
        raise UriBusConflictError(
            "PLAN_ALREADY_SETTLED",
            "the idempotency key already has an execution receipt",
        )
    if (
        set(result) != _ACK_FIELDS
        or result.get("schema") != "uritime.uribus/v1"
        or result.get("ok") is not True
        or result.get("status") != "planned"
        or result.get("uri") != uri
        or type(result.get("replayed")) is not bool
    ):
        raise UriBusError(
            "PLAN_ACK_RESULT_INVALID",
            "the runtime did not return a valid planned result",
            status_http=500,
        )
    for field, regex in (
        ("command_id", r"[a-f0-9]{32}"),
        ("plan_event_id", r"uribus-plan-[a-f0-9]{16}"),
    ):
        if not isinstance(result[field], str) or not re.fullmatch(regex, result[field]):
            raise UriBusError(
                "PLAN_ACK_RESULT_INVALID",
                f"invalid {field} in planned result",
                status_http=500,
            )
    for field in ("node", "tenant"):
        if not isinstance(result[field], str) or not 1 <= len(result[field]) <= 64:
            raise UriBusError(
                "PLAN_ACK_RESULT_INVALID",
                f"invalid {field} in planned result",
                status_http=500,
            )
    return {**result, "schema": PLAN_ACK_SCHEMA, "grants_authority": False}


def normalize_legacy_plan_response(result: dict[str, Any], expected_uri: str) -> dict[str, Any]:
    """Normalize a legacy uritime.uribus/v1 planned response into closed uritime.uribus.plan-ack/v1."""
    return plan_ack(result, expected_uri)
