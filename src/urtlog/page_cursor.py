"""Opaque, bound keyset cursors for ACL-filtered pagination (BUS-03).

A cursor carries only the keyset position of the last record *returned* to the
caller, so it never reveals the position, time or existence of a record the
caller could not see. It is bound to:

* the scope (which listing it belongs to),
* a digest of the filters and sort order, so it cannot be replayed against
  another query, and
* a digest of the caller's principal, roles, groups and clearance, so it cannot
  be handed to another caller or survive a change of grant.

Any mismatch or malformed token is refused with `CursorError` (a `ValueError`,
mapped to HTTP 400): the caller restarts from the first page.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from typing import Any

from .security_acl import AccessContext

CURSOR_VERSION = 1
MAX_CURSOR_CHARS = 1024


class CursorError(ValueError):
    code = "INVALID_CURSOR"


def _digest(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def caller_digest(ctx: AccessContext) -> str:
    return _digest({
        "principal": ctx.principal, "roles": sorted(ctx.roles), "groups": sorted(ctx.groups),
        "clearance": ctx.max_sensitivity,
    })


def encode_cursor(scope: str, filters: dict[str, Any], ctx: AccessContext, position: list[Any]) -> str:
    body = {"v": CURSOR_VERSION, "s": scope, "f": _digest(filters), "c": caller_digest(ctx), "k": list(position)}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_cursor(token: str, scope: str, filters: dict[str, Any], ctx: AccessContext, *, arity: int) -> list[Any]:
    if not isinstance(token, str) or not token or len(token) > MAX_CURSOR_CHARS:
        raise CursorError("cursor is missing or too long")
    try:
        raw = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
        body = json.loads(raw.decode("utf-8"))
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise CursorError("cursor is malformed") from exc
    if not isinstance(body, dict) or body.get("v") != CURSOR_VERSION or body.get("s") != scope:
        raise CursorError("cursor belongs to another listing or version")
    if body.get("f") != _digest(filters):
        raise CursorError("cursor belongs to another query")
    if body.get("c") != caller_digest(ctx):
        raise CursorError("cursor belongs to another caller or grant")
    position = body.get("k")
    if not isinstance(position, list) or len(position) != arity:
        raise CursorError("cursor position is malformed")
    return position
