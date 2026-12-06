"""`proc://oqllm/shares/sync`: project TellMesh model grants into oqllm model shares.

TellMesh is the permission provider: an approved route grant for
`llm://generate/<model>` with effect `read` says who may use a model of this node
and with which limits. oqllm is the gateway that enforces it. This module turns the
grants already synced into the `ServicePermissionEngine` (by
`proc://tellmesh/decisions/sync`) into `oqllm.model-shares/v1` shares and applies the
difference through `api.oqllm.com/v1/mesh/?action=shares`. UriBus records each run in
URTLog (PLAN -> LOG), so every change of access is auditable.

Only shares named `tellmesh:<grant_id>` are managed here; shares created by hand stay
untouched. A grant that expires or is revoked in TellMesh disappears from the engine
on the next decision sync, and its share is deleted on the next projection.

Mapping (grant -> share):
- `uri_pattern` `llm://generate/<model>` or `llm://generate/<prefix>*` -> `models`.
- `allowed_principals` / `allowed_groups`: `user:<email>`, `email:<email>` or a bare
  e-mail -> e-mail; `domain:<d>` or `@<d>` -> `@<d>`; `mesh`, `mesh:<t>`, `tenant:<t>`
  -> `mesh`; `public` or `*` -> `*`. Anything else (devices, `org:` groups) is reported
  as unsupported and the grant is skipped: oqllm cannot resolve its members yet.
- `numeric_limits` `rpm`/`rpm_limit`, `daily_tokens_per_user`, `daily_tokens_total`
  (their `max`) -> share limits.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .service_permissions import CapabilityGrant

MANAGED_PREFIX = "tellmesh:"
LLM_URI_PREFIX = "llm://generate/"
_MAX_RESPONSE_BYTES = 1_048_576
_SHARE_LIMIT_FIELDS = frozenset({"rpm_limit", "daily_tokens_per_user", "daily_tokens_total"})


def _limit_field(name: str) -> str | None:
    """Share limit field for a TellMesh numeric limit name (`rpm` is an alias of `rpm_limit`)."""
    field = "rpm_limit" if name == "rpm" else name
    return field if field in _SHARE_LIMIT_FIELDS else None
_COMPARED = ("models", "audience", "rpm_limit", "daily_tokens_per_user", "daily_tokens_total", "active")


class OqllmShareError(RuntimeError):
    """oqllm rejected or could not serve a shares request. Never carries the API key."""

    def __init__(self, message: str, *, status: int | None = None, error: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.error = error


def _audience_entry(raw: str) -> str | None:
    value = raw.strip()
    low = value.lower()
    if low in {"*", "public"}:
        return "*"
    if low == "mesh" or low.startswith(("mesh:", "tenant:")):
        return "mesh"
    if low.startswith("domain:"):
        low = "@" + low.split(":", 1)[1]
    if low.startswith("@"):
        domain = low[1:]
        return low if "." in domain and "@" not in domain and domain.strip(".") == domain else None
    if low.startswith(("user:", "email:")):
        low = low.split(":", 1)[1]
    if low.count("@") == 1 and "." in low.split("@", 1)[1] and ":" not in low:
        return low
    return None


def share_from_grant(grant: CapabilityGrant) -> tuple[dict[str, Any] | None, str | None]:
    """Return `(share, None)` for a projectable grant, or `(None, reason)` when it is skipped."""
    pattern = grant.uri_pattern.strip()
    if not pattern.startswith(LLM_URI_PREFIX):
        return None, "not_an_llm_grant"
    if "read" not in grant.allowed_effects:
        return None, "effect_read_missing"
    model = pattern[len(LLM_URI_PREFIX):]
    if not model or "*" in model[:-1] or "?" in model or "[" in model:
        return None, "unsupported_model_pattern"
    audience: list[str] = []
    for raw in sorted(grant.allowed_principals | grant.allowed_groups):
        entry = _audience_entry(raw)
        if entry is None:
            return None, f"unsupported_audience:{raw.split(':', 1)[0] if ':' in raw else 'value'}"
        if entry not in audience:
            audience.append(entry)
    if not audience:
        return None, "audience_missing"
    share: dict[str, Any] = {
        "name": (MANAGED_PREFIX + grant.grant_id)[:80],
        "models": [model],
        "audience": audience,
        "active": True,
    }
    for key, limit in grant.numeric_limits:
        target = _limit_field(key)
        if target and limit.max_value is not None:
            share[target] = int(limit.max_value)
    return share, None


def desired_shares(grants: Iterable[CapabilityGrant]) -> tuple[dict[str, dict[str, Any]], list[dict[str, str]]]:
    """Shares keyed by name for every projectable LLM grant, plus the skipped LLM grants."""
    desired: dict[str, dict[str, Any]] = {}
    skipped: list[dict[str, str]] = []
    for grant in grants:
        share, reason = share_from_grant(grant)
        if share is not None:
            desired[share["name"]] = share
        elif reason != "not_an_llm_grant":
            skipped.append({"grant_id": grant.grant_id, "reason": str(reason)})
    return desired, skipped


def _differs(current: Mapping[str, Any], wanted: Mapping[str, Any]) -> bool:
    for key in _COMPARED:
        if key not in wanted:
            continue
        have, want = current.get(key), wanted[key]
        if isinstance(want, list):
            if sorted(have or []) != sorted(want):
                return True
        elif have != want:
            return True
    return False


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


class OqllmShareClient:
    """Minimal client for `/v1/mesh/?action=shares` of an oqllm API host (HTTPS off-host)."""

    def __init__(self, origin: str, api_key: str, *, timeout_s: float = 15.0) -> None:
        raw = str(origin or "").strip().rstrip("/")
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower()
        loopback = host in {"127.0.0.1", "localhost", "::1"}
        if parts.scheme not in {"http", "https"} or not host or (parts.scheme == "http" and not loopback):
            raise ValueError("oqllm origin must be an HTTPS URL (HTTP only on loopback)")
        if not str(api_key or "").strip():
            raise ValueError("oqllm API key is required")
        self.origin = raw
        self._key = str(api_key).strip()
        self._timeout = float(timeout_s)
        self._opener = build_opener(_NoRedirect())

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> OqllmShareClient | None:
        """Build from `OQLLM_SHARES_ORIGIN` and `OQLLM_SHARES_API_KEY[_FILE]`; None when not configured."""
        env = os.environ if environ is None else environ
        key = str(env.get("OQLLM_SHARES_API_KEY", "")).strip()
        key_file = str(env.get("OQLLM_SHARES_API_KEY_FILE", "")).strip()
        if not key and key_file:
            with open(key_file, encoding="utf-8") as fh:
                key = fh.read().strip()
        if not key:
            return None
        return cls(str(env.get("OQLLM_SHARES_ORIGIN", "https://api.oqllm.com")), key)

    def _request(self, method: str, query: str, body: Mapping[str, Any] | None = None) -> dict[str, Any]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = Request(
            f"{self.origin}/v1/mesh/?action=shares{query}",
            data=data,
            method=method,
            headers={"Authorization": f"Bearer {self._key}", "Content-Type": "application/json",
                     "Accept": "application/json"},
        )
        try:
            with self._opener.open(req, timeout=self._timeout) as resp:
                raw = resp.read(_MAX_RESPONSE_BYTES + 1)
        except HTTPError as exc:
            payload: dict[str, Any] = {}
            try:
                payload = json.loads(exc.read(65_536) or b"{}")
            except (ValueError, OSError):
                pass
            raise OqllmShareError(
                str(payload.get("message") or f"oqllm returned HTTP {exc.code}"),
                status=exc.code, error=str(payload.get("error") or "") or None,
            ) from None
        except (URLError, OSError) as exc:
            raise OqllmShareError(f"oqllm unreachable: {type(exc).__name__}") from None
        if len(raw) > _MAX_RESPONSE_BYTES:
            raise OqllmShareError("oqllm response too large")
        try:
            parsed = json.loads(raw or b"{}")
        except ValueError:
            raise OqllmShareError("oqllm returned invalid JSON") from None
        if not isinstance(parsed, dict):
            raise OqllmShareError("oqllm returned a non-object response")
        return parsed

    def list(self) -> dict[str, Any]:
        return self._request("GET", "")

    def upsert(self, share: Mapping[str, Any]) -> dict[str, Any]:
        return self._request("POST", "", share)

    def delete(self, share_id: str) -> dict[str, Any]:
        return self._request("DELETE", "&share_id=" + quote(share_id, safe=""))


def sync_oqllm_shares(client: OqllmShareClient, grants: Iterable[CapabilityGrant], *, dry_run: bool = False) -> dict[str, Any]:
    """Make the `tellmesh:` shares on oqllm equal to the projectable grants."""
    desired, skipped = desired_shares(grants)
    listing = client.list()
    if listing.get("node_owner") is not True:
        raise OqllmShareError("the configured oqllm account does not own the inference node", error="not_a_node_owner")
    managed = {s["name"]: s for s in listing.get("shares") or [] if str(s.get("name", "")).startswith(MANAGED_PREFIX)}
    result: dict[str, Any] = {
        "schema": "oqllm.model-shares-sync/v1", "dry_run": bool(dry_run), "origin": client.origin,
        "created": [], "updated": [], "deleted": [], "unchanged": [], "skipped": skipped, "errors": [],
    }
    for name, share in sorted(desired.items()):
        current = managed.get(name)
        if current is not None and not _differs(current, share):
            result["unchanged"].append(name)
            continue
        body = dict(share) if current is None else {**share, "share_id": current["share_id"]}
        try:
            if not dry_run:
                client.upsert(body)
            result["created" if current is None else "updated"].append(name)
        except OqllmShareError as exc:
            result["errors"].append({"name": name, "status": exc.status, "error": exc.error, "message": str(exc)})
    for name, current in sorted(managed.items()):
        if name in desired:
            continue
        try:
            if not dry_run:
                client.delete(str(current["share_id"]))
            result["deleted"].append(name)
        except OqllmShareError as exc:
            result["errors"].append({"name": name, "status": exc.status, "error": exc.error, "message": str(exc)})
    result["ok"] = not result["errors"]
    return result


def register_oqllm_share_handlers(bus: Any, engine: Any, client: OqllmShareClient) -> None:
    """Register `proc://oqllm/shares/sync` (args: `dry_run`) on UriBus for ops, admin and system."""

    def _sync(args: dict[str, Any], _env: Any) -> dict[str, Any]:
        return sync_oqllm_shares(client, tuple(engine.grants), dry_run=bool(args.get("dry_run", False)))

    bus.register_handler("proc://oqllm/shares/sync", _sync, allowed_roles=("ops", "admin", "system"),
                         sensitivity="internal", store_result_in_vault=False, concurrent_io=True)
