"""`proc://tellmesh/resources/sync`: register TellMesh device manifests as URN and URI entries.

A manifest is a declaration published by a device. Devices become `urn:tellmesh:device:<id>`
resources and their operations `proc://device/<id>/<group>/<action>/vN` entries, discoverable
through `proc://uribus/device/discover`. Nothing here grants permission or marks an operation
executable: grants come from TellMesh decisions, candidates still need a POA binding.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import time
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .dsl import format_utc_us
from .registry import RegistryEntry, UnifiedRegistry

SYSTEM = "tellmesh"
MANIFEST_SCHEMA = "tellmesh.resource-manifest/v1"
SYNC_SCHEMA = "tellmesh.resource-sync/v1"
EFFECTS = frozenset({"read", "write", "exec", "actuate", "deploy"})
RISKS = frozenset({"low", "medium", "high", "critical"})
MAX_BYTES = 4_000_000
READ_ENV = "TELLMESH_RESOURCES_TOKEN"
MAX_READERS = 32
_DEVICE_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_SEGMENT = r"[a-z0-9][a-z0-9_-]{0,39}(?:\.[a-z0-9_-]{1,39}){0,5}"


class _NoRedirect(HTTPRedirectHandler):
    """Reject HTTP redirects so bearer tokens are never forwarded across hops."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _is_loopback_host(host: str | None) -> bool:
    """Return True when host resolves cleanly to a loopback address."""
    text = (host or "").strip().lower()
    if text in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return bool(ipaddress.ip_address(text).is_loopback)
    except ValueError:
        return False


def _validate_origin(origin: str) -> str:
    """Validate a TellMesh origin URL (http/https, hostname, no userinfo/query/fragment)."""
    parsed = urlsplit(origin)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Unsupported TellMesh origin URL: {origin!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("TellMesh origin URL must not contain credentials")
    if parsed.query or parsed.fragment or "?" in origin or "#" in origin:
        raise ValueError("TellMesh origin URL must not contain query or fragment components")
    return origin.rstrip("/")


def _default_opener(req: Request, *, timeout: float):
    """Open HTTP(S) request with redirect suppression and loopback proxy isolation."""
    host = urlsplit(req.full_url).hostname
    opener = build_opener(ProxyHandler({}), _NoRedirect()) if _is_loopback_host(host) else build_opener(_NoRedirect())
    return opener.open(req, timeout=timeout)


def fetch_resources(origin: str, token: str, *, timeout: float = 8.0, opener: Any = None) -> list[dict[str, Any]]:
    """Read the manifests this bearer may see; validate origin and isolate default transport."""
    clean_origin = _validate_origin(origin)
    headers = {"Accept": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})}
    req = Request(f"{clean_origin}/login/resources-api.php", headers=headers, method="GET")
    with (opener or _default_opener)(req, timeout=timeout) as resp:
        raw = resp.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("tellmesh resource list exceeds the size limit")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, Mapping) or data.get("ok") is not True or not isinstance(data.get("resources"), list):
        raise ValueError("tellmesh resource list has an unexpected shape")
    return [dict(item) for item in data["resources"] if isinstance(item, Mapping)]


def resource_tokens(fallback: str) -> list[str]:
    """Dedicated read tokens (comma separated, one per device) or the decision token."""
    dedicated = [t.strip() for t in os.environ.get(READ_ENV, "").split(",") if t.strip()]
    return list(dict.fromkeys(dedicated))[:MAX_READERS] or [fallback]


def fetch_all_resources(
    origin: str, tokens: Iterable[str], *, fetch: Any = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Merge manifests of every token; a rejected token is reported by position, never by value."""
    merged: dict[str, dict[str, Any]] = {}
    failures: list[dict[str, Any]] = []
    first_error: Exception | None = None
    tokens = list(tokens)
    for index, token in enumerate(tokens):
        try:
            for item in (fetch or fetch_resources)(origin, token):
                merged[str(item.get("device_id") or "")] = item
        except (OSError, ValueError) as error:
            first_error = first_error or error
            failures.append({"token_index": index, "error": str(error)[:160]})
    if first_error is not None and len(failures) == len(tokens):
        raise first_error
    return list(merged.values()), failures


def _operation_entry(device_id: str, device_urn: str, op: Mapping[str, Any], revision: str, expires: str) -> RegistryEntry | None:
    uri = str(op.get("uri") or "")
    match = re.fullmatch(rf"proc://device/{re.escape(device_id)}/({_SEGMENT})/({_SEGMENT})/v[1-9][0-9]?", uri)
    effect, risk = str(op.get("effect") or ""), str(op.get("risk_tier") or "")
    if not match or effect not in EFFECTS or risk not in RISKS:
        return None
    data_prefix = f"urn:tellmesh:data:{device_id}:"
    urns = [u for u in op.get("urn_in") or () if isinstance(u, str) and u.startswith(data_prefix)][:16]
    grant_uri = str(op.get("grant_uri") or "")
    if not grant_uri.startswith(f"deploy://{device_id}/"):
        grant_uri = ""
    return RegistryEntry(
        entry_id=f"tellmesh:{device_id}:{match[1]}:{match[2]}:{uri.rsplit('/', 1)[1]}", kind="uri", address=uri,
        owner=SYSTEM, system=SYSTEM, description=str(op.get("summary") or f"{match[1]} {match[2]}")[:200],
        effects=(effect,), triggers=(device_id, match[1]), available=False, canonical=False, revision=revision,
        expires_at=expires, linked_urn=device_urn,
        metadata={"group": match[1], "risk_tier": risk, "urn_in": urns, "grant_uri": grant_uri or None},
    )


def register_resources(
    registry: UnifiedRegistry, resources: Iterable[Mapping[str, Any]], *, ttl_s: int = 3600, now_s: float | None = None,
) -> dict[str, Any]:
    """Upsert valid manifests; invalid items and addresses owned by another system are skipped."""
    ttl = max(60, min(86400, int(ttl_s)))
    expires = format_utc_us(int(((time.time() if now_s is None else now_s) + ttl) * 1_000_000))
    devices = operations = skipped = 0

    def owned_elsewhere(address: str) -> bool:
        row = registry.conn.execute("SELECT system FROM registry_entries WHERE address = ?", (address,)).fetchone()
        return row is not None and row["system"] != SYSTEM

    for res in resources:
        device_id = str(res.get("device_id") or "")
        urn = f"urn:tellmesh:device:{device_id}"
        ops = res.get("operations")
        if (res.get("schema") != MANIFEST_SCHEMA or not _DEVICE_RE.fullmatch(device_id) or res.get("urn") != urn
                or not isinstance(ops, list) or owned_elsewhere(urn)):
            skipped += 1
            continue
        revision = str(res.get("revision") or "unpinned")[:64]
        registry.upsert(RegistryEntry(
            entry_id=f"tellmesh:device:{device_id}", kind="urn", address=urn, owner=SYSTEM, system=SYSTEM,
            description=f"TellMesh device {device_id}", effects=("read",), triggers=(device_id,),
            revision=revision, expires_at=expires, metadata={"device_id": device_id},
        ))
        devices += 1
        for op in ops[:64]:
            entry = _operation_entry(device_id, urn, op, revision, expires) if isinstance(op, Mapping) else None
            if entry is None or owned_elsewhere(entry.address):
                skipped += 1
                continue
            registry.upsert(entry)
            operations += 1
    return {"schema": SYNC_SCHEMA, "ok": True, "devices": devices, "operations": operations,
            "skipped": skipped, "expires_at": expires}
