"""`proc://tellmesh/events/sync`: pull remote TellMesh / `app.heyasa.com` URTLog events into local UriBus.

Bridges remote browser UI errors, OQLLM planner failures, and device-control events
recorded on `tellmesh.com/gw/v1/urtlog` (`uritime.urtlog/event/v2` NDJSON) into the
local `UrtLogStore` on the `nvidia` hub so HeyAsa and OQLLM can diagnose and repair
remote failures with the same self-healing loop used for local faults.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .dsl import Custody, OperationUri, UrtEventRecord, UrtTime
from .store import UrtLogStore

TELLMESH_EVENTS_SYNC_SCHEMA = "tellmesh.events-sync/v1"
READ_ENV = "TELLMESH_URTLOG_TOKEN"
MAX_BYTES = 2_000_000
DEFAULT_LIMIT = 100
MAX_LIMIT = 500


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


def _parse_iso_to_us(raw: Any) -> int:
    if isinstance(raw, str) and raw.strip():
        text = raw.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            return int(datetime.fromisoformat(text).timestamp() * 1_000_000)
        except ValueError:
            pass
    return int(datetime.now(timezone.utc).timestamp() * 1_000_000)


def _priority_lane(level: str, status: str) -> str:
    lvl = level.strip().lower()
    st = status.strip().lower()
    if lvl in {"error", "critical", "fatal"} or st == "failed":
        return "P1"
    if lvl in {"warn", "warning"}:
        return "P2"
    return "P3"


def _safe_operation_uri(raw: Any, event_name: str) -> OperationUri:
    candidate = str(raw or "").strip()
    if candidate:
        try:
            return OperationUri.parse(candidate)
        except Exception:
            pass
    slug = "".join(ch if (ch.isalnum() or ch in "-_/") else "_" for ch in event_name.replace(".", "/")).strip("/")
    return OperationUri.parse(f"proc://tellmesh/events/{slug or 'event'}")


def fetch_tellmesh_urtlog(
    origin: str,
    token: str,
    *,
    since_id: str | None = None,
    limit: int = DEFAULT_LIMIT,
    timeout: float = 8.0,
    opener: Any = None,
) -> list[dict[str, Any]]:
    """Fetch `uritime.urtlog/event/v2` NDJSON records from `{origin}/gw/v1/urtlog`."""
    clean_origin = _validate_origin(origin)
    clamped = max(1, min(int(limit), MAX_LIMIT))
    params: dict[str, str] = {"format": "ndjson", "limit": str(clamped)}
    if since_id and since_id.strip():
        params["since_id"] = since_id.strip()
    url = f"{clean_origin}/gw/v1/urtlog?{urlencode(params)}"
    headers = {"Accept": "application/x-ndjson"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = Request(url, headers=headers, method="GET")
    with (opener or _default_opener)(req, timeout=timeout) as resp:
        raw = resp.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("tellmesh urtlog payload exceeds size limit")
    records: list[dict[str, Any]] = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except ValueError:
            continue
        if isinstance(parsed, Mapping):
            records.append(dict(parsed))
    return records


def ingest_tellmesh_events(
    store: UrtLogStore,
    records: Iterable[Mapping[str, Any]],
    *,
    tenant: str = "default",
    source_prefix: str = "tellmesh",
) -> dict[str, Any]:
    """Idempotently append remote TellMesh `uritime.urtlog/event/v2` records into `UrtLogStore`."""
    ingested = 0
    duplicates = 0
    errors_seen = 0
    last_remote_id: str | None = None
    ingested_ids: list[str] = []

    for item in records:
        remote_id = str(item.get("event_id") or "").strip()
        if not remote_id:
            digest = hashlib.sha256(json.dumps(dict(item), sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]
            remote_id = f"evt_hash_{digest}"
        last_remote_id = remote_id
        local_id = f"tm-{remote_id}"

        level = str(item.get("level") or "info").strip().lower()
        status = str(item.get("status") or ("failed" if level in {"error", "critical"} else "succeeded")).strip().lower()
        if status not in {"succeeded", "failed", "running", "pending", "cancelled"}:
            status = "failed" if level in {"error", "critical"} else "succeeded"
        stage = str(item.get("stage") or ("in_flight" if status == "failed" else "completed")).strip().lower()
        event_name = str(item.get("event") or "remote.event").strip()
        device_id = str(item.get("device_id") or "-").strip()
        remote_source = str(item.get("source") or source_prefix).strip() or source_prefix
        detail = item.get("detail") if isinstance(item.get("detail"), Mapping) else {}
        lane = _priority_lane(level, status)
        if lane == "P1":
            errors_seen += 1

        custody_raw = item.get("custody") if isinstance(item.get("custody"), Mapping) else {}
        commissioned_by = str(custody_raw.get("commissioned_by") or f"urn:uritime:{remote_source}:actor:remote")
        executed_by = str(custody_raw.get("executed_by") or f"urn:uritime:{remote_source}:service:gw")

        summary_detail = ""
        if detail:
            err_msg = detail.get("error") or detail.get("message") or detail.get("detail")
            if isinstance(err_msg, str) and err_msg.strip():
                summary_detail = f": {err_msg.strip()[:160]}"

        rec = UrtEventRecord(
            event_id=local_id,
            kind="log",
            source=remote_source,
            urt=UrtTime(at_us=_parse_iso_to_us(item.get("uritime"))),
            uri=_safe_operation_uri(item.get("uri"), event_name),
            status=status,
            stage=stage,
            actor=commissioned_by,
            owner_principal=commissioned_by,
            summary=f"[{lane}] {remote_source} {event_name} (device={device_id}){summary_detail}",
            metadata={
                "tenant": tenant,
                "remote_event_id": remote_id,
                "remote_schema": str(item.get("schema") or "uritime.urtlog/event/v2"),
                "level": level,
                "priority_lane": lane,
                "event": event_name,
                "device_id": device_id,
                "http_uri": str(item.get("http_uri") or ""),
                "detail": dict(detail),
            },
            custody=Custody(commissioned_by=commissioned_by, executed_by=executed_by),
        )
        if store.append(rec):
            ingested += 1
            ingested_ids.append(local_id)
        else:
            duplicates += 1

    return {
        "schema": TELLMESH_EVENTS_SYNC_SCHEMA,
        "ok": True,
        "ingested": ingested,
        "duplicates": duplicates,
        "p1_errors": errors_seen,
        "last_remote_id": last_remote_id,
        "ingested_ids": ingested_ids[-20:],
        "synced_at": int(time.time()),
    }


def register_tellmesh_event_handlers(
    bus: Any,
    client: Any,
    *,
    allowed_roles: Iterable[str] = ("ops", "admin", "system"),
    fetcher: Any = None,
) -> str:
    """Register `proc://tellmesh/events/sync` on `UriBus`."""
    uri = "proc://tellmesh/events/sync"
    lock = threading.Lock()
    cursor: dict[str, str | None] = {"since_id": None}

    def _sync(args: dict[str, Any], env: Any) -> dict[str, Any]:
        store = getattr(bus, "store", None)
        if store is None:
            raise RuntimeError("UriBus store is not configured")
        bearer = os.environ.get(READ_ENV, "").strip() or str(getattr(client, "token", "") or "")
        origin = str(getattr(client, "origin", "") or "").strip()
        if not origin:
            raise ValueError("tellmesh origin is not configured")
        with lock:
            effective_since = str(args.get("since_id") or "").strip() or cursor["since_id"]
        limit = int(args.get("limit", DEFAULT_LIMIT))
        records = (fetcher or fetch_tellmesh_urtlog)(origin, bearer, since_id=effective_since, limit=limit)
        tenant = str(args.get("tenant") or getattr(env, "tenant", None) or "default").strip() or "default"
        result = ingest_tellmesh_events(store, records, tenant=tenant)
        if result["last_remote_id"]:
            with lock:
                cursor["since_id"] = result["last_remote_id"]
        result["cursor_since_id"] = cursor["since_id"]
        result["fetched"] = len(records)
        return result

    bus.register_handler(
        uri,
        _sync,
        allowed_roles=tuple(allowed_roles),
        sensitivity="internal",
        store_result_in_vault=False,
    )
    return uri


__all__ = [
    "DEFAULT_LIMIT",
    "MAX_BYTES",
    "MAX_LIMIT",
    "READ_ENV",
    "TELLMESH_EVENTS_SYNC_SCHEMA",
    "fetch_tellmesh_urtlog",
    "ingest_tellmesh_events",
    "register_tellmesh_event_handlers",
]
