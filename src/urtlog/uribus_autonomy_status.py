"""Phase 1 read-only UriBus status handlers for autonomy pipeline components."""
from __future__ import annotations

import ipaddress
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

AUTONOMY_STATUS_HANDLERS: tuple[str, ...] = (
    "proc://heyasa/status",
    "proc://willman/status",
    "proc://planfile/status",
    "proc://onedev/status",
    "proc://taskand/status",
    "proc://autonomy/status",
)
_MAX_HTTP_BYTES = 1024 * 1024
_CACHE_TTL_SECONDS = 5.0
_HEALTHY_STATUSES = frozenset({"ok", "healthy", "ready", "up"})
_SUMMARY_KEYS = ("status", "ready", "ok", "version", "fenced", "workers", "pid")


@dataclass(frozen=True)
class _ComponentSpec:
    name: str
    uri: str
    env_var: str
    default_url: str
    health_path: str = "/health"


_COMPONENT_SPECS: dict[str, _ComponentSpec] = {
    spec.name: spec
    for spec in (
        _ComponentSpec("heyasa", "proc://heyasa/status", "HEYASA_BASE_URL", "http://127.0.0.1:7080"),
        _ComponentSpec("willman", "proc://willman/status", "WILLMAN_BASE_URL", "http://127.0.0.1:8780"),
        _ComponentSpec("planfile", "proc://planfile/status", "PLANFILE_BASE_URL", "http://127.0.0.1:18769"),
        _ComponentSpec("onedev", "proc://onedev/status", "ONEDEV_WEB_AGENT_URL", "http://127.0.0.1:6612"),
        _ComponentSpec("taskand", "proc://taskand/status", "TASKAND_MCP_GATEWAY_URL", "http://127.0.0.1:8082", health_path="/healthz"),
    )
}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


class _TtlCache:
    """Bounded thread-safe monotonic TTL cache for read-only component health probes."""

    def __init__(self, max_entries: int = 64) -> None:
        self._max = max(8, max_entries)
        self._lock = threading.Lock()
        self._data: dict[tuple[Any, ...], tuple[float, Any]] = {}

    def get(self, key: tuple[Any, ...], *, bypass: bool = False) -> Any:
        if bypass:
            return None
        now = time.monotonic()
        with self._lock:
            hit = self._data.get(key)
            if hit and hit[0] > now:
                return hit[1]
            self._data.pop(key, None)
            return None

    def set(self, key: tuple[Any, ...], value: Any, ttl_seconds: float) -> Any:
        with self._lock:
            if len(self._data) >= self._max:
                self._data.pop(next(iter(self._data)))
            self._data[key] = (time.monotonic() + ttl_seconds, value)
        return value

    def clear(self) -> None:
        with self._lock:
            self._data.clear()


_CACHE = _TtlCache()


def _validate_loopback_url(raw_url: str) -> str:
    candidate = str(raw_url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(candidate)
    host = (parsed.hostname or "").strip().lower()
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(f"invalid loopback url: {candidate!r}")
    if host != "localhost":
        try:
            if not ipaddress.ip_address(host).is_loopback:
                raise ValueError(f"non-loopback url refused: {host!r}")
        except ValueError as exc:
            raise ValueError(f"non-loopback url refused: {host!r}") from exc
    return candidate


def _is_healthy_payload(http_status: int, payload: dict[str, Any]) -> bool:
    if http_status != 200 or payload.get("ok") is False or payload.get("ready") is False:
        return False
    status_val = str(payload.get("status", "ok")).strip().lower()
    return status_val in _HEALTHY_STATUSES


def _probe_component(component: str, args: dict[str, Any]) -> dict[str, Any]:
    spec = _COMPONENT_SPECS[component]
    raw_override = args.get("url")
    raw_url = str(raw_override) if raw_override is not None else (os.environ.get(spec.env_var) or spec.default_url)
    url = _validate_loopback_url(raw_url)
    timeout_s = max(0.2, min(10.0, float(args.get("timeout_seconds", 3.0))))
    bypass = bool(args.get("bypass_cache", False))
    cache_key = ("component_status", component, url)
    if (cached := _CACHE.get(cache_key, bypass=bypass)) is not None:
        return cached

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    req = urllib.request.Request(f"{url}{spec.health_path}", headers={"Accept": "application/json"}, method="GET")
    started = time.monotonic()
    http_status: int | None = None
    reachable = False
    healthy = False
    summary: dict[str, Any] = {}
    error: str | None = None

    try:
        with opener.open(req, timeout=timeout_s) as resp:
            http_status = int(getattr(resp, "status", 200) or 200)
            raw = resp.read(_MAX_HTTP_BYTES + 1)
        reachable = True
        if len(raw) > _MAX_HTTP_BYTES:
            raise ValueError(f"health response exceeded {_MAX_HTTP_BYTES} bytes")
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("health payload must be a JSON object")
        healthy = _is_healthy_payload(http_status, payload)
        summary = {k: payload[k] for k in _SUMMARY_KEYS if k in payload}
    except urllib.error.HTTPError as exc:
        http_status = int(exc.code)
        reachable = True
        error = str(exc)[:240]
        exc.close()
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        error = str(exc)[:240]

    elapsed_ms = (time.monotonic() - started) * 1000.0
    result = {
        "schema": "uritime.uribus.component-status/v1",
        "component": component,
        "url": url,
        "health_path": spec.health_path,
        "reachable": reachable,
        "healthy": healthy,
        "http_status": http_status,
        "latency_ms": round(elapsed_ms, 2),
        "summary": summary,
        "error": error,
    }
    return _CACHE.set(cache_key, result, _CACHE_TTL_SECONDS)


def _handle_autonomy_status(args: dict[str, Any]) -> dict[str, Any]:
    raw_components = args.get("components")
    if raw_components is None:
        selected = list(_COMPONENT_SPECS.keys())
    else:
        if not isinstance(raw_components, list) or not raw_components:
            raise ValueError("components must be a non-empty list")
        selected = []
        for entry in raw_components:
            name = str(entry or "").strip()
            if name not in _COMPONENT_SPECS:
                raise ValueError(f"unknown component: {name!r}")
            if name not in selected:
                selected.append(name)

    raw_urls = args.get("urls") or {}
    if not isinstance(raw_urls, dict):
        raise ValueError("urls must be a JSON object")

    def _run_one(name: str) -> dict[str, Any]:
        sub_args: dict[str, Any] = {
            "timeout_seconds": args.get("timeout_seconds", 3.0),
            "bypass_cache": args.get("bypass_cache", False),
        }
        if name in raw_urls:
            sub_args["url"] = raw_urls[name]
        return _probe_component(name, sub_args)

    with ThreadPoolExecutor(max_workers=len(selected)) as pool:
        results = dict(zip(selected, pool.map(_run_one, selected)))

    return {
        "schema": "uritime.uribus.autonomy-status/v1",
        "total_count": len(results),
        "reachable_count": sum(1 for item in results.values() if item["reachable"]),
        "healthy_count": sum(1 for item in results.values() if item["healthy"]),
        "all_healthy": bool(results) and all(item["healthy"] for item in results.values()),
        "components": results,
    }


def register_autonomy_status_handlers(facade: Any) -> None:
    """Register Phase 1 read-only autonomy component status handlers on UriBus."""
    bus = facade.uribus
    roles = ("ops", "admin", "system", "assistant", "node")
    for spec in _COMPONENT_SPECS.values():
        bus.register_handler(
            spec.uri,
            lambda a, _e, comp=spec.name: _probe_component(comp, dict(a)),
            allowed_roles=roles,
            sensitivity="internal",
            store_result_in_vault=False,
        )
    bus.register_handler(
        "proc://autonomy/status",
        lambda a, _e: _handle_autonomy_status(dict(a)),
        allowed_roles=roles,
        sensitivity="internal",
        store_result_in_vault=False,
    )
