"""Reusable dynamic UriBus bridge and ASGI adapter for opt-in multi-service rollout."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextlib import suppress
from threading import Lock
from typing import Any

from .uribus_client import (
    DEFAULT_TIMEOUT_SECONDS,
    SCHEMA_BRIDGE_PROFILE,
    UriBusAsgiMiddleware,
    UriBusClient,
    UriBusConfig,
    _MAX_TIMEOUT_SECONDS,
    _TRUTHY,
    _clean_seg,
    _sanitize_http_url,
    _store_class,
    resolve_uribus_config,
)

DEFAULT_EXCLUDE_PATHS: tuple[str, ...] = (
    "/health",
    "/health/live",
    "/health/ready",
    "/healthz",
    "/api/v1/health",
    "/api/v3/health",
    "/metrics",
)


def _first_env(env: Mapping[str, str], *keys: str) -> str:
    """Return the first non-empty stripped environment value for the given keys."""
    for key in keys:
        if key and (val := str(env.get(key) or "").strip()):
            return val
    return ""


class DynamicUriBusAsgiMiddleware:
    """ASGI 3.0 wrapper that resolves opt-in UriBus state dynamically per request."""

    def __init__(
        self,
        app: Any,
        *,
        bridge: "UriBusBridge",
        mutating_only: bool = True,
        exclude_paths: Sequence[str] = DEFAULT_EXCLUDE_PATHS,
        actor_header: str = "x-connect-role",
    ) -> None:
        self.app = app
        self.bridge = bridge
        self.mutating_only = mutating_only
        self.exclude_paths = tuple(exclude_paths)
        self.actor_header = actor_header

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        client = self.bridge.get_client()
        if client is None:
            await self.app(scope, receive, send)
            return
        asgi = UriBusAsgiMiddleware(
            self.app,
            client=client,
            mutating_only=self.mutating_only,
            exclude_paths=self.exclude_paths,
            actor_header=self.actor_header,
        )
        await asgi(scope, receive, send)


class UriBusBridge:
    """Reusable cached producer & ASGI facade shared across MaskService repositories."""

    def __init__(
        self,
        service: str,
        repository: str,
        *,
        env_prefix: str = "",
        exclude_paths: Sequence[str] = DEFAULT_EXCLUDE_PATHS,
        mutating_only: bool = True,
        default_actor: str | None = None,
        actor_header: str = "x-connect-role",
    ) -> None:
        self.service = _clean_seg(service)
        self.repository = repository.strip() or self.service
        self.env_prefix = f"{env_prefix.strip('_').upper()}_" if env_prefix.strip("_") else ""
        self.exclude_paths = tuple(exclude_paths)
        self.mutating_only = mutating_only
        self.default_actor = default_actor or f"service:{self.service}"
        self.actor_header = actor_header
        self._lock = Lock()
        self._clients: dict[tuple[str | None, str | None, str | None, bool, str], UriBusClient] = {}

    def resolve_config(self, env: Mapping[str, str] | None = None) -> UriBusConfig:
        """Resolve UriBusConfig from process env or an explicit mapping without mutation."""
        if env is None:
            return resolve_uribus_config(
                self.service,
                self.repository,
                env_prefix=self.env_prefix,
                default_actor=self.default_actor,
            )
        pfx = self.env_prefix
        enabled_flag = _first_env(env, f"{pfx}URIBUS_ENABLED", "URIBUS_ENABLED").lower() in _TRUTHY
        url = _sanitize_http_url(_first_env(env, f"{pfx}URIBUS_URL", "URIBUS_URL", "URTLOG_API_URL"))
        spool_only = _first_env(env, f"{pfx}URIBUS_SPOOL_ONLY", "URIBUS_SPOOL_ONLY").lower() in _TRUTHY
        raw_jsonl = _first_env(env, f"{pfx}URIBUS_JSONL_DIR", "URIBUS_JSONL_DIR")
        raw_state = _first_env(env, f"{pfx}URTLOG_STATE_DIR", "URTLOG_STATE_DIR")
        state_dir = raw_state if (raw_state and not spool_only and _store_class() is not None) else None
        jsonl_dir = raw_jsonl or (raw_state if (raw_state and state_dir is None) else None)
        try:
            timeout = min(max(float(_first_env(env, "URIBUS_TIMEOUT_SECONDS") or DEFAULT_TIMEOUT_SECONDS), 0.2), _MAX_TIMEOUT_SECONDS)
        except ValueError:
            timeout = DEFAULT_TIMEOUT_SECONDS
        return UriBusConfig(
            enabled=enabled_flag and bool(url or jsonl_dir or state_dir),
            service=self.service,
            repository=self.repository,
            url=url,
            jsonl_dir=jsonl_dir,
            state_dir=state_dir,
            default_actor=self.default_actor,
            timeout_seconds=timeout,
            async_http=_first_env(env, "URIBUS_ASYNC").lower() in _TRUTHY,
            spool_only=spool_only,
        )

    def get_client(self, env: Mapping[str, str] | None = None) -> UriBusClient | None:
        """Return a cached enabled UriBusClient, or None when opt-in telemetry is inactive."""
        cfg = self.resolve_config(env)
        if not cfg.enabled:
            return None
        key = (cfg.state_dir, cfg.jsonl_dir, cfg.url, bool(cfg.async_http), cfg.default_actor)
        with self._lock:
            client = self._clients.get(key)
            if client is None:
                client = UriBusClient(cfg)
                self._clients[key] = client
            return client

    def health_summary(self, env: Mapping[str, str] | None = None) -> dict[str, Any]:
        """Return a privacy-safe status summary without filesystem paths or secrets."""
        client = self.get_client(env)
        if client is not None:
            return client.health_summary()
        return {
            "schema": SCHEMA_BRIDGE_PROFILE,
            "enabled": False,
            "service": self.service,
            "repository": self.repository,
            "sinks": [],
            "emitted_count": 0,
            "dropped_count": 0,
        }

    def reset(self) -> None:
        """Close and clear all cached UriBusClient instances cleanly."""
        with self._lock:
            cached = list(self._clients.values())
            self._clients.clear()
        for client in cached:
            with suppress(Exception):
                client.close()

    def emit(self, *, kind: str, uri: str, env: Mapping[str, str] | None = None, **kwargs: Any) -> dict[str, Any] | None:
        """Emit a single UriBus record fail-open when enabled."""
        client = self.get_client(env)
        if client is None:
            return None
        try:
            return client.emit(kind=kind, uri=uri, **kwargs)
        except Exception:  # noqa: BLE001
            return None

    def plan(self, uri: str, *, env: Mapping[str, str] | None = None, **kwargs: Any) -> dict[str, Any] | None:
        """Emit an opt-in PLAN (intent) record fail-open."""
        return self.emit(kind="intent", uri=uri, env=env, **kwargs)

    def log(self, uri: str, *, env: Mapping[str, str] | None = None, **kwargs: Any) -> dict[str, Any] | None:
        """Emit an opt-in LOG record fail-open."""
        return self.emit(kind="log", uri=uri, env=env, **kwargs)

    def install_asgi(
        self,
        app: Any,
        *,
        mutating_only: bool | None = None,
        exclude_paths: Sequence[str] | None = None,
        actor_header: str | None = None,
    ) -> Any:
        """Attach DynamicUriBusAsgiMiddleware to a FastAPI/Starlette app or wrap an ASGI callable."""
        use_mutating = self.mutating_only if mutating_only is None else mutating_only
        use_exclude = self.exclude_paths if exclude_paths is None else exclude_paths
        use_actor = self.actor_header if actor_header is None else actor_header
        if hasattr(app, "add_middleware"):
            app.add_middleware(
                DynamicUriBusAsgiMiddleware,
                bridge=self,
                mutating_only=use_mutating,
                exclude_paths=use_exclude,
                actor_header=use_actor,
            )
            return app
        return DynamicUriBusAsgiMiddleware(
            app,
            bridge=self,
            mutating_only=use_mutating,
            exclude_paths=use_exclude,
            actor_header=use_actor,
        )


__all__ = ["DEFAULT_EXCLUDE_PATHS", "DynamicUriBusAsgiMiddleware", "UriBusBridge"]
