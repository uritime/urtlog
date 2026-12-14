"""Reusable opt-in UrtRecorder and ASGI HTTP telemetry bridge factory.

Consolidates the duplicated ``urtlog_bridge.py`` boilerplate across MaskService
and sibling repositories (env gating, thread-safe ``UrtRecorder`` caching,
explicit-env test isolation, path normalization, FastAPI/ASGI URI resolution,
and unified ``DynamicUrtHttpAsgiMiddleware`` + ``DynamicUriBusAsgiMiddleware``
registration) while keeping every call opt-in and fail-open.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextlib import suppress
import importlib
import os
import re
import sys
from threading import Lock
import time
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit

from .uribus_bridge import DEFAULT_EXCLUDE_PATHS, DynamicUriBusAsgiMiddleware, UriBusBridge

STATE_DIR_ENV = "URTLOG_STATE_DIR"
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_UUID_PART_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_NUMERIC_OR_HEX_PART_RE = re.compile(r"^(?:\d+|[0-9a-fA-F-]{6,})$")
_OPAQUE_PART_RE = re.compile(r"^[A-Za-z0-9._-]{24,}$")


def _default_sanitize_url(url: str) -> str:
    parts = urlsplit(url.strip())
    host = parts.hostname or "localhost"
    netloc = f"{host}:{parts.port}" if parts.port else host
    path = (parts.path or "/").replace(" ", "%20").replace(",", "%2C").replace("(", "%28").replace(")", "%29")
    return urlunsplit((parts.scheme.lower() or "http", netloc.lower(), path, "", ""))


def _load_instrument_module() -> Any | None:
    if ("urtlog" in sys.modules and sys.modules["urtlog"] is None) or (
        "urtlog.instrument" in sys.modules and sys.modules["urtlog.instrument"] is None
    ):
        return None
    try:
        return importlib.import_module("urtlog.instrument")
    except Exception:  # noqa: BLE001 - optional telemetry
        return None


def _is_dynamic_segment(part: str) -> bool:
    return bool(
        _UUID_PART_RE.fullmatch(part)
        or _NUMERIC_OR_HEX_PART_RE.fullmatch(part)
        or _OPAQUE_PART_RE.fullmatch(part)
    )


def normalize_http_path(path: str) -> str:
    """Collapse numeric, UUID, hex, or opaque path segments into ``{id}``."""
    segments = ["{id}" if _is_dynamic_segment(part) else part for part in str(path or "").split("/") if part]
    return "/" + "/".join(segments) if segments else "/"


def _resolve_template(scope: Mapping[str, Any] | None, raw_path: str) -> str:
    route = scope.get("route") if isinstance(scope, Mapping) else None
    route_path = getattr(route, "path", None) if route is not None else None
    if isinstance(route_path, str) and route_path:
        root_path = str(scope.get("root_path") or "").rstrip("/") if isinstance(scope, Mapping) else ""
        return f"{root_path}{route_path}"
    return normalize_http_path(raw_path)


def _apply_sanitize(raw_uri: str, sanitize_url: Callable[[str], str] | None) -> str:
    fn = sanitize_url
    if fn is None:
        inst = _load_instrument_module()
        fn = getattr(inst, "sanitize_url", None) or _default_sanitize_url
    return str(fn(raw_uri))


def resolve_http_uri(
    request: Any,
    *,
    sanitize_url: Callable[[str], str] | None = None,
    default_host: str = "localhost",
) -> str:
    """Build a sanitized endpoint URI from a Starlette/FastAPI Request."""
    scope = getattr(request, "scope", None)
    url = getattr(request, "url", None)
    raw_path = str(getattr(url, "path", "/") or "/")
    template = _resolve_template(scope if isinstance(scope, Mapping) else None, raw_path)
    scheme = str(getattr(url, "scheme", None) or "http")
    netloc = str(getattr(url, "netloc", None) or "").strip()
    if not netloc:
        host = str(getattr(url, "hostname", None) or default_host)
        port = getattr(url, "port", None)
        netloc = f"{host}:{port}" if port else host
    return _apply_sanitize(f"{scheme}://{netloc}{template}", sanitize_url)


def _asgi_host_netloc(scope: Mapping[str, Any], default_host: str) -> str:
    for raw_k, raw_v in scope.get("headers") or ():
        if bytes(raw_k).lower() == b"host":
            val = bytes(raw_v).decode("utf-8", errors="ignore").strip()
            if val:
                return val
    server = scope.get("server")
    if isinstance(server, (tuple, list)) and server and server[0]:
        host = str(server[0])
        port = server[1] if len(server) > 1 else None
        scheme = str(scope.get("scheme") or "http").lower()
        default_port = 443 if scheme == "https" else 80
        return f"{host}:{port}" if port and int(port) != default_port else host
    return default_host


def resolve_asgi_http_uri(
    scope: Mapping[str, Any],
    *,
    sanitize_url: Callable[[str], str] | None = None,
    default_host: str = "localhost",
) -> str:
    """Build a sanitized endpoint URI directly from an ASGI 3.0 HTTP scope."""
    template = _resolve_template(scope, str(scope.get("path") or "/"))
    scheme = str(scope.get("scheme") or "http")
    netloc = _asgi_host_netloc(scope, default_host)
    return _apply_sanitize(f"{scheme}://{netloc}{template}", sanitize_url)


class UrtRecorderBridge:
    """Thread-safe, opt-in, fail-open cache and helper facade for ``UrtRecorder``."""

    def __init__(
        self,
        *,
        flag_env: str | Sequence[str],
        source: str,
        repository: str,
        state_dir_env: str = STATE_DIR_ENV,
        instrument_loader: Callable[[], Any | None] | None = None,
    ) -> None:
        self._flag_envs = (flag_env,) if isinstance(flag_env, str) else tuple(flag_env)
        self.source = source
        self.repository = repository
        self.state_dir_env = state_dir_env
        self._instrument_loader = instrument_loader
        self._lock = Lock()
        self._recorders: dict[tuple[str, str], Any] = {}

    def _load_instrument(self) -> Any | None:
        if self._instrument_loader is not None:
            return self._instrument_loader()
        return _load_instrument_module()

    def enabled_state_dir(
        self,
        env: Mapping[str, str] | None = None,
        *,
        flag_env: str | Sequence[str] | None = None,
    ) -> str | None:
        """Return configured state directory when any enable flag and state dir are set."""
        mapping = os.environ if env is None else env
        flags = (
            self._flag_envs
            if flag_env is None
            else ((flag_env,) if isinstance(flag_env, str) else tuple(flag_env))
        )
        if not any(str(mapping.get(name, "")).strip().lower() in _TRUTHY for name in flags):
            return None
        state_dir = str(mapping.get(self.state_dir_env, "")).strip()
        return state_dir or None

    def _build_recorder(
        self,
        instrument: Any,
        state_dir: str,
        *,
        source: str,
        explicit_env: bool,
    ) -> Any | None:
        if not explicit_env:
            recorder = instrument.UrtRecorder.from_env(
                env_var=self.state_dir_env,
                source=source,
                repository=self.repository,
            )
            return recorder if getattr(recorder, "enabled", False) else None
        from .sdk import UrtClient

        client = UrtClient(state_dir, source=source, repository=self.repository)
        try:
            recorder = instrument.UrtRecorder.for_client(client)
            recorder._client = client
        except Exception:
            with suppress(Exception):
                client.close()
            raise
        if not getattr(recorder, "enabled", False):
            with suppress(Exception):
                recorder.close()
            return None
        return recorder

    def get_recorder(
        self,
        env: Mapping[str, str] | None = None,
        *,
        flag_env: str | Sequence[str] | None = None,
        source: str | None = None,
    ) -> tuple[Any, Any] | tuple[None, None]:
        """Return ``(instrument_module, UrtRecorder)`` when opt-in logging is active."""
        state_dir = self.enabled_state_dir(env, flag_env=flag_env)
        if state_dir is None:
            return None, None
        instrument = self._load_instrument()
        if instrument is None:
            return None, None
        eff_source = source or self.source
        cache_key = (eff_source, state_dir)
        with self._lock:
            recorder = self._recorders.get(cache_key)
            if recorder is None:
                try:
                    recorder = self._build_recorder(
                        instrument,
                        state_dir,
                        source=eff_source,
                        explicit_env=env is not None,
                    )
                except Exception:  # noqa: BLE001 - fail-open telemetry
                    return None, None
                if recorder is None:
                    return None, None
                self._recorders[cache_key] = recorder
            return instrument, recorder

    def record_event(
        self,
        uri: str,
        *,
        layer: str,
        status: str,
        summary: str = "",
        metadata: Mapping[str, Any] | None = None,
        payload: Any | None = None,
        payload_role: str = "event",
        run_id: str | None = None,
        env: Mapping[str, str] | None = None,
        source: str | None = None,
        flag_env: str | Sequence[str] | None = None,
    ) -> Any | None:
        """Emit a single digest-only call record fail-open when enabled."""
        instrument, recorder = self.get_recorder(env, flag_env=flag_env, source=source)
        if instrument is None or recorder is None:
            return None
        try:
            outputs: tuple[Any, ...] = ()
            if payload is not None:
                ref = recorder.payload_ref(payload, role=payload_role, run_id=run_id or payload_role)
                outputs = (ref,) if ref is not None else ()
            now = instrument.now_us()
            return recorder.record_call(
                uri=uri,
                start_us=now,
                end_us=now + 1,
                status=status,
                outputs=outputs,
                parent_run_id=instrument.current_run_id(),
                layer=layer,
                summary=summary,
                metadata=dict(metadata or {}),
            )
        except Exception:  # noqa: BLE001 - telemetry must never affect caller
            return None

    def reset(self) -> None:
        """Close and clear all cached recorders cleanly."""
        with self._lock:
            cached = list(self._recorders.values())
            self._recorders.clear()
        for recorder in cached:
            client = getattr(recorder, "_client", None)
            close_fn = getattr(recorder, "close", None)
            if callable(close_fn):
                with suppress(Exception):
                    close_fn()
            if client is not None and getattr(recorder, "_client", None) is client:
                with suppress(Exception):
                    client.close()


class DynamicUrtHttpAsgiMiddleware:
    """Pure ASGI 3.0 middleware recording HTTP requests via ``UrtRecorderBridge``."""

    def __init__(
        self,
        app: Any,
        *,
        bridge: UrtRecorderBridge,
        default_host: str = "localhost",
        extra_metadata_fn: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
    ) -> None:
        self.app = app
        self.bridge = bridge
        self.default_host = default_host
        self.extra_metadata_fn = extra_metadata_fn

    def _build_metadata(self, scope: Mapping[str, Any]) -> dict[str, Any]:
        meta: dict[str, Any] = {"http.method": str(scope.get("method") or "GET").upper()}
        if self.extra_metadata_fn is not None:
            with suppress(Exception):
                meta.update(dict(self.extra_metadata_fn(scope)))
        return meta

    def _enter_scope(
        self, scope: Mapping[str, Any], instrument: Any, recorder: Any
    ) -> tuple[Any, Any] | tuple[None, None]:
        try:
            sanitize = getattr(instrument, "sanitize_url", None)
            initial_uri = resolve_asgi_http_uri(
                scope, sanitize_url=sanitize, default_host=self.default_host
            )
            ctx = recorder.call(initial_uri, layer="http.server", metadata=self._build_metadata(scope))
            return ctx, ctx.__enter__()
        except Exception:  # noqa: BLE001 - telemetry setup never breaks caller
            return None, None

    def _finish_scope(
        self,
        scope: Mapping[str, Any],
        instrument: Any,
        ctx: Any,
        call_scope: Any,
        status_code: int,
        started: float,
        exc_info: tuple[Any, Any, Any],
    ) -> None:
        with suppress(Exception):
            sanitize = getattr(instrument, "sanitize_url", None)
            call_scope.uri = resolve_asgi_http_uri(
                scope, sanitize_url=sanitize, default_host=self.default_host
            )
            call_scope.metadata["http.status_code"] = status_code
            call_scope.metadata["duration_ms"] = round((time.perf_counter() - started) * 1000.0, 3)
            call_scope.status = (
                "failed" if exc_info[0] is not None else instrument.http_status_to_urt(status_code)
            )
        with suppress(Exception):
            ctx.__exit__(*exc_info)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        instrument, recorder = self.bridge.get_recorder()
        if instrument is None or recorder is None:
            await self.app(scope, receive, send)
            return
        ctx, call_scope = self._enter_scope(scope, instrument, recorder)
        if ctx is None or call_scope is None:
            await self.app(scope, receive, send)
            return

        started = time.perf_counter()
        status_holder = {"code": 500}

        async def _send_wrapper(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                status_holder["code"] = int(message.get("status", 200))
            await send(message)

        exc_info: tuple[Any, Any, Any] = (None, None, None)
        try:
            await self.app(scope, receive, _send_wrapper)
        except BaseException as exc:
            exc_info = (type(exc), exc, exc.__traceback__)
            raise
        finally:
            self._finish_scope(scope, instrument, ctx, call_scope, status_holder["code"], started, exc_info)


class ServiceTelemetryBridge:
    """Unified facade combining ``UrtRecorderBridge`` and ``UriBusBridge``."""

    def __init__(
        self,
        service: str,
        repository: str,
        *,
        flag_env: str | Sequence[str],
        env_prefix: str = "",
        source: str | None = None,
        state_dir_env: str = STATE_DIR_ENV,
        exclude_paths: Sequence[str] = DEFAULT_EXCLUDE_PATHS,
        mutating_only: bool = True,
        default_host: str | None = None,
        default_actor: str | None = None,
        actor_header: str = "x-connect-role",
        extra_metadata_fn: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
    ) -> None:
        self.service = service
        self.repository = repository
        self.default_host = default_host or service
        self.extra_metadata_fn = extra_metadata_fn
        self.recorder_bridge = UrtRecorderBridge(
            flag_env=flag_env,
            source=source or service,
            repository=repository,
            state_dir_env=state_dir_env,
        )
        self.uribus_bridge = UriBusBridge(
            service,
            repository,
            env_prefix=env_prefix,
            exclude_paths=exclude_paths,
            mutating_only=mutating_only,
            default_actor=default_actor,
            actor_header=actor_header,
        )

    def get_recorder(
        self,
        env: Mapping[str, str] | None = None,
        *,
        flag_env: str | Sequence[str] | None = None,
        source: str | None = None,
    ) -> tuple[Any, Any] | tuple[None, None]:
        return self.recorder_bridge.get_recorder(env, flag_env=flag_env, source=source)

    def get_uribus_client(self, env: Mapping[str, str] | None = None) -> Any | None:
        return self.uribus_bridge.get_client(env)

    def uribus_health_summary(self, env: Mapping[str, str] | None = None) -> dict[str, Any]:
        return self.uribus_bridge.health_summary(env)

    def record_event(self, *args: Any, **kwargs: Any) -> Any | None:
        return self.recorder_bridge.record_event(*args, **kwargs)

    def reset(self) -> None:
        self.recorder_bridge.reset()
        self.uribus_bridge.reset()

    def install_asgi(self, app: Any) -> Any:
        """Attach both UrtRecorder HTTP middleware and UriBus PLAN->LOG middleware."""
        if hasattr(app, "add_middleware"):
            app.add_middleware(
                DynamicUrtHttpAsgiMiddleware,
                bridge=self.recorder_bridge,
                default_host=self.default_host,
                extra_metadata_fn=self.extra_metadata_fn,
            )
            app.add_middleware(
                DynamicUriBusAsgiMiddleware,
                bridge=self.uribus_bridge,
                mutating_only=self.uribus_bridge.mutating_only,
                exclude_paths=self.uribus_bridge.exclude_paths,
                actor_header=self.uribus_bridge.actor_header,
            )
            return app
        wrapped = DynamicUrtHttpAsgiMiddleware(
            app,
            bridge=self.recorder_bridge,
            default_host=self.default_host,
            extra_metadata_fn=self.extra_metadata_fn,
        )
        return DynamicUriBusAsgiMiddleware(
            wrapped,
            bridge=self.uribus_bridge,
            mutating_only=self.uribus_bridge.mutating_only,
            exclude_paths=self.uribus_bridge.exclude_paths,
            actor_header=self.uribus_bridge.actor_header,
        )


__all__ = [
    "STATE_DIR_ENV",
    "DynamicUrtHttpAsgiMiddleware",
    "ServiceTelemetryBridge",
    "UrtRecorderBridge",
    "normalize_http_path",
    "resolve_asgi_http_uri",
    "resolve_http_uri",
]
