"""Zero-dependency reusable UriBus client, ASGI middleware, and spool flush CLI."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import importlib
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Iterable, Iterator, Sequence

from .dsl import normalize_contract_metadata

SCHEMA_RECORD_V2 = "uritime.urtlog.record/v2"
SCHEMA_BRIDGE_PROFILE = "wellmanifest.logs/urtlog-bridge-profile/v1"
DEFAULT_TIMEOUT_SECONDS = 1.5
_MAX_TIMEOUT_SECONDS = 10.0
_MAX_FIELD_LEN = 256
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_KIND_ALIASES = {"plan": "intent", "intent": "intent", "log": "log", "template": "template", "flow": "template", "trigger": "trigger", "sensor": "sensor", "contract": "contract"}
_DSL_PREFIX = {"intent": "PLAN", "log": "LOG", "template": "TEMPLATE", "trigger": "TRIGGER", "sensor": "SENSOR", "contract": "CONTRACT"}
_DEFAULT_STATUS = {"intent": "planned", "log": "succeeded", "template": "active", "trigger": "armed", "sensor": "ok", "contract": "proposed"}
_DEFAULT_ANCHOR = {"template": "template", "trigger": "reactive", "sensor": "sensor"}
_DEFAULT_LOG_TYPE = {"intent": "lifecycle", "log": "lifecycle", "template": "template", "trigger": "trigger", "sensor": "sensor", "contract": "contract"}
_STATUS_TO_STAGE = {("intent", "planned"): "commissioned", ("log", "started"): "started", ("log", "in_flight"): "in_flight", ("template", "active"): "defined", ("template", "defined"): "defined", ("trigger", "fired"): "fired", ("trigger", "armed"): "armed", ("sensor", "ok"): "observed", ("contract", "draft"): "defined", ("contract", "proposed"): "defined", ("contract", "active"): "ratified", ("contract", "superseded"): "completed", ("contract", "revoked"): "completed", ("contract", "expired"): "completed", ("contract", "canceled"): "completed"}

_SEG_CLEAN_RE = re.compile(r"[^a-z0-9._-]+")
_DSL_SAFE_VAL_RE = re.compile(r"[\r\n\t(),=]+")
_URN_SAFE_RE = re.compile(r"[^\w:./-]+")
_NUMERIC_OR_HEX_ID_RE = re.compile(r"^(?:\d+|[0-9a-fA-F-]{8,})$")
_SECRET_KEY_RE = re.compile(r"(?:password|passwd|secret|token|api[_-]?key|authorization|cookie|passphrase|private[_-]?key|credential|wifi|pin|session)", re.IGNORECASE)
_SECRET_VAL_PATTERNS = (
    re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]+", re.IGNORECASE),
    re.compile(r"\b(?:sk|ghp|gho|ghu|github_pat|oqllm_live)_[A-Za-z0-9_\-]{6,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
)


@dataclass(frozen=True)
class UriBusConfig:
    """Resolved opt-in configuration for one service's UriBus producer."""

    enabled: bool
    service: str
    repository: str
    url: str | None
    jsonl_dir: str | None
    state_dir: str | None
    default_actor: str
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    async_http: bool = False
    spool_only: bool = False


def redact_secrets(text: str) -> str:
    """Scrub token/key literals from telemetry text."""
    out = str(text or "")
    for idx, pat in enumerate(_SECRET_VAL_PATTERNS):
        out = pat.sub(r"\1[REDACTED]" if idx == 0 else "[REDACTED]", out)
    return out


def _redact_obj(val: Any) -> Any:
    if isinstance(val, dict):
        return {str(k): ("[REDACTED]" if _SECRET_KEY_RE.search(str(k)) else _redact_obj(v)) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [_redact_obj(item) for item in val]
    return redact_secrets(val) if isinstance(val, str) else val


def _clean_seg(seg: str) -> str:
    return _SEG_CLEAN_RE.sub("-", seg.strip().lower()).strip("-") or "_"


def _dsl_token(val: Any, *, max_len: int = _MAX_FIELD_LEN) -> str:
    cleaned = _DSL_SAFE_VAL_RE.sub("_", redact_secrets(str(val or ""))).strip()
    return cleaned[:max_len] or "unknown"


def _sanitize_http_url(raw_url: str) -> str | None:
    cand = raw_url.strip().rstrip("/")
    if not cand:
        return None
    parts = urllib.parse.urlsplit(cand)
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
        return None
    return urllib.parse.urlunsplit((parts.scheme.lower(), parts.netloc, parts.path.rstrip("/"), "", ""))


def _first_env(*names: str) -> str:
    for name in names:
        if name and (val := os.environ.get(name, "").strip()):
            return val
    return ""


def _store_class() -> type[Any] | None:
    try:
        store_mod = importlib.import_module("urtlog.store")
        dsl_mod = importlib.import_module("urtlog.dsl")
        if hasattr(store_mod, "UrtLogStore") and hasattr(dsl_mod, "UrtEventRecord"):
            return store_mod.UrtLogStore
    except Exception:  # noqa: BLE001
        pass
    return None


def resolve_uribus_config(service: str, repository: str, *, env_prefix: str = "", default_actor: str | None = None) -> UriBusConfig:
    """Resolve opt-in UriBus sink settings strictly from environment variables."""
    pfx = f"{env_prefix.strip('_').upper()}_" if env_prefix.strip("_") else ""
    enabled_flag = _first_env(f"{pfx}URIBUS_ENABLED", "URIBUS_ENABLED").lower() in _TRUTHY
    url = _sanitize_http_url(_first_env(f"{pfx}URIBUS_URL", "URIBUS_URL", "URTLOG_API_URL"))
    spool_only = _first_env(f"{pfx}URIBUS_SPOOL_ONLY", "URIBUS_SPOOL_ONLY").lower() in _TRUTHY
    raw_jsonl_dir = _first_env(f"{pfx}URIBUS_JSONL_DIR", "URIBUS_JSONL_DIR")
    raw_state_dir = _first_env(f"{pfx}URTLOG_STATE_DIR", "URTLOG_STATE_DIR")
    state_dir = raw_state_dir if (raw_state_dir and not spool_only and _store_class() is not None) else None
    jsonl_dir = raw_jsonl_dir or (raw_state_dir if (raw_state_dir and state_dir is None) else None)
    try:
        timeout = min(max(float(_first_env("URIBUS_TIMEOUT_SECONDS") or DEFAULT_TIMEOUT_SECONDS), 0.2), _MAX_TIMEOUT_SECONDS)
    except ValueError:
        timeout = DEFAULT_TIMEOUT_SECONDS
    svc = _clean_seg(service)
    return UriBusConfig(
        enabled=enabled_flag and bool(url or jsonl_dir or state_dir), service=svc, repository=repository.strip() or svc,
        url=url, jsonl_dir=jsonl_dir, state_dir=state_dir, default_actor=default_actor or f"service:{svc}",
        timeout_seconds=timeout, async_http=_first_env("URIBUS_ASYNC").lower() in _TRUTHY, spool_only=spool_only,
    )


def _format_utc_us(ts_us: int) -> str:
    dt = datetime.fromtimestamp(ts_us / 1_000_000, tz=timezone.utc)
    if dt.microsecond:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%f").rstrip("0") + "Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _sanitize_op_uri(uri: str, service: str) -> dict[str, Any]:
    text = redact_secrets(str(uri or f"proc://{service}/event/unknown").strip())
    parsed = urllib.parse.urlsplit(text)
    if not parsed.scheme or "://" not in text:
        text = f"proc://{service}/{text.lstrip('/') or 'event/unknown'}"
        parsed = urllib.parse.urlsplit(text)
    raw = re.sub(r"[\s,()]+", "-", urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc.lower() or service, parsed.path or "/run", "", "")))
    segs = [s for s in (parsed.path or "").split("/") if s]
    action = segs[-1] if segs else "run"
    process = "/".join(segs[:-1]) if len(segs) > 1 else action
    op_parts = [_clean_seg(parsed.scheme), _clean_seg(parsed.netloc or service), *(_clean_seg(s) for s in process.split("/") if s), _clean_seg(action)]
    return {"raw": raw, "op_path": "op/" + "/".join(op_parts), "scheme": parsed.scheme.lower(), "service": parsed.netloc.lower() or service, "process": process, "action": action, "params": {}}


def _normalize_ref(ref: str | dict[str, Any], *, planned: bool, ns: str) -> dict[str, Any]:
    urn_raw = str(ref.get("urn") or f"urn:{ns}:unknown") if isinstance(ref, dict) else str(ref)
    role = str(ref.get("role") or "primary") if isinstance(ref, dict) else "primary"
    cleaned = _URN_SAFE_RE.sub("-", redact_secrets(urn_raw.strip()))
    if not (cleaned.startswith("urn:") or cleaned.startswith("ni://")):
        cleaned = f"urn:{ns}:ref:{cleaned.lstrip(':') or 'unknown'}"
    parts = [_clean_seg(s) for p in cleaned[4:].split(":") for s in p.split("/") if s] if cleaned.startswith("urn:") else [_clean_seg(cleaned)]
    return {"urn": cleaned, "role": role, "sensitivity": "internal", "planned": planned, "res_path": "res/" + ("/".join(parts) if parts else "unknown")}


def build_uribus_record(
    *, kind: str, uri: str, status: str | None = None, summary: str = "", source: str = "uribus",
    repository: str = "unknown/unknown", inputs: Iterable[str | dict[str, Any]] = (), outputs: Iterable[str | dict[str, Any]] = (),
    run_id: str | None = None, parent_run_id: str | None = None, causation_id: str | None = None,
    stage: str | None = None, log_type: str | None = None, metadata: dict[str, Any] | None = None,
    actor: str = "service:uribus", at_us: int | None = None, event_id: str | None = None,
) -> dict[str, Any]:
    """Build one canonical, secret-redacted `uritime.urtlog.record/v2` dictionary."""
    norm_kind = _KIND_ALIASES.get(kind.strip().lower())
    if norm_kind is None:
        raise ValueError(f"Unsupported UriBus kind: {kind!r}")
    eff_status = (status or _DEFAULT_STATUS[norm_kind]).strip().lower()
    eff_at = int(time.time() * 1_000_000) if at_us is None else int(at_us)
    at_iso = _format_utc_us(eff_at)
    dt = datetime.fromtimestamp(eff_at / 1_000_000, tz=timezone.utc)
    eff_anchor = _DEFAULT_ANCHOR.get(norm_kind)
    eff_stage = stage or _STATUS_TO_STAGE.get((norm_kind, eff_status), "completed" if norm_kind == "log" else norm_kind)
    eff_log_type = log_type or _DEFAULT_LOG_TYPE[norm_kind]
    planned = norm_kind in {"intent", "template"}
    contract_clause = ""
    if norm_kind == "contract":
        contract = normalize_contract_metadata((metadata or {}).get("contract"))
        contract_parts = [f"id={contract['id']}", f"digest={contract['digest']}"]
        if contract["parties"]:
            contract_parts.append("parties=" + "|".join(contract["parties"]))
        if contract["terms"]:
            contract_parts.append("terms=" + "|".join(contract["terms"]))
        for key in ("effective", "expires", "supersedes"):
            if contract.get(key):
                contract_parts.append(f"{key}={contract[key]}")
        contract_clause = " CONTRACT(" + ", ".join(contract_parts) + ")"

    safe_source = _dsl_token(source, max_len=128)
    uri_obj = _sanitize_op_uri(uri, safe_source)
    ns = _clean_seg(safe_source)
    in_refs = [_normalize_ref(r, planned=planned, ns=ns) for r in inputs]
    out_refs = [_normalize_ref(r, planned=planned, ns=ns) for r in outputs]
    safe_actor, safe_repo = _dsl_token(actor, max_len=128), _dsl_token(repository, max_len=128)
    safe_run = _dsl_token(run_id, max_len=128) if run_id else None
    safe_cause = _dsl_token(causation_id, max_len=128) if causation_id else None

    eid = _dsl_token(event_id, max_len=128) if event_id else (
        "evt-" + hashlib.sha256(json.dumps({"k": norm_kind, "u": uri_obj["raw"], "t": eff_at, "r": safe_run, "c": safe_cause, "s": eff_status}, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()[:16]
    )
    call_path = f"/{safe_run}/{eff_stage}" if safe_run else f"/{eid}"
    urt_tokens = [f"at={at_iso}", f"anchor={eff_anchor}"] if eff_anchor else [f"at={at_iso}"]
    stage_tokens = [f"stage={eff_stage}", f"log_type={eff_log_type}", *([f"run_id={safe_run}"] if safe_run else []), f"call_path={call_path}"]
    meta_tokens = [f"id={eid}", f"source={safe_source}", f"repo={safe_repo}", f"actor={safe_actor}", *([f"cause={safe_cause}"] if safe_cause else [])]
    in_str = ", ".join(r["urn"] for r in in_refs) if in_refs else "none"
    out_str = ", ".join(r["urn"] for r in out_refs) if out_refs else "none"
    prefix = _DSL_PREFIX[norm_kind]
    dsl = f"{prefix} URT({', '.join(urt_tokens)}) URI({uri_obj['raw']}) URN_IN({in_str}) URN_OUT({out_str}) STATUS({eff_status}) STAGE({', '.join(stage_tokens)}) META({', '.join(meta_tokens)}){contract_clause}"
    return {
        "schema": SCHEMA_RECORD_V2, "event_id": eid, "kind": norm_kind, "source": safe_source,
        "urt": {"kind": "relative" if eff_anchor else "instant", "at": at_iso, "at_us": eff_at, "time_path": dt.strftime("t/%Y/%m/%d/%H/%M/%S.") + f"{dt.microsecond:06d}", "start": None, "end": None, "step_seconds": 0, "anchor": eff_anchor, "tzid": "UTC", "urt_uri": f"urt:v1:instant:{at_iso}"},
        "uri": uri_obj, "inputs": in_refs, "outputs": out_refs, "status": eff_status, "stage": eff_stage, "log_type": eff_log_type,
        "log_urn": None, "run_id": safe_run, "parent_run_id": parent_run_id, "call_path": call_path,
        "custody": {"commissioned_by": safe_actor, "delegation_chain": [], "executed_by": safe_actor, "recipients": []},
        "repository": safe_repo, "actor": safe_actor, "sensitivity": "internal", "owner_principal": safe_actor, "causation_id": safe_cause,
        "summary": redact_secrets(summary) if summary else f"{prefix} {uri_obj['raw']}", "metadata": _redact_obj(metadata or {}), "dsl": dsl,
    }


def _post_dsl_http(base_url: str, dsl_line: str, actor: str, timeout: float) -> bool:
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/v1/events/dsl",
        data=json.dumps({"dsl": dsl_line}, ensure_ascii=False).encode("utf-8"),
        method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/json; charset=utf-8", "X-Urtlog-Principal": actor, "X-Urtlog-Roles": "service"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return 200 <= getattr(resp, "status", 0) < 300


def _normalize_http_path(raw_path: str) -> str:
    segs = ["{id}" if _NUMERIC_OR_HEX_ID_RE.fullmatch(p) else _clean_seg(p) for p in (raw_path or "/").split("/") if p]
    return "/" + "/".join(segs) if segs else "/"


@dataclass
class _OperationHandle:
    plan_id: str | None
    run_id: str
    outputs: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def add_output(self, urn: str) -> None:
        self.outputs.append(urn)

    def set_metadata(self, key: str, value: Any) -> None:
        self.metadata[key] = value


class UriBusAsgiMiddleware:
    """Pure ASGI 3.0 middleware emitting `PLAN -> LOG` telemetry for HTTP calls."""

    def __init__(self, app: Any, *, client: "UriBusClient", mutating_only: bool = True, exclude_paths: Sequence[str] = ("/health", "/api/v1/health", "/api/v3/health", "/metrics"), actor_header: str = "x-connect-role") -> None:
        self.app = app
        self.client = client
        self.mutating_only = mutating_only
        self.exclude_paths = frozenset(exclude_paths)
        self.actor_header = actor_header.lower().encode("ascii")

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or not self.client.enabled:
            await self.app(scope, receive, send)
            return
        method = str(scope.get("method") or "GET").upper()
        path = str(scope.get("path") or "/")
        if path in self.exclude_paths or (self.mutating_only and method not in _MUTATING_METHODS):
            await self.app(scope, receive, send)
            return
        headers = {k.lower(): v for k, v in (scope.get("headers") or ())}
        actor = headers.get(self.actor_header, b"").decode("utf-8", errors="ignore").strip() or self.client.config.default_actor
        uri = f"http://{self.client.config.service}{_normalize_http_path(path)}"
        status_holder = {"code": 500}

        async def _send_wrapper(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                status_holder["code"] = int(message.get("status", 200))
            await send(message)

        plan_rec = self.client.plan(uri=uri, actor=actor, summary=f"{method} {_normalize_http_path(path)}", metadata={"http.method": method})
        plan_id = plan_rec["event_id"] if plan_rec else None
        run_id = plan_rec["run_id"] if plan_rec else None
        try:
            await self.app(scope, receive, _send_wrapper)
            outcome = "succeeded" if status_holder["code"] < 400 else "failed"
            self.client.log(uri=uri, status=outcome, run_id=run_id, causation_id=plan_id, actor=actor, summary=f"{method} {_normalize_http_path(path)} -> {status_holder['code']}", metadata={"http.method": method, "http.status_code": status_holder["code"]})
        except BaseException as exc:
            self.client.log(uri=uri, status="failed", log_type="error", run_id=run_id, causation_id=plan_id, actor=actor, summary=f"{method} failed: {exc}", metadata={"http.method": method, "error": str(exc)[:200]})
            raise


class UriBusClient:
    """Reusable, opt-in, fail-open UriBus producer shared across projects."""

    def __init__(self, config: UriBusConfig) -> None:
        self.config = config
        self._lock = threading.Lock()
        self._store: Any | None = None
        self._sensor_last: dict[str, float] = {}
        self.emitted_count = 0
        self.dropped_count = 0

    @classmethod
    def from_env(cls, service: str, repository: str, *, env_prefix: str = "", default_actor: str | None = None) -> "UriBusClient":
        return cls(resolve_uribus_config(service, repository, env_prefix=env_prefix, default_actor=default_actor))

    @property
    def enabled(self) -> bool:
        return self.config.enabled

    def health_summary(self) -> dict[str, Any]:
        """Privacy-safe status summary without filesystem paths or secrets."""
        sinks = [name for name, active in (("urtlog_store", bool(self.config.state_dir)), ("jsonl", bool(self.config.jsonl_dir)), ("http_dsl", bool(self.config.url))) if active]
        return {
            "schema": SCHEMA_BRIDGE_PROFILE,
            "enabled": self.enabled,
            "service": self.config.service,
            "repository": self.config.repository,
            "sinks": sinks,
            "emitted_count": self.emitted_count,
            "dropped_count": self.dropped_count,
        }

    def _deliver(self, record: dict[str, Any]) -> bool:
        delivered = False
        if self.config.state_dir and (store_cls := _store_class()) is not None:
            try:
                from urtlog.dsl import UrtEventRecord

                with self._lock:
                    if self._store is None:
                        target = Path(self.config.state_dir).expanduser()
                        target.mkdir(parents=True, exist_ok=True)
                        self._store = store_cls(target)
                    self._store.append(UrtEventRecord.from_dict(record))
                delivered = True
            except Exception:  # noqa: BLE001
                pass
        if self.config.jsonl_dir:
            try:
                out_dir = Path(self.config.jsonl_dir).expanduser()
                out_dir.mkdir(parents=True, exist_ok=True)
                line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
                with self._lock, (out_dir / f"{self.config.service}-uribus.jsonl").open("a", encoding="utf-8", newline="\n") as fh:
                    fh.write(line)
                delivered = True
            except Exception:  # noqa: BLE001
                pass
        if self.config.url:
            def _send() -> bool:
                try:
                    return _post_dsl_http(self.config.url, record["dsl"], str(record.get("actor") or self.config.default_actor), self.config.timeout_seconds)  # type: ignore[arg-type]
                except Exception:  # noqa: BLE001
                    return False
            if self.config.async_http:
                threading.Thread(target=_send, daemon=True).start()
                delivered = True
            else:
                delivered = _send() or delivered
        with self._lock:
            if delivered:
                self.emitted_count += 1
            else:
                self.dropped_count += 1
        return delivered

    def emit(self, *, kind: str, uri: str, **kwargs: Any) -> dict[str, Any] | None:
        if not self.enabled:
            return None
        rec = build_uribus_record(
            kind=kind,
            uri=uri,
            source=str(kwargs.pop("source", self.config.service)),
            repository=str(kwargs.pop("repository", self.config.repository)),
            actor=str(kwargs.pop("actor", None) or self.config.default_actor),
            **kwargs,
        )
        self._deliver(rec)
        return rec

    def plan(self, uri: str, **kwargs: Any) -> dict[str, Any] | None:
        return self.emit(kind="intent", uri=uri, **kwargs)

    def log(self, uri: str, **kwargs: Any) -> dict[str, Any] | None:
        return self.emit(kind="log", uri=uri, **kwargs)

    def template(self, uri: str, **kwargs: Any) -> dict[str, Any] | None:
        return self.emit(kind="template", uri=uri, **kwargs)

    def trigger(self, uri: str, **kwargs: Any) -> dict[str, Any] | None:
        return self.emit(kind="trigger", uri=uri, **kwargs)

    def sensor(self, uri: str, *, min_interval_s: float = 0.0, **kwargs: Any) -> dict[str, Any] | None:
        if not self.enabled:
            return None
        if min_interval_s > 0.0:
            now = time.monotonic()
            with self._lock:
                prev = self._sensor_last.get(uri)
                if prev is not None and (now - prev) < min_interval_s:
                    return None
                self._sensor_last[uri] = now
        return self.emit(kind="sensor", uri=uri, **kwargs)

    def _begin_op(self, uri: str, *, actor: str | None, inputs: Iterable[str], run_id: str | None, summary: str, metadata: dict[str, Any] | None) -> _OperationHandle:
        rid = run_id or f"run-{int(time.time() * 1_000_000)}"
        rec = self.plan(uri, actor=actor, inputs=inputs, run_id=rid, summary=summary or f"PLAN {uri}", metadata=metadata)
        return _OperationHandle(plan_id=rec["event_id"] if rec else None, run_id=rid, metadata=dict(metadata or {}))

    def _finish_op(self, uri: str, handle: _OperationHandle, *, actor: str | None, summary: str, exc: BaseException | None, emit_trigger_on_error: bool) -> None:
        if exc is None:
            self.log(uri, status="succeeded", actor=actor, run_id=handle.run_id, causation_id=handle.plan_id, outputs=handle.outputs, summary=summary or f"Completed {uri}", metadata=handle.metadata)
            return
        self.log(uri, status="failed", log_type="error", actor=actor, run_id=handle.run_id, causation_id=handle.plan_id, summary=f"Failed {uri}: {exc}", metadata={**handle.metadata, "error": str(exc)[:300]})
        if emit_trigger_on_error:
            self.trigger(uri, status="fired", actor=actor, run_id=handle.run_id, causation_id=handle.plan_id, summary=f"Error trigger for {uri}")

    @contextmanager
    def operation(self, uri: str, *, actor: str | None = None, inputs: Iterable[str] = (), run_id: str | None = None, summary: str = "", metadata: dict[str, Any] | None = None, emit_trigger_on_error: bool = False) -> Iterator[_OperationHandle]:
        handle = self._begin_op(uri, actor=actor, inputs=inputs, run_id=run_id, summary=summary, metadata=metadata)
        try:
            yield handle
        except BaseException as exc:
            self._finish_op(uri, handle, actor=actor, summary=summary, exc=exc, emit_trigger_on_error=emit_trigger_on_error)
            raise
        self._finish_op(uri, handle, actor=actor, summary=summary, exc=None, emit_trigger_on_error=emit_trigger_on_error)

    @asynccontextmanager
    async def aoperation(self, uri: str, *, actor: str | None = None, inputs: Iterable[str] = (), run_id: str | None = None, summary: str = "", metadata: dict[str, Any] | None = None, emit_trigger_on_error: bool = False) -> AsyncIterator[_OperationHandle]:
        handle = self._begin_op(uri, actor=actor, inputs=inputs, run_id=run_id, summary=summary, metadata=metadata)
        try:
            yield handle
        except BaseException as exc:
            self._finish_op(uri, handle, actor=actor, summary=summary, exc=exc, emit_trigger_on_error=emit_trigger_on_error)
            raise
        self._finish_op(uri, handle, actor=actor, summary=summary, exc=None, emit_trigger_on_error=emit_trigger_on_error)

    def run_command(self, argv: Sequence[str], *, uri: str, actor: str | None = None, cwd: str | Path | None = None, timeout: float | None = None) -> subprocess.CompletedProcess[str]:
        """Run a subprocess (`shell=False`) framed in `PLAN -> LOG`."""
        with self.operation(uri, actor=actor, summary=f"exec {argv[0] if argv else 'cmd'}", metadata={"argc": len(argv)}) as op:
            proc = subprocess.run(list(argv), cwd=cwd, timeout=timeout, text=True, capture_output=True, check=False)
            op.set_metadata("returncode", proc.returncode)
            if proc.returncode != 0:
                self.log(uri, status="failed", log_type="error", actor=actor, run_id=op.run_id, causation_id=op.plan_id, metadata={"returncode": proc.returncode, "stderr": redact_secrets(proc.stderr[:300])})
                return proc
            return proc

    def install_asgi(self, app: Any, *, mutating_only: bool = True, exclude_paths: Sequence[str] = ("/health", "/api/v1/health", "/api/v3/health", "/metrics"), actor_header: str = "x-connect-role") -> Any:
        """Install `UriBusAsgiMiddleware` on a FastAPI/Starlette/ASGI app."""
        if hasattr(app, "add_middleware"):
            app.add_middleware(UriBusAsgiMiddleware, client=self, mutating_only=mutating_only, exclude_paths=exclude_paths, actor_header=actor_header)
            return app
        return UriBusAsgiMiddleware(app, client=self, mutating_only=mutating_only, exclude_paths=exclude_paths, actor_header=actor_header)

    def close(self) -> None:
        with self._lock:
            store, self._store = self._store, None
        if store is not None:
            try:
                store.close()
            except Exception:  # noqa: BLE001
                pass


def flush_jsonl_to_uribus(jsonl_path: str | Path, *, url: str | None = None, state_dir: str | Path | None = None, timeout: float = 2.0, truncate_on_success: bool = False) -> dict[str, int]:
    """Flush buffered JSONL UriBus records into live HTTP `/v1/events/dsl` and/or `UrtLogStore`."""
    src = Path(jsonl_path).expanduser()
    if not src.is_file():
        return {"read": 0, "flushed": 0, "failed": 0}
    target_url = _sanitize_http_url(url) if url else None
    store_cls = _store_class() if state_dir else None
    store = None
    if store_cls is not None and state_dir:
        Path(state_dir).expanduser().mkdir(parents=True, exist_ok=True)
        store = store_cls(Path(state_dir).expanduser())
    read_cnt = flushed = failed = 0
    try:
        from urtlog.dsl import UrtEventRecord
    except ImportError:
        UrtEventRecord = None  # type: ignore[assignment,misc]
    try:
        for raw_line in src.read_text(encoding="utf-8").splitlines():
            if not raw_line.strip():
                continue
            read_cnt += 1
            try:
                rec = json.loads(raw_line)
                ok = True
                if store is not None and UrtEventRecord is not None:
                    store.append(UrtEventRecord.from_dict(rec))
                if target_url:
                    ok = _post_dsl_http(target_url, rec["dsl"], str(rec.get("actor") or "uribus:flush"), timeout)
                if ok:
                    flushed += 1
                else:
                    failed += 1
            except Exception:  # noqa: BLE001
                failed += 1
        if truncate_on_success and failed == 0 and read_cnt > 0:
            src.write_text("", encoding="utf-8")
    finally:
        if store is not None:
            store.close()
    return {"read": read_cnt, "flushed": flushed, "failed": failed}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="uribus-client", description="Reusable UriBus SDK onboarding & flush CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("status", "smoke", "snippet"):
        sp = sub.add_parser(name)
        sp.add_argument("--service", default="app" if name == "status" else None, required=name != "status")
        sp.add_argument("--repo", default="maskservice/app" if name == "status" else None, required=name != "status")
        sp.add_argument("--env-prefix", default="")
    p_fl = sub.add_parser("flush")
    p_fl.add_argument("jsonl_path")
    p_fl.add_argument("--url", default="")
    p_fl.add_argument("--state-dir", default="")
    p_fl.add_argument("--truncate", action="store_true")
    args = parser.parse_args(list(argv) if argv is not None else None)

    def _do_status() -> dict[str, Any]:
        return UriBusClient.from_env(args.service, args.repo, env_prefix=args.env_prefix).health_summary()

    def _do_smoke() -> dict[str, Any]:
        client = UriBusClient.from_env(args.service, args.repo, env_prefix=args.env_prefix)
        with client.operation(f"proc://{client.config.service}/smoke/check", summary="UriBus client smoke") as op:
            plan_id = op.plan_id
        return {**client.health_summary(), "plan_id": plan_id}

    def _do_flush() -> dict[str, Any]:
        return flush_jsonl_to_uribus(args.jsonl_path, url=args.url or None, state_dir=args.state_dir or None, truncate_on_success=bool(args.truncate))

    def _do_snippet() -> dict[str, Any]:
        pfx = f"{args.env_prefix.strip('_').upper()}_" if args.env_prefix.strip("_") else f"{_clean_seg(args.service).upper().replace('-', '_')}_"
        return {
            "python": f"from urtlog.uribus_client import UriBusClient\nclient = UriBusClient.from_env({args.service!r}, {args.repo!r}, env_prefix={args.env_prefix or pfx.rstrip('_')!r})\nclient.install_asgi(app)",
            "env": [f"{pfx}URIBUS_ENABLED=1", f"{pfx}URIBUS_URL=<URIBUS_GATEWAY_URL>", "URTLOG_STATE_DIR=/var/lib/uribus"],
        }

    out = {"status": _do_status, "smoke": _do_smoke, "flush": _do_flush, "snippet": _do_snippet}[args.cmd]()
    sys.stdout.write(json.dumps(out, indent=2, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
