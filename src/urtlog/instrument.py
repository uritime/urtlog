"""Layer-agnostic instrumentation: every call is one URT/URI/URN_IN/URN_OUT/STATUS record.

The same 4-tuple that ``LOG`` lines use for jobs maps onto any call boundary:

=============  ======================  ====================  ====================  =================
Layer          URT (time)              URI (operation)       URN_IN                URN_OUT / STATUS
=============  ======================  ====================  ====================  =================
HTTP server    request start..end      route URL (no query)  request body digest   response digest,
                                                                                   2xx/3xx=succeeded
HTTP client    request start..end      target URL            request body digest   response digest
CLI / shell    process start..exit     ``cli://host/prog``   argv(+stdin) digest   stdout digest,
                                                                                   exit 0=succeeded
Function       call start..return      ``py://module/qual``  args digest (opt-in)  result digest
=============  ======================  ====================  ====================  =================

Privacy defaults: payloads are recorded only as RFC 6920 ``ni:///sha-256;...``
digests; query strings, userinfo, fragments, headers and argv beyond a strict
subcommand token never reach the record. Payload bodies are stored only when the
recorder is built with ``capture_payloads=True`` on a ``UrtClient`` (content goes to
the ACL-guarded ``UrnVault``, never to the event index).

Recording is telemetry: ``UrtRecorder.emit`` never raises into the host. Nested
calls inherit ``parent_run_id`` through a ``ContextVar`` so an HTTP request that
runs a CLI command that calls a function forms one call tree.
"""
from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
from contextvars import ContextVar
import functools
import hashlib
import inspect
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence
import uuid
from urllib.parse import urlsplit, urlunsplit
import urllib.error
import urllib.request

from .bridge_kernel import STATE_DIR_ENV, now_us, resolve_state_dir
from .dsl import Custody, DataRef, OperationUri, UrtEventRecord, UrtTime

Sink = Callable[[UrtEventRecord], Any]

_current_run: ContextVar[str | None] = ContextVar("urtlog_current_run", default=None)
_SUBCOMMAND_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_SEG_RE = re.compile(r"[^A-Za-z0-9._~-]+")


# --------------------------------------------------------------------------- digests
def ni_from_sha256(digest: bytes) -> str:
    return "ni:///sha-256;" + base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def _to_bytes(payload: Any) -> bytes:
    if payload is None:
        return b""
    if isinstance(payload, (bytes, bytearray, memoryview)):
        return bytes(payload)
    if isinstance(payload, str):
        return payload.encode("utf-8")
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=repr).encode("utf-8")


class _StreamDigest:
    """Incremental sha-256 + byte counter for streamed request/response bodies."""

    def __init__(self) -> None:
        self._h = hashlib.sha256()
        self.size = 0

    def update(self, chunk: bytes) -> None:
        if chunk:
            self._h.update(chunk)
            self.size += len(chunk)

    def ref(self, role: str, sensitivity: str) -> DataRef | None:
        if not self.size:
            return None
        ni = ni_from_sha256(self._h.digest())
        return DataRef(urn=ni, role=role, digest=ni, sensitivity=sensitivity)


# --------------------------------------------------------------------------- URIs
def sanitize_url(url: str) -> str:
    """Drop userinfo, query string and fragment; keep scheme, host[:port] and path."""
    parts = urlsplit(url.strip())
    host = parts.hostname or "local"
    netloc = f"{host}:{parts.port}" if parts.port else host
    path = (parts.path or "/").replace(" ", "%20").replace(",", "%2C").replace("(", "%28").replace(")", "%29")
    return urlunsplit((parts.scheme.lower() or "http", netloc.lower(), path, "", ""))


def function_uri(func: Callable[..., Any]) -> str:
    module = getattr(func, "__module__", None) or "local"
    qual = getattr(func, "__qualname__", None) or getattr(func, "__name__", "call")
    segs = [_SEG_RE.sub("-", s).strip("-") or "_" for s in qual.replace("<locals>", "").split(".") if s]
    return f"py://{_SEG_RE.sub('-', module).lower()}/{'/'.join(segs) or 'call'}"


def command_uri(argv: Sequence[str], *, host: str | None = None, subcommand: bool = True) -> str:
    prog = Path(str(argv[0])).name if argv else "unknown"
    prog_seg = _SEG_RE.sub("-", prog).strip("-") or "unknown"
    uri = f"cli://{(host or 'local').lower()}/{prog_seg}"
    if subcommand and len(argv) > 1 and _SUBCOMMAND_RE.fullmatch(str(argv[1])):
        uri += f"/{argv[1]}"
    return uri


def http_status_to_urt(code: int | None) -> str:
    if code is None:
        return "unknown"
    return "succeeded" if 100 <= int(code) < 400 else "failed"


# --------------------------------------------------------------------------- sinks
def store_sink(store: Any) -> Sink:
    return store.append


def jsonl_sink(path: str | Path) -> Sink:
    """Append canonical ``uritime.urtlog.record/v2`` JSON lines (ingestible by any language)."""
    target = Path(path)
    lock = threading.Lock()

    def _write(record: UrtEventRecord) -> None:
        line = json.dumps(record.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        with lock:
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    return _write


def dsl_sink(path: str | Path) -> Sink:
    """Append human-readable ``LOG URT(...) URI(...) URN_IN(...) URN_OUT(...) STATUS(...)`` lines."""
    target = Path(path)
    lock = threading.Lock()

    def _write(record: UrtEventRecord) -> None:
        with lock:
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("a", encoding="utf-8") as fh:
                fh.write(record.to_dsl() + "\n")

    return _write


# --------------------------------------------------------------------------- recorder
class UrtRecorder:
    """Builds call records and hands them to one or more sinks; a disabled recorder is a no-op."""

    def __init__(
        self,
        sinks: Iterable[Sink] = (),
        *,
        source: str = "instrument",
        repository: str | None = None,
        actor: str = "system",
        sensitivity: str = "internal",
        vault: Any = None,
        capture_payloads: bool = False,
    ) -> None:
        self.sinks = list(sinks)
        self.source = source
        self.repository = repository
        self.actor = actor
        self.sensitivity = sensitivity
        self.vault = vault
        self.capture_payloads = bool(capture_payloads and vault is not None)
        self.emitted = 0
        self.dropped = 0
        self._client: Any = None

    # constructors ------------------------------------------------------------
    @classmethod
    def disabled(cls, **kwargs: Any) -> "UrtRecorder":
        return cls((), **kwargs)

    @classmethod
    def memory(cls, **kwargs: Any) -> tuple["UrtRecorder", list[UrtEventRecord]]:
        records: list[UrtEventRecord] = []
        return cls((records.append,), **kwargs), records

    @classmethod
    def for_client(cls, client: Any, *, capture_payloads: bool = False, **kwargs: Any) -> "UrtRecorder":
        kwargs.setdefault("source", client.source)
        kwargs.setdefault("repository", client.repository)
        return cls((store_sink(client.store),), vault=client.vault, capture_payloads=capture_payloads, **kwargs)

    @classmethod
    def from_env(cls, *, env_var: str = STATE_DIR_ENV, capture_payloads: bool = False, **kwargs: Any) -> "UrtRecorder":
        """Fail-closed opt-in: returns a disabled recorder unless ``URTLOG_STATE_DIR`` is set."""
        target = resolve_state_dir(None, env_var=env_var)
        if target is None:
            return cls.disabled(**kwargs)
        try:
            from .sdk import UrtClient

            client = UrtClient(target, source=kwargs.get("source", "instrument"), repository=kwargs.get("repository"))
        except Exception:  # noqa: BLE001 - telemetry must never break the host
            return cls.disabled(**kwargs)
        rec = cls.for_client(client, capture_payloads=capture_payloads, **kwargs)
        rec._client = client
        return rec

    @property
    def enabled(self) -> bool:
        return bool(self.sinks)

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    # emission ----------------------------------------------------------------
    def emit(self, record: UrtEventRecord) -> bool:
        if not self.sinks:
            return False
        ok = True
        for sink in self.sinks:
            try:
                sink(record)
            except Exception:  # noqa: BLE001 - never propagate telemetry failures
                ok = False
        if ok:
            self.emitted += 1
        else:
            self.dropped += 1
        return ok

    def payload_ref(self, payload: Any, *, role: str, run_id: str, sensitivity: str | None = None) -> DataRef | None:
        raw = _to_bytes(payload)
        if not raw:
            return None
        sens = sensitivity or self.sensitivity
        ni = ni_from_sha256(hashlib.sha256(raw).digest())
        if self.capture_payloads:
            urn = f"urn:uritime:call:{run_id}:{role}"
            try:
                self.vault.put(urn, raw, sensitivity=sens, owner_principal=self.actor, media_type="application/octet-stream")
                return DataRef(urn=urn, role=role, digest=ni, sensitivity=sens)
            except Exception:  # noqa: BLE001 - fall back to digest-only reference
                pass
        return DataRef(urn=ni, role=role, digest=ni, sensitivity=sens)

    def record_call(
        self,
        *,
        uri: str,
        start_us: int,
        end_us: int,
        status: str,
        inputs: Sequence[DataRef | None] = (),
        outputs: Sequence[DataRef | None] = (),
        run_id: str | None = None,
        parent_run_id: str | None = None,
        layer: str = "call",
        summary: str = "",
        metadata: Mapping[str, Any] | None = None,
        sensitivity: str | None = None,
    ) -> UrtEventRecord | None:
        if not self.enabled:
            return None
        run = run_id or new_run_id()
        sens = sensitivity or self.sensitivity
        end = max(end_us, start_us + 1)
        try:
            record = UrtEventRecord(
                event_id=f"ins-{run}",
                kind="log",
                source=self.source,
                urt=UrtTime(at_us=start_us, start_us=start_us, end_us=end),
                uri=OperationUri.parse(uri),
                inputs=tuple(r for r in inputs if r is not None),
                outputs=tuple(r for r in outputs if r is not None),
                status=status,
                repository=self.repository,
                actor=self.actor,
                sensitivity=sens,
                owner_principal=self.actor,
                run_id=run,
                parent_run_id=parent_run_id,
                stage="completed",
                log_type="summary" if status == "succeeded" else "error",
                summary=summary or f"{layer} {uri} {status}",
                metadata={"layer": layer, "duration_ms": round((end - start_us) / 1000, 3), **dict(metadata or {})},
                custody=Custody(commissioned_by=self.actor, executed_by=self.actor),
            )
        except ValueError:
            self.dropped += 1
            return None
        return record if self.emit(record) else None

    @contextmanager
    def call(
        self,
        uri: str,
        *,
        layer: str = "call",
        request: Any = None,
        sensitivity: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> Iterator["CallScope"]:
        """Generic scope: ``with rec.call(uri, request=body) as c: c.set_response(out, status=...)``."""
        scope = CallScope(self, uri, layer=layer, sensitivity=sensitivity, metadata=metadata)
        if request is not None:
            scope.set_request(request)
        token = _current_run.set(scope.run_id)
        try:
            yield scope
        except BaseException as exc:
            scope.fail(exc)
            raise
        finally:
            _current_run.reset(token)
            scope.finish()


def new_run_id() -> str:
    return uuid.uuid4().hex[:16]


def current_run_id() -> str | None:
    return _current_run.get()


class CallScope:
    """Mutable state of one in-flight call; ``finish()`` emits exactly one record."""

    def __init__(
        self,
        recorder: UrtRecorder,
        uri: str,
        *,
        layer: str,
        sensitivity: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self.recorder = recorder
        self.uri = uri
        self.layer = layer
        self.sensitivity = sensitivity
        self.run_id = new_run_id()
        self.parent_run_id = _current_run.get()
        self.start_us = now_us()
        self.status: str | None = None
        self.inputs: list[DataRef | None] = []
        self.outputs: list[DataRef | None] = []
        self.metadata: dict[str, Any] = dict(metadata or {})
        self.summary = ""
        self._done = False

    def set_request(self, payload: Any) -> None:
        if self.recorder.enabled:
            self.inputs.append(self.recorder.payload_ref(payload, role="request", run_id=self.run_id, sensitivity=self.sensitivity))

    def set_response(self, payload: Any = None, *, status: str | None = None) -> None:
        if payload is not None and self.recorder.enabled:
            self.outputs.append(self.recorder.payload_ref(payload, role="response", run_id=self.run_id, sensitivity=self.sensitivity))
        if status is not None:
            self.status = status

    def add_ref(self, ref: DataRef | None, *, output: bool) -> None:
        (self.outputs if output else self.inputs).append(ref)

    def fail(self, exc: BaseException) -> None:
        self.status = "canceled" if isinstance(exc, (KeyboardInterrupt, SystemExit)) else "failed"
        self.metadata["error.type"] = type(exc).__name__
        self.summary = f"{self.layer} {self.uri} {type(exc).__name__}"

    def finish(self) -> UrtEventRecord | None:
        if self._done:
            return None
        self._done = True
        return self.recorder.record_call(
            uri=self.uri,
            start_us=self.start_us,
            end_us=now_us(),
            status=self.status or "succeeded",
            inputs=self.inputs,
            outputs=self.outputs,
            run_id=self.run_id,
            parent_run_id=self.parent_run_id,
            layer=self.layer,
            summary=self.summary,
            metadata=self.metadata,
            sensitivity=self.sensitivity,
        )


def _resolve(recorder: UrtRecorder | Callable[[], UrtRecorder | None] | None) -> UrtRecorder | None:
    if recorder is None or isinstance(recorder, UrtRecorder):
        return recorder
    return recorder()


# --------------------------------------------------------------------------- functions & classes
def traced(
    recorder: UrtRecorder | Callable[[], UrtRecorder | None] | None = None,
    *,
    uri: str | None = None,
    digest_args: bool = False,
    digest_result: bool = False,
    sensitivity: str | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorate a sync or async function so each call becomes one record.

    ``recorder`` may be a zero-argument factory, resolved on every call, so modules can
    decorate at import time and enable recording later via ``URTLOG_STATE_DIR``.
    Arguments and results are digested only when explicitly requested.
    """

    def decorate(func: Callable[..., Any]) -> Callable[..., Any]:
        op_uri = uri or function_uri(func)

        def _request(args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
            return {"args": list(args), "kwargs": kwargs} if digest_args else None

        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                rec = _resolve(recorder)
                if rec is None or not rec.enabled:
                    return await func(*args, **kwargs)
                with rec.call(op_uri, layer="function", request=_request(args, kwargs), sensitivity=sensitivity) as scope:
                    result = await func(*args, **kwargs)
                    scope.set_response(result if digest_result else None)
                    return result

            return async_wrapper

        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            rec = _resolve(recorder)
            if rec is None or not rec.enabled:
                return func(*args, **kwargs)
            with rec.call(op_uri, layer="function", request=_request(args, kwargs), sensitivity=sensitivity) as scope:
                result = func(*args, **kwargs)
                scope.set_response(result if digest_result else None)
                return result

        return wrapper

    return decorate


def trace_methods(
    recorder: UrtRecorder | Callable[[], UrtRecorder | None] | None = None,
    *,
    include: Iterable[str] | None = None,
    include_private: bool = False,
    **traced_kwargs: Any,
) -> Callable[[type], type]:
    """Class decorator tracing public methods (or exactly ``include``); dunders are never traced."""
    wanted = set(include) if include is not None else None

    def decorate(cls: type) -> type:
        for name, attr in list(vars(cls).items()):
            if name.startswith("__") or (wanted is not None and name not in wanted):
                continue
            if wanted is None and name.startswith("_") and not include_private:
                continue
            if isinstance(attr, staticmethod):
                setattr(cls, name, staticmethod(traced(recorder, **traced_kwargs)(attr.__func__)))
            elif isinstance(attr, classmethod):
                setattr(cls, name, classmethod(traced(recorder, **traced_kwargs)(attr.__func__)))
            elif inspect.isfunction(attr):
                setattr(cls, name, traced(recorder, **traced_kwargs)(attr))
        return cls

    return decorate


# --------------------------------------------------------------------------- HTTP server (stdlib)
class _HashingReader:
    def __init__(self, raw: Any, digest: _StreamDigest) -> None:
        self._raw = raw
        self._digest = digest

    def read(self, *args: Any) -> bytes:
        data = self._raw.read(*args)
        self._digest.update(data)
        return data

    def readline(self, *args: Any) -> bytes:
        data = self._raw.readline(*args)
        self._digest.update(data)
        return data

    def __getattr__(self, name: str) -> Any:
        return getattr(self._raw, name)


class _HashingWriter:
    def __init__(self, raw: Any, digest: _StreamDigest) -> None:
        self._raw = raw
        self._digest = digest
        self.body_started = False

    def write(self, data: bytes) -> Any:
        if self.body_started:
            self._digest.update(bytes(data))
        return self._raw.write(data)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._raw, name)


def instrument_http_handler(
    handler_cls: type,
    recorder: UrtRecorder | Callable[[], UrtRecorder | None],
    *,
    route: Callable[[str, str], str] | None = None,
    base_url: str = "http://local",
) -> type:
    """Subclass a ``BaseHTTPRequestHandler`` so every ``do_<METHOD>`` emits one record.

    ``route(method, path)`` may map concrete paths (``/v1/tickets/42``) onto templates
    (``/v1/tickets/{id}``) to keep ``op_path`` cardinality bounded.
    """
    methods = [n for n in dir(handler_cls) if n.startswith("do_") and callable(getattr(handler_cls, n))]
    ns: dict[str, Any] = {}

    def send_response(self: Any, code: int, message: str | None = None) -> None:
        self._urt_status = code
        handler_cls.send_response(self, code, message)

    def end_headers(self: Any) -> None:
        handler_cls.end_headers(self)
        writer = self.__dict__.get("_urt_writer")
        if writer is not None:
            writer.body_started = True

    ns["send_response"] = send_response
    ns["end_headers"] = end_headers

    def _wrap(name: str) -> Callable[..., Any]:
        original = getattr(handler_cls, name)
        verb = name[3:].upper()

        def do_method(self: Any) -> Any:
            rec = _resolve(recorder)
            if rec is None or not rec.enabled:
                return original(self)
            path = urlsplit(self.path).path or "/"
            template = route(verb, path) if route else path
            uri = sanitize_url(base_url.rstrip("/") + "/" + template.lstrip("/"))
            req_digest, resp_digest = _StreamDigest(), _StreamDigest()
            self._urt_status = None
            raw_rfile, raw_wfile = self.rfile, self.wfile
            self.rfile = _HashingReader(self.rfile, req_digest)
            self._urt_writer = _HashingWriter(self.wfile, resp_digest)
            self.wfile = self._urt_writer
            with rec.call(uri, layer="http.server", metadata={"http.method": verb}) as scope:
                try:
                    return original(self)
                finally:
                    code = self._urt_status
                    scope.metadata["http.status_code"] = code
                    scope.metadata["http.request_bytes"] = req_digest.size
                    scope.metadata["http.response_bytes"] = resp_digest.size
                    scope.add_ref(req_digest.ref("request", rec.sensitivity), output=False)
                    scope.add_ref(resp_digest.ref("response", rec.sensitivity), output=True)
                    scope.status = http_status_to_urt(code)
                    self.rfile, self.wfile, self._urt_writer = raw_rfile, raw_wfile, None

        do_method.__name__ = name
        return do_method

    for name in methods:
        ns[name] = _wrap(name)
    return type(f"Urt{handler_cls.__name__}", (handler_cls,), ns)


# --------------------------------------------------------------------------- HTTP server (WSGI)
class UrtWsgiMiddleware:
    """WSGI middleware (Flask, Django, Bottle, plain WSGI) recording one record per request."""

    def __init__(
        self,
        app: Callable[..., Any],
        recorder: UrtRecorder | Callable[[], UrtRecorder | None],
        *,
        route: Callable[[str, str], str] | None = None,
    ) -> None:
        self.app = app
        self.recorder = recorder
        self.route = route

    def __call__(self, environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        rec = _resolve(self.recorder)
        if rec is None or not rec.enabled:
            return self.app(environ, start_response)
        method = str(environ.get("REQUEST_METHOD", "GET")).upper()
        path = str(environ.get("PATH_INFO") or "/")
        template = self.route(method, path) if self.route else path
        host = str(environ.get("HTTP_HOST") or environ.get("SERVER_NAME") or "local")
        uri = sanitize_url(f"{environ.get('wsgi.url_scheme', 'http')}://{host}{template}")
        req_digest, resp_digest = _StreamDigest(), _StreamDigest()
        if environ.get("wsgi.input") is not None:
            environ["wsgi.input"] = _HashingReader(environ["wsgi.input"], req_digest)
        scope = CallScope(rec, uri, layer="http.server", metadata={"http.method": method})
        state: dict[str, Any] = {}

        def _start_response(status: str, headers: list[Any], exc_info: Any = None) -> Any:
            try:
                state["code"] = int(str(status).split(" ", 1)[0])
            except ValueError:
                state["code"] = None
            return start_response(status, headers, exc_info) if exc_info else start_response(status, headers)

        def _finish() -> None:
            code = state.get("code")
            scope.metadata.update({"http.status_code": code, "http.request_bytes": req_digest.size, "http.response_bytes": resp_digest.size})
            scope.add_ref(req_digest.ref("request", rec.sensitivity), output=False)
            scope.add_ref(resp_digest.ref("response", rec.sensitivity), output=True)
            if scope.status is None:
                scope.status = http_status_to_urt(code)
            scope.finish()

        token = _current_run.set(scope.run_id)
        try:
            body = self.app(environ, _start_response)
        except BaseException as exc:
            scope.fail(exc)
            _finish()
            raise
        finally:
            _current_run.reset(token)

        def _iterate() -> Iterator[bytes]:
            try:
                for chunk in body:
                    resp_digest.update(chunk)
                    yield chunk
            except BaseException as exc:
                scope.fail(exc)
                raise
            finally:
                if hasattr(body, "close"):
                    body.close()
                _finish()

        return _iterate()


# --------------------------------------------------------------------------- HTTP client
class HttpResult:
    def __init__(self, status: int, headers: Mapping[str, str], body: bytes) -> None:
        self.status = status
        self.headers = dict(headers)
        self.body = body

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))


def http_request(
    recorder: UrtRecorder | None,
    url: str,
    *,
    method: str = "GET",
    data: bytes | str | Mapping[str, Any] | None = None,
    headers: Mapping[str, str] | None = None,
    timeout: float = 30.0,
    opener: Callable[..., Any] = urllib.request.urlopen,
) -> HttpResult:
    """``urllib`` request recorded as URL/request/response/status; HTTP errors are returned, not raised."""
    body: bytes | None
    hdrs = dict(headers or {})
    if isinstance(data, Mapping):
        body = json.dumps(data, separators=(",", ":")).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    else:
        body = _to_bytes(data) if data is not None else None
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method.upper())
    rec = recorder if recorder is not None and recorder.enabled else UrtRecorder.disabled()
    with rec.call(sanitize_url(url), layer="http.client", request=body, metadata={"http.method": method.upper()}) as scope:
        try:
            with opener(req, timeout=timeout) as resp:
                result = HttpResult(resp.status, resp.headers, resp.read())
        except urllib.error.HTTPError as err:
            try:
                err_body = err.read() or b""
            except Exception:  # noqa: BLE001 - some HTTPError objects carry no body
                err_body = b""
            result = HttpResult(err.code, err.headers or {}, err_body)
        scope.metadata["http.status_code"] = result.status
        scope.set_response(result.body, status=http_status_to_urt(result.status))
        return result


# --------------------------------------------------------------------------- CLI / shell
def run_command(
    recorder: UrtRecorder | None,
    argv: Sequence[str],
    *,
    uri: str | None = None,
    input: bytes | str | None = None,  # noqa: A002 - mirrors subprocess.run
    host: str | None = None,
    **kwargs: Any,
) -> subprocess.CompletedProcess[Any]:
    """``subprocess.run`` recorded as command/argv-digest/stdout-digest/exit-status.

    Output is captured (``capture_output=True``) unless the caller passes ``stdout``.
    Only ``argv[0]`` and a strict lowercase subcommand token appear in the URI;
    the full argv is digested, so secrets in arguments are never written in clear.
    """
    rec = recorder if recorder is not None and recorder.enabled else UrtRecorder.disabled()
    if "stdout" not in kwargs and "capture_output" not in kwargs:
        kwargs["capture_output"] = True
    op_uri = uri or command_uri(argv, host=host)
    with rec.call(op_uri, layer="cli", request={"argv": list(map(str, argv)), "stdin": _to_bytes(input).hex()}) as scope:
        proc = subprocess.run(list(argv), input=input, **kwargs)
        scope.metadata["exit_code"] = proc.returncode
        if proc.stderr:
            scope.metadata["stderr_digest"] = ni_from_sha256(hashlib.sha256(_to_bytes(proc.stderr)).digest())
        scope.set_response(proc.stdout if proc.stdout else None, status="succeeded" if proc.returncode == 0 else "failed")
        return proc


def main(argv: Sequence[str] | None = None) -> int:
    """``python -m urtlog.instrument exec [--dsl FILE|--jsonl FILE] -- CMD ARGS...``

    Runs CMD with inherited stdio and records one call. Sinks: ``--dsl`` / ``--jsonl``
    files, otherwise ``URTLOG_STATE_DIR`` (opt-in). Exit code is CMD's exit code.
    """
    parser = argparse.ArgumentParser(prog="urtlog-instrument")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_exec = sub.add_parser("exec", help="Run a command and record it as one URT call")
    p_exec.add_argument("--source", default="cli")
    p_exec.add_argument("--uri", default=None)
    p_exec.add_argument("--dsl", default=None, help="Append a LOG DSL line to this file")
    p_exec.add_argument("--jsonl", default=None, help="Append a record/v2 JSON line to this file")
    p_exec.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = list(args.command[1:] if args.command[:1] == ["--"] else args.command)
    if not command:
        parser.error("exec requires a command after --")
    sinks: list[Sink] = []
    if args.dsl:
        sinks.append(dsl_sink(args.dsl))
    if args.jsonl:
        sinks.append(jsonl_sink(args.jsonl))
    recorder = UrtRecorder(sinks, source=args.source) if sinks else UrtRecorder.from_env(source=args.source)
    try:
        proc = run_command(recorder, command, uri=args.uri, host=socket.gethostname(), stdout=None, stderr=None)
    except FileNotFoundError:
        print(f"urtlog-instrument: command not found: {command[0]}", file=sys.stderr)
        return 127
    finally:
        recorder.close()
    return proc.returncode


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
