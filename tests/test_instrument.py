"""Layer adapters: function/class, HTTP server (stdlib + WSGI), HTTP client, CLI, sinks and bridge kernel."""
from __future__ import annotations

import asyncio
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import sys
import threading
import time

import pytest

from urtlog import AccessContext, UrtClient, UrtLogStore, parse_dsl_line
from urtlog import bridge_kernel as bk
from urtlog.instrument import (
    UrtRecorder,
    UrtWsgiMiddleware,
    command_uri,
    dsl_sink,
    function_uri,
    http_request,
    instrument_http_handler,
    jsonl_sink,
    main,
    ni_from_sha256,
    run_command,
    sanitize_url,
    trace_methods,
    traced,
)

CTX = AccessContext(principal="tester", roles=frozenset({"admin"}), max_sensitivity="secret")


def ni(data: bytes) -> str:
    return ni_from_sha256(hashlib.sha256(data).digest())


# ---------------------------------------------------------------- functions & classes
def test_traced_function_records_interval_status_and_nesting():
    rec, out = UrtRecorder.memory(source="unit")

    @traced(rec, digest_args=True, digest_result=True)
    def inner(x: int) -> int:
        return x * 2

    @traced(rec)
    def outer(x: int) -> int:
        return inner(x) + 1

    assert outer(4) == 9
    assert [r.uri.raw for r in out] == [function_uri(inner), function_uri(outer)]
    inner_rec, outer_rec = out
    assert inner_rec.parent_run_id == outer_rec.run_id and outer_rec.parent_run_id is None
    assert inner_rec.status == "succeeded" and inner_rec.urt.urt_kind == "interval"
    assert inner_rec.inputs[0].urn == ni(b'{"args":[4],"kwargs":{}}')
    assert inner_rec.outputs[0].urn == ni(b"8")
    assert outer_rec.inputs == () and outer_rec.outputs == ()  # digests are opt-in
    assert outer_rec.uri.scheme == "py" and outer_rec.op_path.endswith("/outer")


def test_traced_failure_async_and_disabled_factory():
    rec, out = UrtRecorder.memory()

    @traced(rec)
    def boom() -> None:
        raise RuntimeError("secret-value")

    with pytest.raises(RuntimeError):
        boom()
    assert out[-1].status == "failed" and out[-1].metadata["error.type"] == "RuntimeError"
    assert "secret-value" not in json.dumps(out[-1].to_dict())

    @traced(rec)
    async def coro(v: int) -> int:
        await asyncio.sleep(0)
        return v

    assert asyncio.run(coro(3)) == 3 and out[-1].status == "succeeded"

    active: list[UrtRecorder | None] = [None]

    @traced(lambda: active[0])
    def late() -> str:
        return "ok"

    assert late() == "ok" and len(out) == 2  # factory returned None -> untraced
    active[0] = rec
    late()
    assert len(out) == 3


def test_trace_methods_covers_public_static_and_class_methods():
    rec, out = UrtRecorder.memory()

    @trace_methods(rec)
    class Service:
        def run(self) -> int:
            return self._helper()

        def _helper(self) -> int:
            return 1

        @staticmethod
        def ping() -> str:
            return "pong"

        @classmethod
        def build(cls) -> "Service":
            return cls()

    assert Service.build().run() == 1 and Service.ping() == "pong"
    actions = [r.uri.action for r in out]
    assert actions == ["build", "run", "ping"]  # private _helper untraced


# ---------------------------------------------------------------- HTTP server + client
class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *_: object) -> None:
        pass

    def _reply(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path.startswith("/v1/tickets/"):
            self._reply(200, {"id": path.rsplit("/", 1)[-1]})
        else:
            self._reply(404, {"error": "not found"})

    def do_POST(self) -> None:
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self._reply(201, {"echo": json.loads(raw)})


@pytest.fixture()
def http_server():
    rec, out = UrtRecorder.memory(source="srv")
    route = lambda method, path: "/v1/tickets/{id}" if path.startswith("/v1/tickets/") else path  # noqa: E731
    handler = instrument_http_handler(_Handler, rec, route=route, base_url="http://api.local")
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", out
    finally:
        server.shutdown()
        server.server_close()


def test_http_server_and_client_record_url_request_response_status(http_server):
    base, server_out = http_server
    client_rec, client_out = UrtRecorder.memory(source="cli")

    ok = http_request(client_rec, f"{base}/v1/tickets/42?sig=SENSITIVE")
    assert ok.status == 200 and ok.json() == {"id": "42"}
    created = http_request(client_rec, f"{base}/v1/notes", method="POST", data={"t": 1})
    assert created.status == 201
    missing = http_request(client_rec, f"{base}/nope")
    assert missing.status == 404

    # client side: URL sanitized, request/response digests, HTTP status mapping
    c_get, c_post, c_404 = client_out
    assert c_get.uri.raw.endswith("/v1/tickets/42") and "SENSITIVE" not in json.dumps(c_get.to_dict())
    assert c_post.inputs[0].urn == ni(b'{"t":1}') and c_post.outputs[0].urn == ni(created.body)
    assert [c.status for c in client_out] == ["succeeded", "succeeded", "failed"]
    assert c_404.metadata["http.status_code"] == 404 and c_404.metadata["layer"] == "http.client"

    # server side: records are emitted after the response is flushed, so wait for them
    deadline = time.monotonic() + 5
    while len(server_out) < 3 and time.monotonic() < deadline:
        time.sleep(0.01)
    by_code = {r.metadata["http.status_code"]: r for r in server_out}
    s_get, s_post, s_404 = by_code[200], by_code[201], by_code[404]
    assert s_get.uri.raw == "http://api.local/v1/tickets/{id}"
    assert s_get.metadata["http.method"] == "GET" and s_get.metadata["http.status_code"] == 200
    assert s_post.inputs[0].urn == c_post.inputs[0].urn
    assert s_post.outputs[0].urn == c_post.outputs[0].urn  # headers excluded from body digest
    assert s_404.status == "failed"


def test_wsgi_middleware_records_request_and_streamed_response():
    rec, out = UrtRecorder.memory(source="wsgi")

    def app(environ, start_response):
        body = environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0))
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"got:", body]

    wrapped = UrtWsgiMiddleware(app, rec)
    environ = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": "/hook",
        "QUERY_STRING": "k=SECRET",
        "HTTP_HOST": "svc.local",
        "wsgi.url_scheme": "https",
        "CONTENT_LENGTH": "5",
        "wsgi.input": io.BytesIO(b"hello"),
    }
    chunks = list(wrapped(environ, lambda status, headers: None))
    assert b"".join(chunks) == b"got:hello"
    (r,) = out
    assert r.uri.raw == "https://svc.local/hook" and r.status == "succeeded"
    assert r.inputs[0].urn == ni(b"hello") and r.outputs[0].urn == ni(b"got:hello")


# ---------------------------------------------------------------- CLI / shell
def test_run_command_records_exit_status_and_hides_argv():
    rec, out = UrtRecorder.memory(source="shell")
    ok = run_command(rec, [sys.executable, "-c", "print('hi')"])
    assert ok.returncode == 0 and ok.stdout == b"hi\n"
    bad = run_command(rec, [sys.executable, "-c", "import sys; sys.exit(3)", "--auth=SENSITIVE"])
    assert bad.returncode == 3
    r_ok, r_bad = out
    assert r_ok.status == "succeeded" and r_ok.outputs[0].urn == ni(b"hi\n")
    assert r_bad.status == "failed" and r_bad.metadata["exit_code"] == 3
    assert "SENSITIVE" not in json.dumps(r_bad.to_dict())
    assert command_uri(["git", "status", "--short"]) == "cli://local/git/status"
    assert command_uri(["/usr/bin/curl", "https://x"]) == "cli://local/curl"


def test_cli_main_writes_dsl_line_parseable_into_store(tmp_path):
    dsl_file = tmp_path / "calls.dsl"
    code = main(["exec", "--source", "bash", "--dsl", str(dsl_file), "--", sys.executable, "-c", "pass"])
    assert code == 0
    line = dsl_file.read_text().strip()
    assert line.startswith("LOG URT(") and "STATUS(succeeded)" in line
    record = parse_dsl_line(line, source="bash")
    store = UrtLogStore(tmp_path / "state")
    try:
        assert store.append(record)
        rows = store.query(CTX, uri_scheme="cli")
        assert len(rows) == 1
    finally:
        store.close()
    assert main(["exec", "--dsl", str(dsl_file), "--", sys.executable, "-c", "raise SystemExit(5)"]) == 5
    assert "STATUS(failed)" in dsl_file.read_text().splitlines()[-1]


# ---------------------------------------------------------------- store, vault, sinks, env
def test_client_store_vault_capture_and_query_by_layer(tmp_path):
    with UrtClient(tmp_path / "state", source="heyasa.rest", repository="heyasa/heyasa") as client:
        rec = UrtRecorder.for_client(client, capture_payloads=True)
        with rec.call("https://api.local/v1/chat", layer="http.client", request={"q": "hi"}) as scope:
            scope.set_response({"a": "hello"}, status="succeeded")
        rows = client.store.query(CTX, op_prefix="op/https/api.local/")
        assert len(rows) == 1
        stored = rows[0]
        assert stored["inputs"][0]["urn"].startswith("urn:uritime:call:")
        assert stored["inputs"][0]["digest"] == ni(b'{"q":"hi"}')
        payload = client.vault.get(stored["outputs"][0]["urn"], CTX)
        assert payload is not None


def test_sinks_are_failure_isolated_and_files_are_canonical(tmp_path):
    def broken(_record):
        raise OSError("disk full")

    jsonl = tmp_path / "out.jsonl"
    dsl = tmp_path / "out.dsl"
    rec = UrtRecorder([broken, jsonl_sink(jsonl), dsl_sink(dsl)], source="mesh")

    @traced(rec)
    def work() -> int:
        return 1

    assert work() == 1  # telemetry failure never reaches the caller
    assert rec.dropped == 1 and rec.emitted == 0
    row = json.loads(jsonl.read_text())
    assert row["schema"] == "uritime.urtlog.record/v2" and row["status"] == "succeeded"
    assert parse_dsl_line(dsl.read_text().strip()).uri.raw == row["uri"]["raw"]


def test_from_env_is_fail_closed(monkeypatch, tmp_path):
    monkeypatch.delenv("URTLOG_STATE_DIR", raising=False)
    rec = UrtRecorder.from_env(source="x")
    assert not rec.enabled and rec.record_call(uri="py://m/f", start_us=1, end_us=2, status="succeeded") is None
    monkeypatch.setenv("URTLOG_STATE_DIR", str(tmp_path / "s"))
    rec = UrtRecorder.from_env(source="x")
    try:
        assert rec.enabled
        assert rec.record_call(uri="py://m/f", start_us=1, end_us=2, status="succeeded") is not None
    finally:
        rec.close()


def test_sanitize_url_and_function_uri():
    assert sanitize_url("HTTPS://u:p@Example.COM:8443/a b,(c)?x=1#f") == "https://example.com:8443/a%20b%2C%28c%29"
    assert function_uri(test_sanitize_url_and_function_uri) == "py://test_instrument/test_sanitize_url_and_function_uri"


# ---------------------------------------------------------------- bridge kernel
def test_bridge_kernel_slice_budget_and_health(monkeypatch, tmp_path):
    assert bk.clamp_slice_budget(10) == 128 and bk.clamp_slice_budget(99999) == 1024
    assert bk.clamp_slice_budget(True) == 600 and bk.clamp_slice_budget("x") == 600
    rows = [{"address": f"proc://svc/p/a{i}", "description": "d" * 90, "revision": "r1"} for i in range(20)]
    sliced = bk.build_decision_slice(rows, max_bytes=600, extra={"enabled": True})
    assert sliced["truncated"] and bk.json_utf8_size(sliced) <= 600 and sliced["enabled"] is True
    single = bk.build_decision_slice(rows, urn="proc://svc/p/a3")
    assert [i["addr"] for i in single["items"]] == ["proc://svc/p/a3"] and single["mode"] == "single-urn"
    monkeypatch.delenv("URTLOG_STATE_DIR", raising=False)
    assert bk.bridge_health_summary()["enabled"] is False
    assert bk.fetch_decision_slice(source="t", repository="t/t") is None
    health = bk.bridge_health_summary(tmp_path)
    assert health["enabled"] and health["execution_allowed"] is False
    assert bk.fetch_decision_slice(source="t", repository="t/t", state_dir=tmp_path, text="x") is not None
