"""Concurrency tests for the loopback URTLog REST server."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import json
import threading
import time
import urllib.request

import pytest

from urtlog import PolyglotUriCatalog, UnifiedRegistry, UrtLogStore, UrnVault, decision
from urtlog.server import UrtServiceFacade, build_rest_server


def _get_json(url: str, *, timeout: float = 2.0) -> tuple[int, dict]:
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def _post_json(url: str, body: dict, *, timeout: float = 5.0) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def test_rest_server_daemon_threads_and_handler_timeout(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg)
        server = build_rest_server(facade, host="127.0.0.1", port=0)
        try:
            assert server.daemon_threads is True
            assert server.request_queue_size >= 128
            assert server.RequestHandlerClass.timeout == 15.0
        finally:
            server.server_close()


def test_slow_d1_decide_does_not_block_health_uribus_or_events(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    entered = threading.Event()
    release = threading.Event()

    def slow_post(_origin: str, _path: str, payload: dict, _timeout: float) -> dict:
        entered.set()
        release.wait(timeout=2.0)
        options = list(payload["questions"][0]["options"])
        probs = {k: (1.0 if k == "NO_MATCH" else 0.0) for k in options}
        return {"probabilities": {"selected_operation": probs}}

    monkeypatch.setattr(decision, "_post_loopback_json", slow_post)

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        monkeypatch.setattr(
            reg,
            "decision_candidates",
            lambda *a, **k: [
                {
                    "address": "proc://uritime/echo/v1",
                    "system": "uritime",
                    "description": "Read-only echo test operation",
                    "effects": ["pure"],
                    "revision": "sha256:" + "0" * 64,
                    "expires_at": "2099-01-01T00:00:00Z",
                    "metadata": {},
                }
            ],
        )
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, catalog=PolyglotUriCatalog())
        server = build_rest_server(facade, host="127.0.0.1", port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            with ThreadPoolExecutor(max_workers=4) as pool:
                decide_fut = pool.submit(_post_json, f"{base}/v1/decide", {"goal": "select op"}, timeout=5.0)
                assert entered.wait(timeout=2.0)

                time.sleep(0.15)
                t0 = time.monotonic()
                health_fut = pool.submit(_get_json, f"{base}/health", timeout=1.0)
                uribus_fut = pool.submit(_get_json, f"{base}/v1/uribus/status", timeout=1.0)
                events_fut = pool.submit(_get_json, f"{base}/v1/events?limit=1", timeout=1.0)

                h_code, h_body = health_fut.result(timeout=1.0)
                u_code, u_body = uribus_fut.result(timeout=1.0)
                e_code, e_body = events_fut.result(timeout=1.0)
                elapsed = time.monotonic() - t0

                assert (h_code, h_body.get("status")) == (200, "ok")
                assert (u_code, "handlers" in u_body) == (200, True)
                assert (e_code, "events" in e_body) == (200, True)
                assert elapsed < 0.35

                time.sleep(0.45)
                release.set()
                d_code, d_body = decide_fut.result(timeout=3.0)
                assert d_code == 200
                assert d_body["selected_option"] == "NO_MATCH"
        finally:
            release.set()
            server.shutdown()
            server.server_close()


def test_slow_uribus_call_decision_d1_does_not_block_metrics_sandbox_or_events(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import urllib.error
    from urtlog import AccessContext

    entered = threading.Event()
    release = threading.Event()

    def slow_post(_origin: str, _path: str, payload: dict, _timeout: float) -> dict:
        entered.set()
        assert release.wait(timeout=3.0)
        options = list(payload["questions"][0]["options"])
        probs = {k: (1.0 if k == "NO_MATCH" else 0.0) for k in options}
        return {"probabilities": {"selected_operation": probs}}

    def get_with_status(url: str, *, timeout: float = 1.5) -> tuple[int, dict]:
        try:
            return _get_json(url, timeout=timeout)
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    monkeypatch.setattr(decision, "_post_loopback_json", slow_post)

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        monkeypatch.setattr(
            reg,
            "decision_candidates",
            lambda *a, **k: [
                {
                    "address": "proc://uritime/echo/v1",
                    "system": "uritime",
                    "description": "Read-only echo test operation",
                    "effects": ["pure"],
                    "revision": "sha256:" + "0" * 64,
                    "expires_at": "2099-01-01T00:00:00Z",
                    "metadata": {},
                }
            ],
        )
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, catalog=PolyglotUriCatalog())
        ops_ctx = AccessContext(principal="heyasa", roles=frozenset({"assistant", "ops"}), groups=frozenset({"ops"}))
        server = build_rest_server(facade, host="127.0.0.1", port=0, default_ctx=ops_ctx)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            with ThreadPoolExecutor(max_workers=6) as pool:
                d1_fut = pool.submit(
                    _post_json,
                    f"{base}/v1/uribus/call",
                    {
                        "uri": "proc://uribus/decision/d1",
                        "arguments": {"goal": "select op"},
                        "idempotency_key": "slow-d1-uribus-call",
                    },
                    timeout=5.0,
                )
                assert entered.wait(timeout=2.0)

                started = time.monotonic()
                metrics_fut = pool.submit(
                    _post_json,
                    f"{base}/v1/uribus/call",
                    {"uri": "proc://uribus/metrics/plan-to-log", "arguments": {"window_seconds": 3600}},
                    timeout=1.5,
                )
                sandbox_fut = pool.submit(
                    _post_json,
                    f"{base}/v1/uribus/call",
                    {"uri": "proc://uribus/sandbox/last-check", "arguments": {"limit": 5}},
                    timeout=1.5,
                )
                reuse_fut = pool.submit(
                    _post_json,
                    f"{base}/v1/uribus/call",
                    {"uri": "proc://uribus/telemetry/reuse-summary", "arguments": {"window_seconds": 3600}},
                    timeout=1.5,
                )
                events_fut = pool.submit(_get_json, f"{base}/v1/events", timeout=1.5)
                unknown_fut = pool.submit(get_with_status, f"{base}/v1/uribus/unknown", timeout=1.5)

                m_code, m_body = metrics_fut.result(timeout=1.5)
                s_code, s_body = sandbox_fut.result(timeout=1.5)
                r_code, r_body = reuse_fut.result(timeout=1.5)
                e_code, e_body = events_fut.result(timeout=1.5)
                u_code, u_body = unknown_fut.result(timeout=1.5)
                elapsed = time.monotonic() - started

                assert (m_code, m_body.get("ok")) == (200, True)
                assert (s_code, s_body.get("ok")) == (200, True)
                assert (r_code, r_body.get("ok")) == (200, True)
                assert e_code == 200 and "events" in e_body
                assert (u_code, u_body.get("error")) == (404, "not_found")
                assert elapsed < 1.5 and not d1_fut.done()

                release.set()
                d_code, d_body = d1_fut.result(timeout=3.0)
                assert (d_code, d_body.get("ok")) == (200, True)
        finally:
            release.set()
            server.shutdown()
            server.server_close()


def test_device_queue_handlers_are_concurrent_io_and_do_not_hold_store_lock(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from urtlog import AccessContext
    from urtlog.uribus_device_queue import DEVICE_QUEUE_HANDLERS

    entered = threading.Event()
    release = threading.Event()

    def slow_post(_origin: str, _path: str, payload: dict, _timeout: float) -> dict:
        entered.set()
        assert release.wait(timeout=3.0)
        options = list(payload["questions"][0]["options"])
        probs = {k: (1.0 if k == "NO_MATCH" else 0.0) for k in options}
        return {"probabilities": {"selected_operation": probs}}

    monkeypatch.setattr(decision, "_post_loopback_json", slow_post)

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        monkeypatch.setattr(
            reg,
            "decision_candidates",
            lambda *a, **k: [
                {
                    "address": "proc://uritime/echo/v1",
                    "system": "uritime",
                    "description": "Read-only echo test operation",
                    "effects": ["pure"],
                    "revision": "sha256:" + "0" * 64,
                    "expires_at": "2099-01-01T00:00:00Z",
                    "metadata": {},
                }
            ],
        )
        from urtlog.uribus_device_queue import DEVICE_QUEUE_HANDLERS, DeviceCommandQueue

        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, catalog=PolyglotUriCatalog())
        for uri in DEVICE_QUEUE_HANDLERS:
            handler = facade.uribus._match_handler(uri)
            assert handler is not None and handler["concurrent_io"] is True, uri

        orig_enqueue = DeviceCommandQueue.enqueue

        def slow_enqueue(self_queue, *args, **kwargs):
            # Handler body must not hold facade._store_lock across DeviceCommandQueue I/O.
            assert facade._store_lock._is_owned() is False
            return orig_enqueue(self_queue, *args, **kwargs)

        monkeypatch.setattr(DeviceCommandQueue, "enqueue", slow_enqueue)

        ops_ctx = AccessContext(
            principal="heyasa-device-dispatcher",
            roles=frozenset({"assistant", "ops", "node"}),
            groups=frozenset({"ops", "tellmesh"}),
        )
        server = build_rest_server(facade, host="127.0.0.1", port=0, default_ctx=ops_ctx)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            with ThreadPoolExecutor(max_workers=6) as pool:
                d1_fut = pool.submit(
                    _post_json,
                    f"{base}/v1/uribus/call",
                    {"uri": "proc://uribus/decision/d1", "arguments": {"goal": "select op"}},
                    timeout=5.0,
                )
                assert entered.wait(timeout=2.0)

                started = time.monotonic()
                e_code, e_body = _post_json(
                    f"{base}/v1/uribus/call",
                    {
                        "uri": "proc://uribus/device/queue/enqueue",
                        "arguments": {"device": "lenovo", "command": {"type": "notify", "text": "ping"}},
                    },
                    timeout=1.5,
                )
                cmd_id = e_body["result"]["id"]
                l_code, l_body = _post_json(
                    f"{base}/v1/uribus/call",
                    {"uri": "proc://uribus/device/queue/lease", "arguments": {"device": "lenovo"}},
                    timeout=1.5,
                )
                a_code, a_body = _post_json(
                    f"{base}/v1/uribus/call",
                    {
                        "uri": "proc://uribus/device/queue/ack",
                        "arguments": {"device": "lenovo", "command_id": cmd_id, "ok": True},
                    },
                    timeout=1.5,
                )
                q_code, q_body = _post_json(
                    f"{base}/v1/uribus/call",
                    {"uri": "proc://uribus/device/queue/list", "arguments": {"device": "lenovo", "include_finished": True}},
                    timeout=1.5,
                )
                elapsed = time.monotonic() - started

                assert (e_code, e_body.get("ok")) == (200, True)
                assert (l_code, l_body.get("ok"), (l_body.get("result") or {}).get("command", {}).get("id")) == (200, True, cmd_id)
                assert (a_code, a_body.get("ok"), (a_body.get("result") or {}).get("status")) == (200, True, "done")
                assert (q_code, q_body.get("ok")) == (200, True)
                assert elapsed < 1.5 and not d1_fut.done()

                release.set()
                d_code, d_body = d1_fut.result(timeout=3.0)
                assert (d_code, d_body.get("ok")) == (200, True)
        finally:
            release.set()
            server.shutdown()
            server.server_close()


def test_device_queue_calls_do_not_stall_behind_locked_uribus_handler(tmp_path: Path) -> None:
    from urtlog import AccessContext

    entered = threading.Event()
    release = threading.Event()

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, catalog=PolyglotUriCatalog())

        def slow_locked(_args: dict, _env: object) -> dict:
            entered.set()
            assert release.wait(timeout=3.0)
            return {"ok": True}

        facade.uribus.register_handler(
            "proc://uritime/slow-locked/v1",
            slow_locked,
            allowed_roles={"assistant", "ops"},
            concurrent_io=False,
        )
        ops_ctx = AccessContext(
            principal="heyasa-device-dispatcher",
            roles=frozenset({"assistant", "ops", "node"}),
            groups=frozenset({"ops", "tellmesh"}),
        )
        server = build_rest_server(facade, host="127.0.0.1", port=0, default_ctx=ops_ctx)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            with ThreadPoolExecutor(max_workers=4) as pool:
                slow_fut = pool.submit(
                    _post_json,
                    f"{base}/v1/uribus/call",
                    {"uri": "proc://uritime/slow-locked/v1", "arguments": {}},
                    timeout=5.0,
                )
                assert entered.wait(timeout=2.0)

                started = time.monotonic()
                e_code, e_body = _post_json(
                    f"{base}/v1/uribus/call",
                    {
                        "uri": "proc://uribus/device/queue/enqueue",
                        "arguments": {"device": "lenovo", "command": {"type": "notify", "text": "ping"}},
                    },
                    timeout=1.5,
                )
                cmd_id = e_body["result"]["id"]
                l_code, l_body = _post_json(
                    f"{base}/v1/uribus/call",
                    {"uri": "proc://uribus/device/queue/lease", "arguments": {"device": "lenovo"}},
                    timeout=1.5,
                )
                a_code, a_body = _post_json(
                    f"{base}/v1/uribus/call",
                    {
                        "uri": "proc://uribus/device/queue/ack",
                        "arguments": {"device": "lenovo", "command_id": cmd_id, "ok": True},
                    },
                    timeout=1.5,
                )
                q_code, q_body = _post_json(
                    f"{base}/v1/uribus/call",
                    {"uri": "proc://uribus/device/queue/list", "arguments": {"device": "lenovo", "include_finished": True}},
                    timeout=1.5,
                )
                elapsed = time.monotonic() - started

                assert (e_code, e_body.get("ok")) == (200, True)
                assert (l_code, l_body.get("ok"), (l_body.get("result") or {}).get("command", {}).get("id")) == (200, True, cmd_id)
                assert (a_code, a_body.get("ok"), (a_body.get("result") or {}).get("status")) == (200, True, "done")
                assert (q_code, q_body.get("ok")) == (200, True)
                assert elapsed < 1.5 and not slow_fut.done()

                release.set()
                s_code, s_body = slow_fut.result(timeout=3.0)
                assert (s_code, s_body.get("ok")) == (200, True)
        finally:
            release.set()
            server.shutdown()
            server.server_close()


def test_empty_device_queue_lease_poll_does_not_block_on_store_append_lock(tmp_path: Path) -> None:
    from urtlog import AccessContext

    entered = threading.Event()
    release = threading.Event()

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, catalog=PolyglotUriCatalog())
        orig_append = store.append

        def gated_append(record):  # type: ignore[no-untyped-def]
            if getattr(record, "summary", "").startswith("PLAN proc://uritime/block-store/"):
                entered.set()
                assert release.wait(timeout=3.0)
            return orig_append(record)

        store.append = gated_append  # type: ignore[method-assign]
        facade.uribus.register_handler(
            "proc://uritime/block-store/v1",
            lambda _a, _e: {"ok": True},
            allowed_roles={"assistant", "ops"},
            concurrent_io=True,
        )
        ops_ctx = AccessContext(
            principal="heyasa-device-dispatcher",
            roles=frozenset({"assistant", "ops", "node"}),
            groups=frozenset({"ops", "tellmesh"}),
        )
        server = build_rest_server(facade, host="127.0.0.1", port=0, default_ctx=ops_ctx)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            with ThreadPoolExecutor(max_workers=4) as pool:
                blocker = pool.submit(
                    _post_json,
                    f"{base}/v1/uribus/call",
                    {"uri": "proc://uritime/block-store/v1", "arguments": {}},
                    timeout=5.0,
                )
                assert entered.wait(timeout=2.0)

                started = time.monotonic()
                l_code, l_body = _post_json(
                    f"{base}/v1/uribus/call",
                    {"uri": "proc://uribus/device/queue/lease", "arguments": {"device": "lenovo"}},
                    timeout=1.5,
                )
                elapsed = time.monotonic() - started
                assert (l_code, l_body.get("ok"), l_body.get("ephemeral")) == (200, True, True)
                assert l_body.get("plan_event_id") is None and l_body.get("log_event_id") is None
                assert l_body.get("result") == {"command": None}
                assert elapsed < 1.0 and not blocker.done()

                release.set()
                b_code, b_body = blocker.result(timeout=3.0)
                assert (b_code, b_body.get("ok")) == (200, True)
        finally:
            release.set()
            server.shutdown()
            server.server_close()
