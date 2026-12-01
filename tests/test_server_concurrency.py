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
