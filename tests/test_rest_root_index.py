"""Tests for lock-free read-only GET / root index on the URTLog REST server."""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import json
import threading
import time
import urllib.error
import urllib.request

from urtlog import PolyglotUriCatalog, UnifiedRegistry, UrtLogStore, UrnVault
from urtlog.server import UrtServiceFacade, build_rest_server


def _request(url: str, *, accept: str | None = None, timeout: float = 2.0) -> tuple[int, dict[str, str], bytes]:
    headers = {}
    if accept is not None:
        headers["Accept"] = accept
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


def test_rest_root_index_json_html_format_overrides_and_404(tmp_path: Path) -> None:
    store_lock = threading.RLock()
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = UrtServiceFacade(
            store,
            UrnVault(tmp_path / "vault"),
            reg,
            catalog=PolyglotUriCatalog(),
        )
        facade._store_lock = store_lock
        server = build_rest_server(facade, host="127.0.0.1", port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            # 1. Default JSON response
            code, hdrs, raw = _request(f"{base}/")
            assert code == 200
            assert "application/json" in hdrs["content-type"]
            doc = json.loads(raw.decode("utf-8"))
            assert doc["schema"] == "uritime.urtlog.rest-index/v1"
            assert doc["status"] == "ok"
            assert doc["read_only"] is True
            assert doc["grants_authority"] is False
            assert "/health" in doc["endpoints"]["GET"]
            assert "/v1/uribus/status" in doc["endpoints"]["GET"]
            assert "/v1/events" in doc["endpoints"]["GET"]
            assert "/v1/uribus/call" in doc["endpoints"]["POST"]
            assert doc["uribus"]["handlers_count"] > 0

            # 2. Browser HTML negotiation with strict CSP
            h_code, h_hdrs, h_raw = _request(
                f"{base}/",
                accept="text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            )
            assert h_code == 200
            assert "text/html" in h_hdrs["content-type"]
            assert "default-src 'none'" in h_hdrs["content-security-policy"]
            assert h_hdrs["cache-control"] == "no-store"
            html_text = h_raw.decode("utf-8")
            assert 'href="/health"' in html_text
            assert 'href="/v1/uribus/status"' in html_text
            assert 'href="/?format=json"' in html_text

            # 3. Explicit query parameter overrides Accept header
            fj_code, fj_hdrs, _ = _request(
                f"{base}/?format=json",
                accept="text/html,application/xhtml+xml",
            )
            assert fj_code == 200
            assert "application/json" in fj_hdrs["content-type"]

            fh_code, fh_hdrs, _ = _request(
                f"{base}/?format=html",
                accept="application/json",
            )
            assert fh_code == 200
            assert "text/html" in fh_hdrs["content-type"]

            # 4. Unknown paths still fail closed with 404 not_found
            n_code, _, n_raw = _request(f"{base}/does-not-exist")
            assert n_code == 404
            assert json.loads(n_raw.decode("utf-8")) == {"error": "not_found", "path": "/does-not-exist"}

            # 5. GET / stays lock-free while req_lock is held
            with store_lock:
                t0 = time.monotonic()
                l_code, _, _ = _request(f"{base}/", timeout=1.0)
                elapsed = time.monotonic() - t0
            assert l_code == 200
            assert elapsed < 0.5
        finally:
            server.shutdown()
            server.server_close()
