"""Unit tests for decomposed REST server dispatch, RBAC, and lifecycle helpers."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import threading
import urllib.error
import urllib.request

import pytest

from urtlog import PolyglotUriCatalog, UnifiedRegistry, UrtLogStore, UrnVault
from urtlog.delegation_runtime import OperationNotFoundError
from urtlog.security import AccessContext
from urtlog.server import (
    UrtServiceFacade,
    _dispatch_locked_get,
    _dispatch_locked_post,
    _parse_access_context,
    _wants_html_response,
    build_rest_server,
)


def _request(url: str, *, method: str = "GET", headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def test_parse_access_context_and_html_negotiation() -> None:
    fallback = AccessContext(
        principal="heyasa",
        roles=frozenset({"assistant"}),
        groups=frozenset({"ops"}),
        max_sensitivity="internal",
    )
    parsed = _parse_access_context(
        {
            "X-Urtlog-Principal": "operator",
            "X-Urtlog-Roles": "admin, reviewer",
            "X-Urtlog-Groups": "",
            "X-Urtlog-Clearance": "secret",
        },
        fallback,
    )
    assert parsed.principal == "operator"
    assert parsed.roles == frozenset({"admin", "reviewer"})
    assert parsed.groups == frozenset({"ops"})
    assert parsed.max_sensitivity == "secret"

    assert _wants_html_response({"format": "html"}, "application/json") is True
    assert _wants_html_response({"format": "json"}, "text/html") is False
    assert _wants_html_response({}, "text/html,application/json") is True
    assert _wants_html_response({}, "application/json,text/html") is False


def test_build_rest_server_rejects_non_loopback_and_serves_roundtrip(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, catalog=PolyglotUriCatalog())
        with pytest.raises(ValueError, match="loopback only"):
            build_rest_server(facade, host="0.0.0.0", port=0)

        server = build_rest_server(facade, host="127.0.0.1", port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            code, raw = _request(f"{base}/health")
            assert code == 200
            assert json.loads(raw.decode("utf-8"))["status"] == "ok"

            code_root, raw_root = _request(f"{base}/?format=json")
            assert code_root == 200
            assert json.loads(raw_root.decode("utf-8"))["schema"] == "uritime.urtlog.rest-index/v1"

            code_html, raw_html = _request(f"{base}/?format=html")
            assert code_html == 200
            assert b"<!doctype html>" in raw_html

            code_miss, _ = _request(f"{base}/does-not-exist")
            assert code_miss == 404
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)


def test_locked_get_and_post_dispatch_validation_and_error_mappings(tmp_path: Path) -> None:
    ctx = AccessContext(principal="heyasa", roles=frozenset({"assistant"}), groups=frozenset({"ops"}))
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, catalog=PolyglotUriCatalog())

        assert _dispatch_locked_get("/missing", facade, ctx, {})[0] == 404
        assert _dispatch_locked_get("/v1/custody", facade, ctx, {}) == (400, {"error": "urn query param required"})
        assert _dispatch_locked_get("/v1/hil-timeline", facade, ctx, {"run_id": "  "}) == (
            400,
            {"error": "run_id query param required"},
        )
        with pytest.raises(ValueError, match="invalid_catalog_preview"):
            _dispatch_locked_get("/v1/poa/preview", facade, ctx, {"unexpected": "1"})

        assert _dispatch_locked_post("/missing", facade, ctx, {})[0] == 404

        def _deny(*_args: object, **_kwargs: object) -> dict[str, object]:
            raise PermissionError("forbidden_for_actor")

        def _not_found(*_args: object, **_kwargs: object) -> dict[str, object]:
            raise OperationNotFoundError("unknown_op")

        facade.compile_task_registry = _deny  # type: ignore[method-assign]
        facade.register_approval_receipt = _deny  # type: ignore[method-assign]
        facade.revoke_approval_receipt = _deny  # type: ignore[method-assign]
        assert _dispatch_locked_post("/v1/delegation/mcp-registry", facade, ctx, {})[0] == 403
        code_reg, body_reg = _dispatch_locked_post("/v1/delegation/approvals/register", facade, ctx, {})
        assert code_reg == 403 and body_reg["registered"] is False
        code_rev, body_rev = _dispatch_locked_post("/v1/delegation/approvals/revoke", facade, ctx, {})
        assert code_rev == 403 and body_rev["revoked"] is False

        facade.authorize_task_call = _not_found  # type: ignore[method-assign]
        code_auth, body_auth = _dispatch_locked_post("/v1/delegation/authorize", facade, ctx, {})
        assert code_auth == 404 and body_auth["code"] == "OperationNotFoundError"
