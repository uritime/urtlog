"""TellMesh device manifests registered through UriBus become discoverable declarations, never grants."""
from __future__ import annotations

from contextlib import closing
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from urtlog import AccessContext, RegistryEntry, UnifiedRegistry, UrtLogStore, UrtServiceFacade, UrnVault, UriBusAuthError
from urtlog.tellmesh_decisions import TellMeshDecisionClient, register_tellmesh_decision_handlers
from urtlog.tellmesh_resources import fetch_all_resources, fetch_resources, register_resources, resource_tokens

DEVICE = "plesk-test"
URI = f"proc://device/{DEVICE}/deploy/user.example.test/v1"
BEARER = "test-resource-sync-credential"


def manifest(*ops: dict[str, Any]) -> dict[str, Any]:
    default = {"uri": URI, "effect": "deploy", "risk_tier": "high", "grant_uri": f"deploy://{DEVICE}/user.example.test",
               "urn_in": [f"urn:tellmesh:data:{DEVICE}:user.example.test", "urn:other:x"], "summary": "Deploy"}
    return {"schema": "tellmesh.resource-manifest/v1", "device_id": DEVICE, "urn": f"urn:tellmesh:device:{DEVICE}",
            "revision": "abc", "operations": list(ops) or [default]}


class _Portal(BaseHTTPRequestHandler):
    def log_message(self, *_a: Any) -> None:
        pass

    def do_GET(self) -> None:  # noqa: N802
        ok = self.path == "/login/resources-api.php" and self.headers.get("Authorization") == f"Bearer {BEARER}"
        raw = json.dumps({"ok": ok, "resources": [manifest()] if ok else []}).encode()
        self.send_response(200 if ok else 401)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture()
def portal():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Portal)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_uribus_sync_makes_operations_discoverable_without_granting(tmp_path: Path, portal: str) -> None:
    state = tmp_path / "store"
    ops = AccessContext(principal="ops-1", roles=frozenset({"ops"}), groups=frozenset(), max_sensitivity="internal")
    with closing(UrtLogStore(state)) as store, closing(UnifiedRegistry(store.state_dir)) as reg:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg)
        register_tellmesh_decision_handlers(facade.uribus, facade.permission_engine,
                                            TellMeshDecisionClient(portal, token=BEARER))
        out = facade.uribus_call(ops, {"uri": "proc://tellmesh/resources/sync"})
        assert (out["result"]["devices"], out["result"]["operations"], out["result"]["skipped"]) == (1, 1, 0)
        found = facade.uribus_call(ops, {"uri": "proc://uribus/device/discover"})["result"]["items"]
        item, = [i for i in found if i["address"] == URI]
        assert item["available"] is False and item["linked_urn"] == f"urn:tellmesh:device:{DEVICE}"
        assert item["metadata"]["urn_in"] == [f"urn:tellmesh:data:{DEVICE}:user.example.test"]
        check = facade.uribus_call(ops, {"uri": "proc://uribus/permissions/check",
                                         "arguments": {"uri": URI, "effect": "deploy"}})["result"]
        assert check["allowed"] is False
        viewer = AccessContext(principal="a-1", roles=frozenset({"assistant"}), groups=frozenset(), max_sensitivity="internal")
        with pytest.raises(UriBusAuthError):
            facade.uribus_call(viewer, {"uri": "proc://tellmesh/resources/sync"})


def test_dedicated_tokens_replace_the_decision_token_for_reads(tmp_path: Path, portal: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TELLMESH_RESOURCES_TOKEN", raising=False)
    assert resource_tokens("test-decision") == ["test-decision"]
    monkeypatch.setenv("TELLMESH_RESOURCES_TOKEN", f" {BEARER} ,test-revoked,{BEARER}")
    assert resource_tokens("test-decision") == [BEARER, "test-revoked"]
    state = tmp_path / "store"
    ops = AccessContext(principal="ops-1", roles=frozenset({"ops"}), groups=frozenset(), max_sensitivity="internal")
    with closing(UrtLogStore(state)) as store, closing(UnifiedRegistry(store.state_dir)) as reg:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg)
        register_tellmesh_decision_handlers(facade.uribus, facade.permission_engine,
                                            TellMeshDecisionClient(portal, token="test-decision"))
        result = facade.uribus_call(ops, {"uri": "proc://tellmesh/resources/sync"})["result"]
    assert (result["devices"], result["operations"]) == (1, 1)
    assert [f["token_index"] for f in result["failed_tokens"]] == [1]
    assert "test-revoked" not in json.dumps(result)


def test_sync_fails_when_every_token_is_rejected(portal: str) -> None:
    with pytest.raises(OSError):
        fetch_all_resources(portal, ["test-revoked"])


def test_foreign_shapes_and_addresses_are_skipped(tmp_path: Path) -> None:
    with closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        reg.upsert(RegistryEntry(entry_id="mine", kind="uri", address=URI, system="other", owner="other"))
        bad = {"uri": "proc://device/someone-else/a/b/v1", "effect": "read", "risk_tier": "low"}
        out = register_resources(reg, [manifest(bad, manifest()["operations"][0]), {"schema": "x"},
                                       {**manifest(), "urn": "urn:tellmesh:device:spoof"}])
        assert (out["devices"], out["operations"], out["skipped"]) == (1, 0, 4)
        assert reg.conn.execute("SELECT system FROM registry_entries WHERE address=?", (URI,)).fetchone()["system"] == "other"


def test_fetch_resources_default_opener_blocks_redirects_and_bypasses_loopback_proxy(
    portal: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from urllib.error import HTTPError

    leaked: list[dict[str, str]] = []

    class _Sink(BaseHTTPRequestHandler):
        def log_message(self, *_a: Any) -> None:
            pass

        def do_GET(self) -> None:  # noqa: N802
            leaked.append(dict(self.headers))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true,"resources":[]}')

    class _Redirector(BaseHTTPRequestHandler):
        def log_message(self, *_a: Any) -> None:
            pass

        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", f"{sink_url}/login/resources-api.php")
            self.end_headers()

    sink_srv = ThreadingHTTPServer(("127.0.0.1", 0), _Sink)
    redir_srv = ThreadingHTTPServer(("127.0.0.1", 0), _Redirector)
    threading.Thread(target=sink_srv.serve_forever, daemon=True).start()
    threading.Thread(target=redir_srv.serve_forever, daemon=True).start()
    sink_url = f"http://127.0.0.1:{sink_srv.server_port}"
    redir_url = f"http://127.0.0.1:{redir_srv.server_port}"
    try:
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
        monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
        res = fetch_resources(portal, BEARER)
        assert len(res) == 1 and res[0]["device_id"] == DEVICE

        with pytest.raises(HTTPError) as exc_info:
            fetch_resources(redir_url, BEARER)
        assert exc_info.value.code == 302
        assert leaked == []
    finally:
        redir_srv.shutdown()
        redir_srv.server_close()
        sink_srv.shutdown()
        sink_srv.server_close()

    for bad_origin in ("file:///etc/passwd", "http://user:pw@127.0.0.1:8080", "http://127.0.0.1:8080?x=1", "http://127.0.0.1:8080#frag"):
        with pytest.raises(ValueError):
            fetch_resources(bad_origin, BEARER)
