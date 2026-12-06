"""TellMesh llm grants -> oqllm model shares over UriBus (`proc://oqllm/shares/sync`)."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from urtlog import AccessContext, UriBus, UrtLogStore
from urtlog.oqllm_shares import (
    OqllmShareClient,
    OqllmShareError,
    register_oqllm_share_handlers,
    share_from_grant,
    sync_oqllm_shares,
)
from urtlog.service_permissions import CapabilityGrant, NumericLimit

KEY = "oqllm_live_test_owner_key_0001"


def _grant(gid: str, uri: str, principals=(), groups=(), limits=(), effects=("read",)) -> CapabilityGrant:
    return CapabilityGrant(
        grant_id=gid, subject_kind="service", uri_pattern=uri, allowed_effects=frozenset(effects),
        allowed_principals=frozenset(principals), allowed_groups=frozenset(groups),
        numeric_limits=tuple(limits),
    )


class _Oqllm(BaseHTTPRequestHandler):
    shares: dict[str, dict[str, Any]] = {}
    node_owner = True
    calls: list[tuple[str, str]] = []
    reject_names: set[str] = set()

    def _reply(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _authorized(self) -> bool:
        if self.headers.get("Authorization") != f"Bearer {KEY}":
            self._reply(401, {"ok": False, "error": "unauthorized"})
            return False
        return True

    def do_GET(self) -> None:
        type(self).calls.append(("GET", self.path))
        if self._authorized():
            self._reply(200, {"ok": True, "node_owner": type(self).node_owner, "shares": list(type(self).shares.values())})

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        type(self).calls.append(("POST", body["name"]))
        if not self._authorized():
            return
        if body["name"] in type(self).reject_names:
            self._reply(400, {"ok": False, "error": "invalid_share", "message": "too broad"})
            return
        sid = body.get("share_id") or f"shr_{len(type(self).shares) + 1:04d}"
        type(self).shares[sid] = {**body, "share_id": sid}
        self._reply(201, {"ok": True, "share": type(self).shares[sid]})

    def do_DELETE(self) -> None:
        sid = parse_qs(urlsplit(self.path).query)["share_id"][0]
        type(self).calls.append(("DELETE", sid))
        if self._authorized():
            type(self).shares.pop(sid, None)
            self._reply(200, {"ok": True, "deleted": sid})

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture()
def oqllm():
    _Oqllm.shares, _Oqllm.calls, _Oqllm.node_owner, _Oqllm.reject_names = {}, [], True, set()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Oqllm)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield OqllmShareClient(f"http://127.0.0.1:{server.server_address[1]}", KEY)
    finally:
        server.shutdown()


def test_grant_mapping_covers_audiences_limits_and_unsupported_cases() -> None:
    share, reason = share_from_grant(_grant(
        "g-dev", "llm://generate/qwen3:*",
        principals=["user:Jan@Firma.pl", "domain:firma.pl", "mesh:acme"], groups=["public"],
        limits=[("rpm", NumericLimit(max_value=30)), ("daily_tokens_per_user", NumericLimit(max_value=500000)),
                ("temperature", NumericLimit(max_value=1))],
    ))
    assert reason is None
    assert share == {
        "name": "tellmesh:g-dev", "models": ["qwen3:*"], "active": True,
        "audience": ["@firma.pl", "mesh", "*", "jan@firma.pl"],
        "rpm_limit": 30, "daily_tokens_per_user": 500000,
    }
    assert share_from_grant(_grant("x", "proc://device/orin/llm/generate/v1", ["user:a@b.pl"]))[1] == "not_an_llm_grant"
    assert share_from_grant(_grant("x", "llm://generate/qwen3:8b", ["user:a@b.pl"], effects=("write",)))[1] == "effect_read_missing"
    assert share_from_grant(_grant("x", "llm://generate/q*n", ["user:a@b.pl"]))[1] == "unsupported_model_pattern"
    assert share_from_grant(_grant("x", "llm://generate/qwen3:8b", ["device:orin"]))[1] == "unsupported_audience:device"
    assert share_from_grant(_grant("x", "llm://generate/qwen3:8b", groups=["org:firma"]))[1] == "unsupported_audience:org"
    assert share_from_grant(_grant("x", "llm://generate/qwen3:8b"))[1] == "audience_missing"


def test_sync_creates_updates_deletes_only_managed_shares(oqllm: OqllmShareClient) -> None:
    _Oqllm.shares["shr_manual"] = {"share_id": "shr_manual", "name": "Hand made", "models": ["bielik:11b"], "audience": ["*"]}
    grants = [
        _grant("g-dev", "llm://generate/qwen3:*", ["domain:firma.pl"], limits=[("rpm", NumericLimit(max_value=30))]),
        _grant("g-pub", "llm://generate/bielik:11b", groups=["public"]),
        _grant("g-org", "llm://generate/mistral:7b", groups=["org:firma"]),
        _grant("other", "proc://device/orin/llm/generate/v1", ["user:a@b.pl"]),
    ]
    first = sync_oqllm_shares(oqllm, grants)
    assert first["ok"] and first["created"] == ["tellmesh:g-dev", "tellmesh:g-pub"]
    assert first["skipped"] == [{"grant_id": "g-org", "reason": "unsupported_audience:org"}]
    assert sync_oqllm_shares(oqllm, grants)["unchanged"] == ["tellmesh:g-dev", "tellmesh:g-pub"]

    # Limit raised in TellMesh, public grant revoked: one update, one delete, hand-made share kept.
    grants[0] = _grant("g-dev", "llm://generate/qwen3:*", ["domain:firma.pl"], limits=[("rpm", NumericLimit(max_value=60))])
    third = sync_oqllm_shares(oqllm, grants[:1])
    assert third["updated"] == ["tellmesh:g-dev"] and third["deleted"] == ["tellmesh:g-pub"]
    names = sorted(s["name"] for s in _Oqllm.shares.values())
    assert names == ["Hand made", "tellmesh:g-dev"]
    assert next(s for s in _Oqllm.shares.values() if s["name"] == "tellmesh:g-dev")["rpm_limit"] == 60


def test_dry_run_changes_nothing_and_rejections_are_reported(oqllm: OqllmShareClient) -> None:
    grants = [_grant("g-a", "llm://generate/qwen3:8b", ["user:a@b.pl"]), _grant("g-b", "llm://generate/gpt-oss:20b", ["*"])]
    dry = sync_oqllm_shares(oqllm, grants, dry_run=True)
    assert dry["created"] == ["tellmesh:g-a", "tellmesh:g-b"] and _Oqllm.shares == {}
    assert [c[0] for c in _Oqllm.calls] == ["GET"]
    _Oqllm.reject_names = {"tellmesh:g-b"}
    result = sync_oqllm_shares(oqllm, grants)
    assert result["ok"] is False and result["created"] == ["tellmesh:g-a"]
    assert result["errors"][0]["status"] == 400 and result["errors"][0]["error"] == "invalid_share"


def test_sync_refuses_an_account_that_does_not_own_the_node(oqllm: OqllmShareClient) -> None:
    _Oqllm.node_owner = False
    with pytest.raises(OqllmShareError) as exc:
        sync_oqllm_shares(oqllm, [_grant("g", "llm://generate/qwen3:8b", ["*"])])
    assert exc.value.error == "not_a_node_owner"


def test_client_requires_https_off_host_and_never_leaks_the_key(oqllm: OqllmShareClient) -> None:
    with pytest.raises(ValueError):
        OqllmShareClient("http://api.oqllm.com", KEY)
    with pytest.raises(ValueError):
        OqllmShareClient("https://api.oqllm.com", "")
    assert OqllmShareClient.from_env({}) is None
    bad = OqllmShareClient(oqllm.origin, "oqllm_live_wrong_key_000000000")
    with pytest.raises(OqllmShareError) as exc:
        bad.list()
    assert exc.value.status == 401 and "wrong_key" not in str(exc.value)


def test_uribus_handler_runs_projection_and_records_it_in_urtlog(tmp_path: Path, oqllm: OqllmShareClient) -> None:
    store = UrtLogStore(tmp_path / "urilog.sqlite3")
    bus = UriBus(store, node_id="test-oqllm-shares")

    class _Engine:
        grants = (_grant("g-dev", "llm://generate/qwen3:*", ["domain:firma.pl"]),)

    register_oqllm_share_handlers(bus, _Engine(), oqllm)
    with pytest.raises(Exception):
        bus.call("proc://oqllm/shares/sync", {}, actor="guest", roles=("viewer",))
    out = bus.call("proc://oqllm/shares/sync", {"dry_run": False}, actor="ops-bot", roles=("ops",))
    text = json.dumps(out)
    assert "tellmesh:g-dev" in text and KEY not in text
    assert [s["name"] for s in _Oqllm.shares.values()] == ["tellmesh:g-dev"]
    ctx = AccessContext(principal="audit", roles=frozenset({"admin"}), max_sensitivity="secret")
    rows = store.query(ctx, uri_scheme="proc", uri_service="oqllm", limit=50)
    assert rows, "the projection run is recorded in URTLog"
    assert all(KEY not in json.dumps(r) for r in rows)
    assert any(r.get("status") == "succeeded" for r in rows)
