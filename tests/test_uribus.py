"""Tests for unified UriBus: wildcards, signatures, multi-node isolation, recovery, REST, MCP, and CLI."""
from __future__ import annotations

from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading

import pytest

from urtlog import (
    URIBUS_SCHEMA,
    AccessContext,
    HttpLoopbackUriTransport,
    InMemoryUriTransport,
    LanePriority,
    OperationUri,
    PayloadTooLargeError,
    UriBus,
    UriBusAuthError,
    UriBusConflictError,
    UriBusError,
    UriBusNotFoundError,
    UriBusPlacementError,
    UriBusSigner,
    UriBusTrustStore,
    UnifiedRegistry,
    UrtEventRecord,
    UrtLogStore,
    UrtMcpServer,
    UrtServiceFacade,
    UrtTime,
    UrnVault,
    build_rest_server,
    poa_bus_subject,
    subject_matches,
)
from urtlog.cli import main as cli_main
from urtlog.uribus import canonical_bus_bytes


def _ctx(principal: str = "heyasa") -> AccessContext:
    return AccessContext(
        principal=principal,
        roles=frozenset({"assistant", "ops", "device"}),
        groups=frozenset({"ops"}),
        max_sensitivity="restricted",
    )


def test_facade_keeps_protected_brief_on_authorized_read_surfaces(tmp_path: Path) -> None:
    viewer = AccessContext(principal="viewer", roles=frozenset({"assistant"}))
    with (
        closing(UrtLogStore(tmp_path)) as store,
        closing(UnifiedRegistry(tmp_path, policy=store.policy)) as registry,
    ):
        vault = UrnVault(tmp_path / "vault", policy=store.policy)
        facade = UrtServiceFacade(store, vault, registry)

        with pytest.raises(UriBusNotFoundError) as refusal:
            facade.uribus_call(viewer, {"uri": "proc://uribus/brief/get"})

        assert refusal.value.code == "NO_HANDLER"


def test_subject_matches_and_cross_domain_poa_subjects() -> None:
    assert subject_matches("poa.demo.evops.cmd.facility.report.v1", "poa.demo.>")
    assert subject_matches("poa.demo.evops.cmd.facility.report.v1", "poa.*.evops.*.*.report.v1")
    assert not subject_matches("poa.demo.evops", "poa.demo.evops.>")
    assert not subject_matches("urtl.demo.log.arrival.enter", "urt.>")

    evops_subj = poa_bus_subject("proc://evops/cmd/facility/consumable.report_level/v1", tenant="prod")
    mesh_subj = poa_bus_subject("tellmesh://device/cam-1/snapshot", tenant="prod")
    tp_subj = poa_bus_subject("twinpilot://control/task/observe", tenant="prod")
    shs_subj = poa_bus_subject("shs://sandbox/worker/health", tenant="prod")
    hey_subj = poa_bus_subject("heyasa://autonomy/d1/advise", tenant="prod")
    assert evops_subj == "poa.prod.evops.cmd.facility.consumable_report_level.v1"
    assert all(s.startswith("poa.prod.") for s in (mesh_subj, tp_subj, shs_subj, hey_subj))


def test_signer_and_trust_store_hmac_replay_skew_rotation_and_roles() -> None:
    signer = UriBusSigner("node-a", b"secret-v1", alg="hmac-sha256")
    trust = UriBusTrustStore(max_skew_s=30.0, max_nonces=100)
    trust.enroll("node-a", signer.verifier, alg="hmac-sha256", roles=("sensor", "worker"))

    env = signer.sign({"hello": "world"}, now_s=1000.0, nonce="n-1")
    assert trust.verify(env, now_s=1005.0) == "node-a"

    with pytest.raises(UriBusAuthError, match="MESH_REPLAY"):
        trust.verify(env, now_s=1006.0)

    tampered = {"body": {"hello": "evil"}, "sig": signer.sign({"hello": "world"}, now_s=1000.0, nonce="n-2")["sig"]}
    with pytest.raises(UriBusAuthError, match="MESH_BAD_SIGNATURE"):
        trust.verify(tampered, now_s=1006.0)

    stale = signer.sign({"hello": "old"}, now_s=900.0, nonce="n-3")
    with pytest.raises(UriBusAuthError, match="MESH_STALE"):
        trust.verify(stale, now_s=1000.0)

    trust.assert_roles("node-a", ["sensor"])
    with pytest.raises(UriBusAuthError, match="MESH_ROLE_FORBIDDEN"):
        trust.assert_roles("node-a", ["supervisor"])

    # Rotation with grace window preserves old signer briefly, then grace=0 cuts immediately.
    old_env = signer.sign({"k": 1}, now_s=1100.0, nonce="n-4")
    new_ver, _ = signer.rotate(b"secret-v2")
    trust.rotate("node-a", new_ver, grace_s=60.0, now_s=1100.0)
    assert trust.verify(old_env, now_s=1120.0) == "node-a"
    new_env = signer.sign({"k": 2}, now_s=1120.0, nonce="n-5")
    assert trust.verify(new_env, now_s=1120.0) == "node-a"

    emergency_old = signer.sign({"k": 3}, now_s=1130.0, nonce="n-6")
    ver3, _ = signer.rotate(b"secret-v3")
    trust.rotate("node-a", ver3, grace_s=0.0, now_s=1130.0)
    with pytest.raises(UriBusAuthError, match="MESH_BAD_SIGNATURE"):
        trust.verify(emergency_old, now_s=1130.0)

    trust.revoke("node-a")
    with pytest.raises(UriBusAuthError, match="MESH_UNTRUSTED"):
        trust.verify(signer.sign({"k": 4}, now_s=1131.0, nonce="n-7"), now_s=1131.0)


def test_ed25519_signer_round_trip() -> None:
    pytest.importorskip("cryptography")
    signer = UriBusSigner.generate_ed25519("edge-ed")
    trust = UriBusTrustStore(max_skew_s=30.0)
    trust.enroll("edge-ed", signer.verifier, alg="ed25519", roles=("*",))
    msg = signer.sign({"op": "ping"}, now_s=2000.0, nonce="ed-1")
    assert trust.verify(msg, now_s=2000.0) == "edge-ed"
    with pytest.raises(UriBusAuthError, match="MESH_ROLE_FORBIDDEN"):
        trust.assert_roles("edge-ed", ["system"])


def test_multinode_signed_routing_and_cloud_local_only_isolation(tmp_path: Path) -> None:
    transport = InMemoryUriTransport()
    trust = UriBusTrustStore(max_skew_s=30.0)
    s_central = UriBusSigner("central", b"k-central")
    s_cloud = UriBusSigner("cloud-1", b"k-cloud")
    trust.enroll("central", s_central.verifier, roles=("assistant", "device"))
    trust.enroll("cloud-1", s_cloud.verifier, roles=("assistant",))

    reconnected = []
    transport.on_reconnect(lambda: reconnected.append("ok"))
    assert transport.notify_reconnected() == 1 and reconnected == ["ok"]

    cloud_events: list[str] = []
    local_events: list[str] = []
    transport.subscribe(">", lambda subj, msg: cloud_events.append(subj), subscriber_site="cloud")
    transport.subscribe("urtl.>", lambda subj, msg: local_events.append(subj), subscriber_site="local")

    with (
        closing(UrtLogStore(tmp_path / "central")) as c_store,
        closing(UrtLogStore(tmp_path / "cloud")) as cl_store,
    ):
        central = UriBus(c_store, node_id="central", site="local", tenant="demo", transport=transport, signer=s_central, trust=trust)
        cloud = UriBus(cl_store, node_id="cloud-1", site="cloud", tenant="demo", transport=transport, signer=s_cloud, trust=trust)
        central.register_handler(
            "proc://evops/cmd/arrival/geofence.report/v1",
            lambda args, env: {"ring": args["ring"], "node": "central"},
            sensitivity="restricted",
            placement_mode="local-only",
        )
        # Call initiated on cloud routes over Poa to central; restricted local fact stays off cloud!
        res = cloud.call("proc://evops/cmd/arrival/geofence.report/v1", {"ring": "km2"}, actor="user:ola", roles=("assistant",))
        assert res["ok"] is True and res["result"] == {"ring": "km2", "node": "central"}
        assert any(s.startswith("urtl.demo.log.") for s in local_events)
        assert not any(s.startswith("urtl.") for s in cloud_events)

        # Standalone cloud node refuses local-only execution when no transport peer exists.
        cloud.close()
        cloud_isolated = UriBus(cl_store, node_id="cloud-only", site="cloud", tenant="demo")
        with pytest.raises(UriBusPlacementError, match="PLACEMENT_LOCAL_ONLY"):
            cloud_isolated.call("proc://evops/cmd/arrival/geofence.report/v1", {"ring": "km1"}, placement_mode="local-only")
        central.close()


def test_plan_before_execute_durable_idempotency_payload_guard_and_recovery(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    executed: list[str] = []

    with closing(UrtLogStore(state_dir)) as store:
        bus1 = UriBus(store, node_id="n1", tenant="demo")
        bus1.register_handler("tellmesh://device/*/ping", lambda args, env: executed.append(str(args["id"])) or {"seen": args["id"]})

        with pytest.raises(PayloadTooLargeError):
            bus1.call("tellmesh://device/cam1/ping", {"blob": "x" * 70_000}, actor="heyasa")

        first = bus1.call("tellmesh://device/cam1/ping", {"id": "a1"}, actor="heyasa", idempotency_key="idem-1")
        assert first["schema"] == URIBUS_SCHEMA and first["ok"] and first["replayed"] is False
        assert first["plan_event_id"].startswith("uribus-plan-")
        assert first["log_event_id"].startswith("uribus-log-")
        assert executed == ["a1"]

        # Simulate crash after PLAN acceptance before execution.
        planned = bus1.call("tellmesh://device/cam2/ping", {"id": "a2"}, actor="heyasa", plan_only=True)
        assert planned["status"] == "planned"
        assert executed == ["a1"]

        # Priority lanes preempt telemetry heartbeats.
        bus1.enqueue("tlm.demo.sensor.hb", {"device": "s1", "seq": 1})
        bus1.enqueue("tlm.demo.sensor.hb", {"device": "s1", "seq": 2})
        bus1.enqueue("poa.demo.evops.cmd.safety.alarm.v1", {"tier": 2})
        items = bus1.drain_all()
        assert [p for p, _, _ in items] == [LanePriority.P0_ALARM, LanePriority.P5_TELEMETRY]
        assert items[1][2]["seq"] == 2

    # Fresh store + UriBus instance simulates process restart: idempotency & recovery work durably!
    with closing(UrtLogStore(state_dir)) as store2:
        bus2 = UriBus(store2, node_id="n1-restarted", tenant="demo")
        bus2.register_handler("tellmesh://device/*/ping", lambda args, env: executed.append(str(args["id"])) or {"seen": args["id"]})

        replay = bus2.call("tellmesh://device/cam1/ping", {"id": "a1"}, actor="heyasa", idempotency_key="idem-1")
        assert replay["replayed"] is True and replay["result"] == {"seen": "a1"}
        assert executed == ["a1"]

        with pytest.raises(UriBusConflictError, match="IDEMPOTENCY_CONFLICT"):
            bus2.call("tellmesh://device/cam1/ping", {"id": "DIFFERENT"}, actor="heyasa", idempotency_key="idem-1")

        ctx = _ctx("heyasa")
        before = bus2.recover_unsettled_plans(ctx, tenant="demo", reexecute=False)
        assert before["unsettled_count"] == 1
        assert before["unsettled"][0]["event_id"] == planned["plan_event_id"]

        after = bus2.recover_unsettled_plans(ctx, tenant="demo", reexecute=True)
        assert after["recovered_count"] == 1
        assert after["recovered"][0]["plan_event_id"] == planned["plan_event_id"]
        assert executed == ["a1", "a2"]

        clean = bus2.recover_unsettled_plans(ctx, tenant="demo", reexecute=False)
        assert clean["unsettled_count"] == 0


def test_loopback_rest_mcp_and_cli_surfaces(tmp_path: Path) -> None:
    state_dir = tmp_path / "rest"
    with pytest.raises(UriBusPlacementError, match="REMOTE_LOOPBACK_REFUSED"):
        HttpLoopbackUriTransport("http://example.com:18799")

    with (
        closing(UrtLogStore(state_dir)) as store,
        closing(UnifiedRegistry(state_dir, policy=store.policy)) as reg,
    ):
        facade = UrtServiceFacade(store, UrnVault(state_dir / "vault", policy=store.policy), reg)
        srv = build_rest_server(facade, host="127.0.0.1", port=0, default_ctx=_ctx("heyasa"))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            client = HttpLoopbackUriTransport(f"http://127.0.0.1:{port}", principal="heyasa", roles=("assistant",))
            st = client.status()
            assert st["schema"] == "uritime.uribus.status/v1"
            assert "proc://uribus/system/ping" in st["handlers"]

            res = client.call("proc://uribus/system/ping", {"hello": "bus"}, idempotency_key="rest-1")
            assert res["ok"] is True and res["result"]["pong"] is True

            pl = client.call("proc://uribus/system/ping", {"hello": "pending"}, plan_only=True)
            assert pl["status"] == "planned"
            rec = client.recover(reexecute=True)
            assert rec["recovered_count"] == 1

            with pytest.raises(UriBusError) as exc:
                client.call("proc://uribus/system/ping", {"big": "x" * 70_000})
            assert exc.value.status_http == 413
        finally:
            srv.shutdown()
            srv.server_close()

        mcp = UrtMcpServer(facade, _ctx("heyasa"))
        tools_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
        assert {"uribus_status", "uribus_call", "uribus_recover"} <= tool_names

        mcp_call = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "uribus_call", "arguments": {"uri": "proc://uribus/system/ping", "arguments": {"n": 7}}},
            }
        )
        assert mcp_call["result"]["structuredContent"]["result"]["echo"] == {"n": 7}

    assert cli_main(["--state", str(state_dir), "uribus", "status"]) == 0
    assert cli_main(["--state", str(state_dir), "uribus", "call", "--uri", "proc://uribus/system/ping", "--args-json", '{"cli":1}']) == 0
    assert cli_main(["--state", str(state_dir), "uribus", "recover"]) == 0


def test_failed_http_call_keeps_status_when_replayed_after_restart(tmp_path):
    state = tmp_path / "rest"
    uri = "proc://sandbox/check"
    executions = []

    def check(arguments, envelope):
        executions.append(envelope.command_id)
        raise UriBusError("CHECK_SOURCE_GONE", "no retained observation", status_http=410)

    for _ in range(2):
        with (
            closing(UrtLogStore(state)) as store,
            closing(UnifiedRegistry(state, policy=store.policy)) as registry,
        ):
            facade = UrtServiceFacade(store, UrnVault(state / "vault", policy=store.policy), registry)
            facade.uribus.register_handler(uri, check)
            server = build_rest_server(facade, host="127.0.0.1", port=0, default_ctx=_ctx())
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                client = HttpLoopbackUriTransport(f"http://127.0.0.1:{server.server_address[1]}")
                with pytest.raises(UriBusError) as failed:
                    client.call(uri, idempotency_key="missing-check")
                assert failed.value.code == "CHECK_SOURCE_GONE"
                assert failed.value.status_http == 410
            finally:
                server.shutdown()
                server.server_close()
                thread.join()
    assert len(executions) == 1


@pytest.mark.parametrize(("code", "retryable", "status"), [
    ("FORBIDDEN", False, 403),
    ("NO_HANDLER", False, 404),
    ("NO_HANDLER", True, 503),
])
def test_legacy_typed_failure_replays_with_its_builtin_status(tmp_path, code, retryable, status):
    from hashlib import sha256

    uri = "proc://sandbox/check"
    receipt = {"ok": False, "error": {"code": code, "message": "unavailable", "retryable": retryable}}
    digest = sha256(canonical_bus_bytes({"uri": uri, "args": {}})).hexdigest()
    with UrtLogStore(tmp_path) as store, closing(UriBus(store)) as bus:
        metadata = {"idem_id": bus._idem_id("default", "system", uri, "legacy-failure"), "input_digest": digest}
        plan = UrtEventRecord(event_id="legacy-plan", kind="intent", source="uribus", uri=OperationUri.parse(uri),
                              urt=UrtTime(at_us=1), status="planned", metadata=metadata)
        log = UrtEventRecord(event_id="legacy-log", kind="log", source="uribus", uri=plan.uri, urt=UrtTime(at_us=2),
                             causation_id=plan.event_id, status="failed", metadata={**metadata, "receipt": receipt})
        store.append_many([plan, log])
        # BUS-02: a replay is re-authorized against the handler registered now, so the
        # route must exist; the handler itself must never run on a replay.
        bus.register_handler(uri, lambda _args, _env: pytest.fail("replay must not execute"))
        with pytest.raises(UriBusError) as failed:
            bus.call(uri, idempotency_key="legacy-failure")
        assert failed.value.code == code
        assert failed.value.status_http == status
        assert failed.value.retryable is retryable


def test_durable_key_serializes_two_buses_and_replays_beyond_recent_events(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from dataclasses import replace

    uri = "proc://example/service/read"
    entered, release = threading.Event(), threading.Event()
    calls = []

    def read_status(args, env):
        calls.append(env.command_id)
        entered.set()
        assert release.wait(10)
        return {"ready": True}

    with UrtLogStore(tmp_path) as first, UrtLogStore(tmp_path) as second:
        with closing(UriBus(first)) as left, closing(UriBus(second)) as right, ThreadPoolExecutor(1) as pool:
            for bus in (left, right):
                bus.register_handler(uri, read_status)
            future = pool.submit(left.call, uri, idempotency_key="shared")
            try:
                assert entered.wait(10)
                with pytest.raises(UriBusConflictError, match="IDEMPOTENCY_IN_PROGRESS") as conflict:
                    right.call(uri, idempotency_key="shared")
                assert conflict.value.retryable
            finally:
                release.set()
            receipt = future.result(timeout=10)
            assert right.call(uri, idempotency_key="shared") == {**receipt, "replayed": True}
        log = first.get_record(receipt["log_event_id"])
        first.append_many([replace(log, event_id=f"filler-{i}", causation_id=None, metadata={}) for i in range(501)])

    with UrtLogStore(tmp_path) as store, closing(UriBus(store)) as restarted:
        restarted.register_handler(uri, read_status)
        assert restarted.call(uri, idempotency_key="shared") == {**receipt, "replayed": True}
    assert calls == [receipt["command_id"]]


def test_dispatch_rejects_key_whose_receipt_was_pruned(tmp_path):
    from urtlog.retention import compact_store

    uri = "proc://example/service/read"
    with UrtLogStore(tmp_path) as store, closing(UriBus(store)) as bus:
        calls = []
        bus.register_handler(uri, lambda args, env: calls.append(env.command_id) or {"ready": True})
        first = bus.call(uri, idempotency_key="pruned")
        bus.call(uri)
        compact_store(store, max_events=1, preserve_sources=(), vacuum=False)
        assert store.get_record(first["log_event_id"]) is None
        with pytest.raises(UriBusConflictError, match="IDEMPOTENCY_EXPIRED"):
            bus.call(uri, idempotency_key="pruned")
        assert len(calls) == 2


def test_invalid_dispatch_options_do_not_reserve_the_key(tmp_path):
    uri = "proc://example/service/read"
    with UrtLogStore(tmp_path) as store, closing(UriBus(store)) as bus:
        bus.register_handler(uri, lambda args, env: {"ready": True})
        with pytest.raises(ValueError, match="invalid placement_mode"):
            bus.call(uri, idempotency_key="check", placement_mode="invalid")
        saved = bus.call(uri, idempotency_key="check")
        assert saved["status"] == "succeeded"
        assert store.verify_chain()["links"] == 2


def test_loopback_clients_keep_retryable_in_progress_error(tmp_path):
    class Interrupted(BaseException):
        pass

    def interrupt(args, env):
        raise Interrupted

    uri = "proc://example/service/read"
    with UrtLogStore(tmp_path) as store, closing(UnifiedRegistry(tmp_path, policy=store.policy)) as registry:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault", policy=store.policy), registry)
        facade.uribus.register_handler(uri, interrupt)
        with pytest.raises(Interrupted):
            facade.uribus.call(uri, actor="heyasa", idempotency_key="still-running")
        with build_rest_server(facade, host="127.0.0.1", port=0, default_ctx=_ctx()) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                client = HttpLoopbackUriTransport(f"http://127.0.0.1:{server.server_address[1]}")
                with pytest.raises(UriBusError) as blocked:
                    client.call(uri, idempotency_key="still-running")
                assert blocked.value.code == "IDEMPOTENCY_IN_PROGRESS"
                assert blocked.value.status_http == 409
                assert blocked.value.retryable is True
            finally:
                server.shutdown()
                thread.join()


def test_http_loopback_transport_errors_and_proxy_bypass(monkeypatch) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://192.0.2.1:3128")
    monkeypatch.setenv("http_proxy", "http://192.0.2.1:3128")
    offline = HttpLoopbackUriTransport("http://127.0.0.1:9", timeout_s=0.2)
    with pytest.raises(UriBusError) as conn_err:
        offline.status()
    assert conn_err.value.code == "URIBUS_UNREACHABLE"
    assert conn_err.value.status_http == 503
    assert conn_err.value.retryable is True

    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class BadJsonHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            raw = b"{not-json"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), BadJsonHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        client = HttpLoopbackUriTransport(f"http://127.0.0.1:{server.server_port}", timeout_s=1.0)
        with pytest.raises(UriBusError) as bad_err:
            client.status()
        assert bad_err.value.code == "URIBUS_INVALID_RESPONSE"
        assert bad_err.value.status_http == 502
        assert bad_err.value.retryable is False
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2)


def test_inmemory_publish_isolates_failing_subscriber_and_nonce_gc_and_lock_eviction(tmp_path: Path) -> None:
    transport = InMemoryUriTransport()
    seen: list[str] = []
    transport.subscribe("urtl.>", lambda subj, _msg: (_ for _ in ()).throw(RuntimeError("boom")))
    transport.subscribe("urtl.>", lambda subj, _msg: seen.append(subj))
    delivered = transport.publish("urtl.demo.log.ok", {"ok": True})
    assert delivered == 1 and seen == ["urtl.demo.log.ok"]

    signer = UriBusSigner("node-x", b"secret-x")
    trust = UriBusTrustStore(max_skew_s=10.0, max_nonces=16)
    trust.enroll("node-x", signer.verifier)
    trust.verify(signer.sign({"i": 1}, now_s=100.0, nonce="old-1"), now_s=100.0)
    assert ("node-x", "old-1") in trust._nonces
    trust.verify(signer.sign({"i": 2}, now_s=200.0, nonce="new-1"), now_s=200.0)
    assert ("node-x", "old-1") not in trust._nonces

    with UrtLogStore(tmp_path) as store, closing(UriBus(store)) as bus:
        held = bus._idem_lock("held-key")
        held.acquire()
        try:
            for idx in range(4100):
                bus._idem_lock(f"k-{idx}")
            assert "held-key" in bus._idem_locks
            assert len(bus._idem_locks) <= 4096
        finally:
            held.release()


def test_recover_unsettled_plans_records_skipped_unauthorized_details(tmp_path: Path) -> None:
    uri = "proc://restricted/repair/apply"
    with UrtLogStore(tmp_path) as store, closing(UriBus(store, register_builtins=False)) as bus:
        bus.register_handler(uri, lambda _args, _env: {"ok": True}, allowed_roles=("admin",))
        planned = bus.call(uri, actor="alice", roles=("admin",), tenant="prod", plan_only=True)
        caller = AccessContext(principal="bob", roles=frozenset({"assistant"}), groups=frozenset({"ops"}), max_sensitivity="internal")
        rec = bus.recover_unsettled_plans(caller, tenant="prod", reexecute=True)
        assert rec["skipped_unauthorized"] == [planned["plan_event_id"]]
        assert rec["skipped_unauthorized_details"] == [
            {
                "event_id": planned["plan_event_id"],
                "uri": uri,
                "tenant": "prod",
                "owner_principal": "alice",
                "reason": "recovery_grant_denied",
            }
        ]


def test_http_loopback_transport_url_validation_redirect_block_and_size_caps() -> None:
    from urtlog.uribus import _MAX_HTTP_RESPONSE_BYTES

    for bad_url in (
        "file://localhost/etc/passwd",
        "http://u:p@127.0.0.1:18799",
        "http://127.0.0.1:18799?q=1",
        "http://127.0.0.1:18799#f",
    ):
        with pytest.raises(UriBusPlacementError) as exc_info:
            HttpLoopbackUriTransport(bad_url)
        assert exc_info.value.code == "REMOTE_LOOPBACK_REFUSED"

    mode = {"kind": "redirect"}

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if mode["kind"] == "redirect":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9999/v1/uribus/status")
                self.end_headers()
                return
            if mode["kind"] == "http_502":
                self.send_response(502)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"E" * 70_000)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"handlers":[],"pad":"' + (b"x" * (_MAX_HTTP_RESPONSE_BYTES + 32)) + b'"}')

        def log_message(self, _fmt: str, *args: object) -> None:
            return None

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        client = HttpLoopbackUriTransport(f"http://127.0.0.1:{srv.server_port}", timeout_s=3.0)
        with pytest.raises(UriBusError) as redir_exc:
            client.status()
        assert redir_exc.value.status_http == 302

        mode["kind"] = "oversized"
        with pytest.raises(UriBusError) as size_exc:
            client.status()
        assert size_exc.value.code == "URIBUS_RESPONSE_TOO_LARGE"
        assert size_exc.value.status_http == 502

        mode["kind"] = "http_502"
        with pytest.raises(UriBusError) as err_exc:
            client.status()
        assert err_exc.value.code == "HTTP_502"
        assert err_exc.value.status_http == 502
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)


def test_refused_calls_do_not_persist_plan_or_arguments(tmp_path: Path) -> None:
    from hashlib import sha256

    secret_val = "SECRET_TOKEN_VALUE_DO_NOT_LOG"
    args = {"value": secret_val}
    with UrtLogStore(tmp_path) as store, closing(UriBus(store, register_builtins=False)) as bus:
        bus.register_handler(
            "proc://lockerless/secrets/write",
            lambda a, _env: {"written": True},
            allowed_roles=("ops",),
            sensitivity="secret",
        )
        bus.register_handler(
            "proc://lockerless/secrets/ephemeral",
            lambda a, _env: {"written": True},
            allowed_roles=("ops",),
            sensitivity="secret",
            ephemeral_if=lambda _res: True,
        )

        # 1. Unknown URI (NO_HANDLER) — plain, idempotent, and plan_only
        for kwargs in ({}, {"idempotency_key": "k-nohandler"}, {"plan_only": True}):
            with pytest.raises(UriBusNotFoundError) as exc_nf:
                bus.call("proc://missing/secret/endpoint", args, actor="caller", roles=("assistant",), **kwargs)
            assert exc_nf.value.code == "NO_HANDLER"

        # 2. Role refusal (FORBIDDEN) on secret & ephemeral_if handlers
        for target_uri in ("proc://lockerless/secrets/write", "proc://lockerless/secrets/ephemeral"):
            with pytest.raises(UriBusAuthError) as exc_fb:
                bus.call(
                    target_uri,
                    args,
                    actor="caller",
                    roles=("assistant",),
                    idempotency_key=f"k-{target_uri.rsplit('/', 1)[-1]}",
                )
            assert exc_fb.value.code == "FORBIDDEN"

        # Verify zero PLAN records, zero arguments anywhere in JSONL or SQLite, and digests present
        jsonl_text = store.jsonl_path.read_text(encoding="utf-8")
        assert secret_val not in jsonl_text
        db_bytes = (tmp_path / "urilog.sqlite3").read_bytes()
        assert secret_val.encode("utf-8") not in db_bytes
        wal_path = tmp_path / "urilog.sqlite3-wal"
        if wal_path.exists():
            assert secret_val.encode("utf-8") not in wal_path.read_bytes()

        plans = store.conn.execute("SELECT COUNT(*) FROM events WHERE kind = 'intent' AND source = 'uribus'").fetchone()[0]
        assert plans == 0

        refusals = store.conn.execute(
            "SELECT event_id, status, record_json FROM events WHERE kind = 'log' AND source = 'uribus' ORDER BY seq"
        ).fetchall()
        assert len(refusals) == 5
        expected_no_handler_digest = sha256(
            canonical_bus_bytes({"uri": "proc://missing/secret/endpoint", "args": args})
        ).hexdigest()
        first_meta = json.loads(refusals[0]["record_json"])["metadata"]
        assert first_meta["input_digest"] == expected_no_handler_digest
        assert "arguments" not in first_meta
        assert first_meta["error"]["code"] == "NO_HANDLER"

        # Refused call with idempotency_key must not poison subsequent authorized execution
        res = bus.call(
            "proc://lockerless/secrets/write",
            args,
            actor="caller",
            roles=("ops",),
            idempotency_key="k-write",
        )
        assert res["ok"] is True
        assert res["result"] == {"written": True}
