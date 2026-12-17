"""Tests for UriBus sandbox pilot, PLAN->LOG metrics, UrnVault separation, concurrency, and recovery."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
from itertools import count
import json
from pathlib import Path
import threading
import time

import pytest

from urtlog import (
    AccessContext,
    AccessDeniedError,
    Custody,
    DataRef,
    HttpLoopbackUriTransport,
    InMemoryUriTransport,
    OperationUri,
    UriBus,
    UriBusAuthError,
    UriBusConflictError,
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
)
from urtlog.cli import main as cli_main


def _ctx(principal: str = "heyasa", roles: frozenset[str] = frozenset({"assistant", "ops"})) -> AccessContext:
    return AccessContext(
        principal=principal,
        roles=roles,
        groups=frozenset({"ops"}) if "ops" in roles else frozenset(),
        max_sensitivity="restricted",
    )


def _seed_sandbox_check(store: UrtLogStore, *, status: str = "succeeded", event_id: str = "shs-check-1") -> None:
    store.append(
        UrtEventRecord(
            event_id=event_id,
            kind="log",
            source="proc://shs/router/repo_test_completed",
            urt=UrtTime(at_us=int(time.time() * 1_000_000)),
            uri=OperationUri.parse("proc://shs/router/repo_test_completed"),
            outputs=(
                DataRef(
                    urn="urn:shs:sandbox:repo_test:1",
                    role="result",
                    digest="sha-256;aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    sensitivity="internal",
                ),
            ),
            status=status,
            stage="completed",
            log_type="lifecycle",
            actor="shs:runner",
            sensitivity="internal",
            owner_principal="heyasa",
            repository="heyasa/willman",
            summary=f"Sandbox check {status}",
            custody=Custody(commissioned_by="heyasa", executed_by="shs:runner"),
        )
    )


def test_scoped_native_shs_receipts_use_visible_terminal_test_input(tmp_path: Path) -> None:
    from urtlog.uribus_pilot import query_last_sandbox_check

    repository = "maskservice/domains"
    suite = "tests/test_urtlog_bridge.py"
    with closing(UrtLogStore(tmp_path)) as store:
        sequence = count(1)

        def append(action, repo, test_suite, *, canonical=None, sensitivity="internal"):
            uri = f"proc://shs/router/{action}"
            stamp = next(sequence)
            event_id = f"receipt-{stamp}"
            store.append(UrtEventRecord(
                event_id=event_id, kind="log", source=uri, uri=OperationUri.parse(uri),
                urt=UrtTime(at_us=stamp), repository=canonical, actor="shs",
                status="failed" if action == "repo_test_failed" else "succeeded",
                sensitivity=sensitivity, owner_principal="shs",
                metadata={"out": {"input": {"repository": repo, "suite": test_suite}}},
            ))
            return event_id

        append("repo_test_completed", repository, suite)
        failed = append("repo_test_failed", repository, suite)
        append("repo_test_completed", "elsewhere/repo", suite)
        append("repo_test_completed", repository, suite, canonical="elsewhere/repo")
        other_suite = append("repo_test_completed", repository, "tests/test_other.py")
        append("repo_test_working", repository, suite)
        append("repo_test_completed", repository, suite, sensitivity="secret")
        ctx = AccessContext(principal="reader", roles=frozenset({"assistant"}), max_sensitivity="internal")
        filters = dict(service="shs", repository=repository, limit=1)
        latest = query_last_sandbox_check(store, ctx, **filters)
        assert latest["found"] and latest["event_id"] == other_suite
        result = query_last_sandbox_check(store, ctx, suite=suite, **filters)
        assert result["found"] and result["event_id"] == failed and result["status"] == "failed"
        assert result["repository"] == repository and result["suite"] == suite
        assert not query_last_sandbox_check(store, ctx, suite="unknown", **filters)["found"]
        with closing(UnifiedRegistry(tmp_path, policy=store.policy)) as registry:
            facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault", policy=store.policy), registry)
            request = {"uri": "proc://uribus/sandbox/last-check", "arguments": {**filters, "suite": suite},
                       "idempotency_key": "native-receipt"}
            try:
                first = facade.uribus_call(ctx, request)
                repeat = facade.uribus_call(ctx, request)
                assert first["result"] == result and repeat["replayed"]
                assert first["result_digest"] == repeat["result_digest"]
                assert store.get_record(first["log_event_id"]).causation_id == first["plan_event_id"]
            finally:
                facade.uribus.close()
        assert store.get_record(failed).repository is None
        with pytest.raises(ValueError):
            query_last_sandbox_check(store, ctx, suite=suite)


def test_sandbox_last_check_pilot_over_signed_mesh_and_vault(tmp_path: Path) -> None:
    state_a, state_b = tmp_path / "node-a", tmp_path / "node-b"
    net = InMemoryUriTransport()
    trust_a, trust_b = UriBusTrustStore(), UriBusTrustStore()
    key_a, key_b = b"node-a-test-hmac-key-00000000000", b"node-b-test-hmac-key-00000000000"
    s_a, s_b = UriBusSigner("node-a", key_a), UriBusSigner("node-b", key_b)
    for store_trust in (trust_a, trust_b):
        store_trust.enroll("node-a", key_a, roles=("assistant",))
        store_trust.enroll("node-b", key_b, roles=("node", "assistant"))

    with (
        closing(UrtLogStore(state_a)) as store_a,
        closing(UrtLogStore(state_b)) as store_b,
    ):
        _seed_sandbox_check(store_b, event_id="shs-check-live-1")
        vault_b = UrnVault(state_b / "vault", policy=store_b.policy)
        bus_a = UriBus(store_a, node_id="node-a", tenant="prod", transport=net, signer=s_a, trust=trust_a, register_builtins=False)
        bus_b = UriBus(store_b, node_id="node-b", tenant="prod", transport=net, signer=s_b, trust=trust_b, vault=vault_b, register_builtins=True)
        try:
            res = bus_a.call(
                "proc://uribus/sandbox/last-check",
                {"service": "shs"},
                actor="node-a",
                roles=("assistant",),
                idempotency_key="pilot-1",
            )
            assert res["ok"] is True
            assert res["replayed"] is False
            assert res["node"] == "node-b"
            assert res["plan_event_id"].startswith("uribus-plan-")
            assert res["log_event_id"] == f"uribus-log-{res['plan_event_id'].removeprefix('uribus-plan-')}"
            assert res["result"]["found"] is True
            assert res["result"]["event_id"] == "shs-check-live-1"
            assert res["result"]["repository"] == "heyasa/willman"

            raw, meta = vault_b.get(res["result_urn"], _ctx("node-a"))
            assert meta["digest"] == res["result_digest"]
            assert json.loads(raw.decode("utf-8"))["event_id"] == "shs-check-live-1"

            # Foreign principal is denied access to the owner's UrnVault result blob.
            with pytest.raises(AccessDeniedError):
                vault_b.get(res["result_urn"], _ctx("foreign-intruder", roles=frozenset({"viewer"})))

            # Unauthorized role is refused before executing handler.
            with pytest.raises(UriBusAuthError):
                bus_b.call("proc://uribus/sandbox/last-check", {"service": "shs"}, actor="guest-1", roles=("guest",))

            # Idempotent replay returns original receipt without creating a second PLAN/LOG execution.
            before_count = store_b.conn.execute("SELECT COUNT(*) FROM events WHERE source = 'uribus'").fetchone()[0]
            replay = bus_a.call(
                "proc://uribus/sandbox/last-check",
                {"service": "shs"},
                actor="node-a",
                roles=("assistant",),
                idempotency_key="pilot-1",
            )
            after_count = store_b.conn.execute("SELECT COUNT(*) FROM events WHERE source = 'uribus'").fetchone()[0]
            assert replay["replayed"] is True
            assert replay["plan_event_id"] == res["plan_event_id"]
            assert after_count == before_count
        finally:
            bus_a.close()
            bus_b.close()


def test_concurrent_idempotency_executes_once_and_restricted_vault_redacts_metadata(tmp_path: Path) -> None:
    calls = 0
    calls_lock = threading.Lock()
    with closing(UrtLogStore(tmp_path / "conc")) as store:
        vault = UrnVault(tmp_path / "conc" / "vault", policy=store.policy)
        bus = UriBus(store, node_id="local-conc", vault=vault, register_builtins=False)

        def run_op(args: dict, env) -> dict:
            nonlocal calls
            time.sleep(0.02)
            with calls_lock:
                calls += 1
                seq = calls
            return {"seq": seq, "confidential_note": "private-payload-value", "arg": args.get("x")}

        bus.register_handler("proc://test/op/secret", run_op, allowed_roles=("assistant",), sensitivity="restricted", placement_mode="local-only")
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [
                pool.submit(
                    bus.call,
                    "proc://test/op/secret",
                    {"x": 42},
                    actor="heyasa",
                    roles=("assistant",),
                    idempotency_key="race-1",
                )
                for _ in range(8)
            ]
            results = [f.result() for f in futs]

        assert calls == 1
        assert sum(1 for r in results if not r["replayed"]) == 1
        assert sum(1 for r in results if r["replayed"]) == 7
        first = next(r for r in results if not r["replayed"])
        raw, meta = vault.get(first["result_urn"], _ctx("heyasa"))
        assert meta["digest"] == first["result_digest"]
        assert json.loads(raw.decode("utf-8"))["confidential_note"] == "private-payload-value"
        with pytest.raises(AccessDeniedError):
            vault.get(first["result_urn"], _ctx("other-user", roles=frozenset({"assistant"})))

        log_row = store.get_record(first["log_event_id"])
        assert log_row is not None
        stored_result = log_row.metadata["receipt"]["result"]
        assert stored_result["redacted"] is True
        assert stored_result["vault_urn"] == first["result_urn"]
        assert "private-payload-value" not in json.dumps(log_row.to_dict())

        with pytest.raises(UriBusConflictError, match="IDEMPOTENCY_CONFLICT"):
            bus.call("proc://test/op/secret", {"x": 99}, actor="heyasa", roles=("assistant",), idempotency_key="race-1")


def test_recovery_reconciles_source_state_and_enforces_current_caller_grant(tmp_path: Path) -> None:
    exec_calls: list[str] = []
    with closing(UrtLogStore(tmp_path / "rec")) as store:
        bus = UriBus(store, node_id="rec-node", tenant="demo", register_builtins=False)
        bus.register_handler("proc://demo/tx/apply", lambda args, env: {"tx": args["id"]}, allowed_roles=("ops",))
        planned = bus.call("proc://demo/tx/apply", {"id": "tx-1"}, actor="alice", roles=("ops",), plan_only=True)

        # Foreign unprivileged caller cannot reconcile/re-execute Alice's unsettled plan.
        denied = bus.recover_unsettled_plans(_ctx("mallory", roles=frozenset({"viewer"})), tenant="demo", reexecute=True)
        assert denied["recovered_count"] == 0

        # Restarted bus with read-only reconcile_fn settles from source without re-executing handler.
        bus2 = UriBus(store, node_id="rec-node-2", tenant="demo", register_builtins=False)
        bus2.register_handler(
            "proc://demo/tx/apply",
            lambda args, env: exec_calls.append(args["id"]) or {"tx": args["id"]},
            allowed_roles=("ops",),
            reconcile_fn=lambda args, env: (True, {"tx": args["id"], "source_state": "already_committed"}),
        )
        # Same owner without ops role still cannot bypass handler role gate on current caller context.
        no_role = bus2.recover_unsettled_plans(_ctx("alice", roles=frozenset({"assistant"})), tenant="demo", reexecute=True)
        assert no_role["recovered_count"] == 0
        assert no_role["skipped_unauthorized"] == [planned["plan_event_id"]]
        assert exec_calls == []

        settled = bus2.recover_unsettled_plans(_ctx("alice", roles=frozenset({"ops"})), tenant="demo", reexecute=True)
        assert settled["recovered_count"] == 1
        assert settled["recovered"][0]["reconciled_from_source"] is True
        assert settled["recovered"][0]["result"]["source_state"] == "already_committed"
        assert exec_calls == []


def test_plan_to_log_metrics_and_rest_mcp_cli_pilot(tmp_path: Path) -> None:
    state_dir = tmp_path / "surfaces"
    with (
        closing(UrtLogStore(state_dir)) as store,
        closing(UnifiedRegistry(state_dir, policy=store.policy)) as reg,
    ):
        _seed_sandbox_check(store, event_id="shs-surface-1")
        vault = UrnVault(state_dir / "vault", policy=store.policy)
        facade = UrtServiceFacade(store, vault, reg)
        facade.uribus.register_handler("proc://test/fail", lambda args, env: (_ for _ in ()).throw(RuntimeError("boom")))
        srv = build_rest_server(facade, host="127.0.0.1", port=0, default_ctx=_ctx("heyasa"))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            client = HttpLoopbackUriTransport(f"http://127.0.0.1:{port}", principal="heyasa", roles=("assistant",))
            st = client.status()
            assert {"proc://uribus/sandbox/last-check", "proc://uribus/metrics/plan-to-log"} <= set(st["handlers"])

            sandbox_rest = client.call("proc://uribus/sandbox/last-check", {"service": "shs"}, idempotency_key="rest-sbx-1")
            assert sandbox_rest["ok"] is True
            assert sandbox_rest["result"]["event_id"] == "shs-surface-1"
            assert sandbox_rest["result_digest"].startswith("ni:///sha-256;")
            assert hashlib.sha256(vault.get(sandbox_rest["result_urn"], _ctx("heyasa"))[0]).hexdigest()

            pending = client.call("proc://uribus/system/ping", {"p": 1}, plan_only=True)
            assert pending["status"] == "planned"
            failed = client.call("proc://test/fail", {})
            assert failed["ok"] is False

            metrics_rest = client.call("proc://uribus/metrics/plan-to-log", {"window_seconds": 3600})
            m = metrics_rest["result"]
            assert m["schema"] == "uritime.uribus.plan-to-log-metrics/v1"
            assert m["plans_total"] >= 3
            assert m["settled_succeeded"] >= 1
            assert m["settled_failed"] == 1
            assert m["unsettled_pending"] == 1
            assert pending["plan_event_id"] in m["unsettled_plan_ids"]
            # The plan was made a moment ago: pending, but not stale.
            assert m["unsettled_stale"] == 0
            assert m["stale_after_seconds"] == 120
            strict = client.call("proc://uribus/metrics/plan-to-log",
                                 {"window_seconds": 3600, "stale_after_seconds": 0})["result"]
            assert strict["unsettled_pending"] == 1
            assert strict["unsettled_stale"] == 1
            assert m["blocker_counts"].get("EXECUTION_ERROR", 0) == 1
        finally:
            srv.shutdown()
            srv.server_close()

        mcp = UrtMcpServer(facade, _ctx("heyasa"))
        mcp_resp = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "uribus_call", "arguments": {"uri": "proc://uribus/sandbox/last-check", "arguments": {"service": "shs"}}},
            }
        )
        assert mcp_resp["result"]["structuredContent"]["result"]["event_id"] == "shs-surface-1"

    with pytest.raises(UriBusAuthError):
        cli_main(["--state", str(state_dir), "uribus", "call", "--uri", "proc://uribus/sandbox/last-check", "--args-json", '{"service":"shs"}'])
    assert cli_main(["--state", str(state_dir), "--role", "assistant", "uribus", "call", "--uri", "proc://uribus/sandbox/last-check", "--args-json", '{"service":"shs"}']) == 0
    assert cli_main(["--state", str(state_dir), "--role", "assistant", "uribus", "call", "--uri", "proc://uribus/metrics/plan-to-log"]) == 0


def test_recovery_claims_prepared_key_and_leaves_interrupted_execution_unsettled(tmp_path):
    class Interrupted(BaseException):
        pass

    uri = "proc://example/service/read"
    attempts = []

    def read_status(args, env):
        attempts.append(args["name"])
        if args["name"] == "interrupted":
            raise Interrupted
        return {"observed": args["name"]}

    with UrtLogStore(tmp_path) as store, closing(UriBus(store)) as bus:
        bus.register_handler(uri, read_status, allowed_roles=("ops",))
        opts = {"actor": "alice", "roles": ("ops",)}
        planned = bus.call(uri, {"name": "prepared"}, idempotency_key="prepared", plan_only=True, **opts)
        again = bus.call(uri, {"name": "prepared"}, idempotency_key="prepared", plan_only=True, **opts)
        assert again == {**planned, "replayed": True}
        with pytest.raises(Interrupted):
            bus.call(uri, {"name": "interrupted"}, idempotency_key="interrupted", **opts)

    with UrtLogStore(tmp_path) as store, closing(UriBus(store)) as bus:
        bus.register_handler(uri, read_status, allowed_roles=("ops",))
        recovered = bus.recover_unsettled_plans(_ctx("alice", roles=frozenset({"ops"})), reexecute=True)
        assert recovered["recovered_count"] == 1
        receipt = recovered["recovered"][0]
        assert receipt["plan_event_id"] == planned["plan_event_id"]
        assert receipt["command_id"] == planned["command_id"]
        skipped, = recovered["skipped_claims"].values()
        assert skipped == "in_progress"
        assert bus.call(uri, {"name": "prepared"}, idempotency_key="prepared", **opts) == {**receipt, "replayed": True}
    assert attempts == ["interrupted", "prepared"]


def test_uribus_reuse_summary_handler_acl_and_idempotency_replay(tmp_path: Path) -> None:
    from urtlog.uribus_pilot import compute_plan_to_log_metrics

    now_us = int(time.time() * 1_000_000)
    with closing(UrtLogStore(tmp_path)) as empty_store:
        zeroed = compute_plan_to_log_metrics(empty_store, _ctx(), window_seconds=3600)
        assert zeroed["plans_total"] == 0 and zeroed["conversion_rate"] == 0.0

    with closing(UrtLogStore(tmp_path / "live")) as store, closing(UriBus(store)) as bus:
        for idx, (uri_str, src, repo) in enumerate(
            (
                ("proc://shs/router/repo_test_completed", "shs", "heyasa/shs"),
                ("proc://twinpilot/observer/runner-health", "twinpilot-health-observer", "heyasa/twinpilot"),
                ("proc://heyasa/task/run", "heyasa", "heyasa/heyasa"),
            )
        ):
            store.append(
                UrtEventRecord(
                    event_id=f"reuse-ev-{idx}",
                    kind="log",
                    source=src,
                    urt=UrtTime(at_us=now_us - idx * 1_000_000),
                    uri=OperationUri.parse(uri_str),
                    status="succeeded",
                    stage="completed",
                    actor=src,
                    sensitivity="internal",
                    owner_principal="heyasa",
                    repository=repo,
                    summary=f"{repo} ok",
                )
            )

        handlers = set(bus.status()["handlers"])
        assert "proc://uribus/telemetry/reuse-summary" in handlers
        assert "proc://uribus/brief/get" not in handlers

        first = bus.call(
            "proc://uribus/telemetry/reuse-summary",
            {"window_seconds": 3600},
            actor="heyasa",
            roles=("ops",),
            idempotency_key="reuse-snap-1",
        )
        assert first["ok"] is True
        body = first["result"]
        assert body["schema"] == "uritime.uribus.reuse-summary/v1"
        assert body["sandbox_services"]["shs"] >= 1
        assert body["sandbox_services"]["twinpilot"] >= 1
        assert body["idempotency_keys_recorded"] >= 1
        assert body["uribus_share"] > 0
        assert body["plan_to_log"]["schema"] == "uritime.uribus.plan-to-log-metrics/v1"

        before_replay = store.conn.execute("SELECT COUNT(*) FROM events WHERE source = 'uribus'").fetchone()[0]
        replay = bus.call(
            "proc://uribus/telemetry/reuse-summary",
            {"window_seconds": 3600},
            actor="heyasa",
            roles=("ops",),
            idempotency_key="reuse-snap-1",
        )
        after_replay = store.conn.execute("SELECT COUNT(*) FROM events WHERE source = 'uribus'").fetchone()[0]
        assert replay == {**first, "replayed": True}
        assert after_replay == before_replay

        with pytest.raises(UriBusAuthError) as exc_info:
            bus.call("proc://uribus/telemetry/reuse-summary", {}, actor="viewer", roles=("assistant",))
        assert exc_info.value.status_http == 403


def test_compute_plan_to_log_metrics_uses_targeted_settlements_without_full_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from urtlog.uribus_pilot import compute_plan_to_log_metrics, register_uribus_pilot_handlers

    with closing(UrtLogStore(tmp_path / "store")) as store:
        vault = UrnVault(tmp_path / "vault")
        bus = UriBus(store, vault=vault, register_builtins=False)
        register_uribus_pilot_handlers(bus)
        bus.register_handler(
            "proc://uribus/demo/echo",
            lambda args, _env: {"echo": args.get("msg", "ok")},
            allowed_roles=("ops",),
            store_result_in_vault=False,
        )
        res = bus.call("proc://uribus/demo/echo", {"msg": "fast"}, actor="heyasa", roles=("ops",))
        assert res["ok"] is True

        full = store.settled_plan_statuses()
        targeted = store.settled_plan_statuses([res["plan_event_id"]])
        assert targeted == {res["plan_event_id"]: "succeeded"}
        assert full[res["plan_event_id"]] == "succeeded"

        idx_rows = {
            row[0]
            for row in store.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events'"
            )
        }
        assert "idx_events_causation_terminal" in idx_rows

        def _forbid_full_scan(_conn: object) -> dict[str, str]:
            raise AssertionError("full scan forbidden")

        monkeypatch.setattr("urtlog.settlements.latest_statuses", _forbid_full_scan)
        ops_ctx = AccessContext(principal="heyasa", roles=frozenset({"ops"}), groups=frozenset(), max_sensitivity="internal")
        metrics = compute_plan_to_log_metrics(store, ops_ctx, limit=50)
        assert metrics["plans_total"] >= 1
        assert metrics["settled_succeeded"] >= 1


def test_compute_plan_to_log_metrics_selects_newest_plans_when_bounded(tmp_path: Path) -> None:
    from urtlog.uribus_pilot import compute_plan_to_log_metrics

    with closing(UrtLogStore(tmp_path / "store")) as store:
        vault = UrnVault(tmp_path / "vault")
        bus = UriBus(store, vault=vault)
        bus.register_handler(
            "proc://uribus/demo/bounded",
            lambda args, _env: {"idx": args.get("idx")},
            allowed_roles=("ops",),
            store_result_in_vault=False,
        )
        for idx in range(8):
            res = bus.call("proc://uribus/demo/bounded", {"idx": idx}, actor="heyasa", roles=("ops",))
            assert res["ok"] is True

        ops_ctx = AccessContext(principal="heyasa", roles=frozenset({"ops"}), groups=frozenset(), max_sensitivity="internal")
        metrics = compute_plan_to_log_metrics(store, ops_ctx, limit=5)
        assert metrics["plans_total"] == 5
        assert metrics["settled_succeeded"] == 5
        assert metrics["conversion_rate"] == 1.0
        assert metrics["median_plan_to_log_ms"] is not None


def test_http_uribus_call_rejects_forbidden_before_acquiring_req_lock(tmp_path: Path) -> None:
    import urllib.error
    import urllib.request
    from urtlog.server import UrtServiceFacade, build_rest_server

    with closing(UrtLogStore(tmp_path / "store")) as store:
        vault = UrnVault(tmp_path / "vault")
        registry = UnifiedRegistry(tmp_path / "registry")
        facade = UrtServiceFacade(store, vault, registry)
        entered = threading.Event()
        release = threading.Event()

        def slow_handler(_args: dict, _env: object) -> dict:
            entered.set()
            assert release.wait(timeout=5.0)
            return {"done": True}

        facade.uribus.register_handler(
            "proc://uribus/test/slow", slow_handler, allowed_roles=("ops",), store_result_in_vault=False
        )
        facade.uribus.register_handler(
            "proc://uribus/test/restricted",
            lambda _args, _env: {"ok": True},
            allowed_roles=("admin",),
            store_result_in_vault=False,
        )
        server = build_rest_server(facade, host="127.0.0.1", port=0)
        port = server.server_port
        t_srv = threading.Thread(target=server.serve_forever, daemon=True)
        t_srv.start()
        try:
            def call_slow() -> None:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/v1/uribus/call",
                    data=json.dumps({"uri": "proc://uribus/test/slow", "arguments": {}}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-Urtlog-Roles": "ops"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    assert resp.status == 200

            holder = threading.Thread(target=call_slow, daemon=True)
            holder.start()
            assert entered.wait(timeout=5.0)

            bad_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/uribus/call",
                data=json.dumps({"uri": "proc://uribus/test/restricted", "arguments": {}}).encode("utf-8"),
                headers={"Content-Type": "application/json", "X-Urtlog-Roles": "assistant"},
                method="POST",
            )
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                urllib.request.urlopen(bad_req, timeout=1.0)
            assert exc_info.value.code == 403
            release.set()
            holder.join(timeout=5.0)
            assert not holder.is_alive()
        finally:
            release.set()
            server.shutdown()
            server.server_close()


def test_reuse_summary_and_metrics_match_acl_redaction_and_urn_drop(tmp_path: Path) -> None:
    from urtlog.security_acl import AclRule, SecurityPolicy
    from urtlog.uribus_pilot import compute_plan_to_log_metrics, compute_uribus_reuse_summary

    policy = SecurityPolicy(
        rules=(
            AclRule(
                rule_id="drop-secret-urn",
                target="urn",
                path_prefix="res/secret-box",
                min_sensitivity="internal",
                on_deny="drop",
                allowed_roles=frozenset({"admin"}),
            ),
            AclRule(
                rule_id="redact-ops-uri",
                target="uri",
                path_prefix="op/proc/uribus/private",
                min_sensitivity="internal",
                on_deny="redact",
                allowed_roles=frozenset({"admin"}),
            ),
        )
    )
    now_us = int(time.time() * 1_000_000)
    with closing(UrtLogStore(tmp_path / "store", policy=policy)) as store:
        # 1. Dropped via output URN rule even though URI itself is visible.
        store.append(
            UrtEventRecord(
                event_id="plan-urn-drop",
                kind="intent",
                source="uribus",
                urt=UrtTime(at_us=now_us - 4_000),
                uri=OperationUri.parse("proc://uribus/public/step"),
                outputs=(DataRef(urn="urn:secret-box:item:1", role="result", sensitivity="internal"),),
                status="planned",
                actor="ops-user",
                sensitivity="internal",
                owner_principal="ops-user",
                metadata={"tenant": "acme"},
            )
        )
        # 2. Redacted URI must hide tenant metadata and failure error codes for non-admin viewer.
        store.append(
            UrtEventRecord(
                event_id="plan-redacted-uri",
                kind="intent",
                source="uribus",
                urt=UrtTime(at_us=now_us - 3_000),
                uri=OperationUri.parse("proc://uribus/private/op"),
                status="planned",
                actor="ops-user",
                sensitivity="internal",
                owner_principal="ops-user",
                metadata={"tenant": "acme"},
            )
        )
        store.append(
            UrtEventRecord(
                event_id="log-redacted-uri",
                kind="log",
                source="uribus",
                urt=UrtTime(at_us=now_us - 2_000),
                uri=OperationUri.parse("proc://uribus/private/op"),
                status="failed",
                causation_id="plan-redacted-uri",
                actor="ops-user",
                sensitivity="internal",
                owner_principal="ops-user",
                summary="secret failure detail",
                metadata={"receipt": {"error": {"code": "SECRET_ERR"}}},
            )
        )
        # 3. Visible URI and clean URN for ops viewer.
        store.append(
            UrtEventRecord(
                event_id="plan-visible",
                kind="intent",
                source="uribus",
                urt=UrtTime(at_us=now_us - 1_500),
                uri=OperationUri.parse("proc://shs/sandbox/check"),
                status="planned",
                actor="ops-user",
                sensitivity="internal",
                owner_principal="ops-user",
                metadata={"tenant": "acme"},
            )
        )
        store.append(
            UrtEventRecord(
                event_id="log-visible",
                kind="log",
                source="uribus",
                urt=UrtTime(at_us=now_us - 500),
                uri=OperationUri.parse("proc://shs/sandbox/check"),
                status="failed",
                causation_id="plan-visible",
                actor="ops-user",
                sensitivity="internal",
                owner_principal="ops-user",
                summary="sandbox failed",
                metadata={"receipt": {"error": {"code": "SANDBOX_FAIL"}}},
            )
        )

        viewer_ctx = AccessContext(
            principal="viewer",
            roles=frozenset({"assistant"}),
            groups=frozenset(),
            max_sensitivity="internal",
        )
        viewer_summary = compute_uribus_reuse_summary(store, viewer_ctx, window_seconds=3600)
        assert viewer_summary["events_sampled"] == 4
        assert viewer_summary["sandbox_services"] == {"shs": 2, "twinpilot": 0, "sandbox": 0}
        assert viewer_summary["plan_to_log"]["plans_total"] == 2
        assert viewer_summary["plan_to_log"]["settled_failed"] == 2
        assert viewer_summary["plan_to_log"]["blocker_counts"] == {"[redacted]": 1, "SANDBOX_FAIL": 1}

        # Tenant filter must not leak redacted metadata.tenant ("acme"), falling back to "default".
        acme_metrics = compute_plan_to_log_metrics(store, viewer_ctx, window_seconds=3600, tenant="acme")
        assert acme_metrics["plans_total"] == 1
        assert acme_metrics["blocker_counts"] == {"SANDBOX_FAIL": 1}

        admin_ctx = AccessContext(
            principal="root",
            roles=frozenset({"admin", "ops"}),
            groups=frozenset({"ops"}),
            max_sensitivity="secret",
        )
        admin_acme = compute_plan_to_log_metrics(store, admin_ctx, window_seconds=3600, tenant="acme")
        assert admin_acme["plans_total"] == 3
        assert admin_acme["blocker_counts"] == {"SECRET_ERR": 1, "SANDBOX_FAIL": 1}

        # Verify project_record produces identical redacted DSL/outputs when URI and output URN are redacted.
        rows = store.query(viewer_ctx, limit=10)
        assert {r["event_id"] for r in rows} == {"plan-redacted-uri", "log-redacted-uri", "plan-visible", "log-visible"}
        redacted_rows = {r["event_id"]: r for r in rows}
        assert redacted_rows["log-redacted-uri"]["summary"] == "[redacted]"
        assert "uri" in redacted_rows["log-redacted-uri"]["redacted_fields"]


def test_sandbox_last_check_and_kind_queries_avoid_temp_sort_with_indexes(tmp_path: Path) -> None:
    from urtlog.uribus_pilot import query_last_sandbox_check

    with closing(UrtLogStore(tmp_path / "store")) as store:
        _seed_sandbox_check(store, status="succeeded", event_id="shs-check-idx-1")
        idx_rows = {
            row[0]
            for row in store.conn.execute("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events'")
        }
        assert {"idx_events_service_kind_time", "idx_events_kind_time"} <= idx_rows

        # Legacy store missing new indexes must backfill them cleanly on reopen.
        store.conn.execute("DROP INDEX idx_events_service_kind_time")
        store.conn.execute("DROP INDEX idx_events_kind_time")
        store.conn.commit()
    with closing(UrtLogStore(tmp_path / "store")) as reopened:
        reopened_idx = {
            row[0]
            for row in reopened.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events'"
            )
        }
        assert {"idx_events_service_kind_time", "idx_events_kind_time"} <= reopened_idx

        svc_plan = " ".join(
            row[3]
            for row in reopened.conn.execute(
                "EXPLAIN QUERY PLAN SELECT e.record_json, e.at_us, e.seq FROM events e "
                "WHERE e.kind = 'log' AND e.uri_service = 'shs' ORDER BY e.at_us DESC, e.seq DESC LIMIT 50"
            ).fetchall()
        )
        kind_plan = " ".join(
            row[3]
            for row in reopened.conn.execute(
                "EXPLAIN QUERY PLAN SELECT e.record_json, e.at_us, e.seq FROM events e "
                "WHERE e.kind = 'log' ORDER BY e.at_us DESC, e.seq DESC LIMIT 50"
            ).fetchall()
        )
        assert "idx_events_service_kind_time" in svc_plan
        assert "TEMP B-TREE" not in svc_plan
        assert "idx_events_kind_time" in kind_plan
        assert "TEMP B-TREE" not in kind_plan

        res = query_last_sandbox_check(reopened, _ctx(), service="shs")
        assert res["found"] is True
        assert res["event_id"] == "shs-check-idx-1"


def test_pilot_metrics_skip_urn_lookup_when_policy_cannot_drop_and_preserve_when_drop_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import urtlog.uribus_pilot as uribus_pilot
    from urtlog.security_acl import AclRule, SecurityPolicy
    from urtlog.uribus_pilot import compute_plan_to_log_metrics, compute_uribus_reuse_summary

    now_us = int(time.time() * 1_000_000)

    def seed(store: UrtLogStore) -> None:
        store.append(
            UrtEventRecord(
                event_id="plan-secret-urn",
                kind="intent",
                source="uribus",
                urt=UrtTime(at_us=now_us - 2_000),
                uri=OperationUri.parse("proc://uribus/public/step"),
                outputs=(DataRef(urn="urn:secret-box:item:1", role="result", sensitivity="secret"),),
                status="planned",
                actor="ops-user",
                sensitivity="internal",
                owner_principal="ops-user",
            )
        )
        store.append(
            UrtEventRecord(
                event_id="log-secret-urn",
                kind="log",
                source="uribus",
                urt=UrtTime(at_us=now_us - 1_000),
                uri=OperationUri.parse("proc://uribus/public/step"),
                outputs=(DataRef(urn="urn:secret-box:item:1", role="result", sensitivity="secret"),),
                status="succeeded",
                stage="completed",
                actor="ops-user",
                sensitivity="internal",
                owner_principal="ops-user",
                causation_id="plan-secret-urn",
            )
        )

    orig_lookup = uribus_pilot._urn_refs_by_event_id
    lookup_calls = 0

    def spy_lookup(store: UrtLogStore, event_ids: list[str]):
        nonlocal lookup_calls
        lookup_calls += 1
        return orig_lookup(store, event_ids)

    monkeypatch.setattr(uribus_pilot, "_urn_refs_by_event_id", spy_lookup)

    viewer = AccessContext(principal="viewer", roles=frozenset({"assistant"}), max_sensitivity="internal")
    with closing(UrtLogStore(tmp_path / "default-policy", policy=SecurityPolicy(default_on_deny="mask"))) as store:
        seed(store)
        metrics = compute_plan_to_log_metrics(store, viewer, source="uribus", window_seconds=3600)
        summary = compute_uribus_reuse_summary(store, viewer, window_seconds=3600)
        assert lookup_calls == 0
        assert metrics["plans_total"] == 1
        assert summary["events_sampled"] == 2

    drop_default_policy = SecurityPolicy(default_on_deny="drop")
    with closing(UrtLogStore(tmp_path / "drop-default", policy=drop_default_policy)) as store:
        seed(store)
        metrics = compute_plan_to_log_metrics(store, viewer, source="uribus", window_seconds=3600)
        assert lookup_calls > 0
        assert metrics["plans_total"] == 0

    lookup_calls = 0
    rule_drop_policy = SecurityPolicy(
        default_on_deny="mask",
        rules=(
            AclRule(
                rule_id="drop-secret-urn",
                target="urn",
                path_prefix="res/secret-box",
                min_sensitivity="internal",
                on_deny="drop",
                allowed_roles=frozenset({"admin"}),
            ),
        ),
    )
    with closing(UrtLogStore(tmp_path / "drop-rule", policy=rule_drop_policy)) as store:
        seed(store)
        metrics = compute_plan_to_log_metrics(store, viewer, source="uribus", window_seconds=3600)
        assert lookup_calls > 0
        assert metrics["plans_total"] == 0


def test_register_handler_refuses_an_exact_duplicate_pattern(tmp_path: Path) -> None:
    """A second handler under the same pattern could never run; refuse it explicitly."""
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UriBus(store, register_builtins=False)) as bus:
        bus.register_handler("proc://uribus/demo/echo", lambda _a, _e: {"node": "first"}, allowed_roles=("ops",))

        with pytest.raises(UriBusConflictError) as refusal:
            bus.register_handler("proc://uribus/demo/echo", lambda _a, _e: {"node": "second"}, allowed_roles=("ops",))

        served = bus.call("proc://uribus/demo/echo", {}, actor="probe", roles=("ops",))

    assert refusal.value.code == "HANDLER_EXISTS"
    assert refusal.value.status_http == 409
    assert served["result"] == {"node": "first"}


def test_register_handler_allows_distinct_overlapping_patterns(tmp_path: Path) -> None:
    """The guard is exact-pattern only; overlap stays legal and keeps first-match dispatch."""
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UriBus(store, register_builtins=False)) as bus:
        bus.register_handler("proc://uribus/demo/*", lambda _a, _e: {"node": "wildcard"}, allowed_roles=("ops",))
        bus.register_handler("proc://uribus/demo/echo", lambda _a, _e: {"node": "exact"}, allowed_roles=("ops",))

        served = bus.call("proc://uribus/demo/echo", {}, actor="probe", roles=("ops",))

    assert served["result"] == {"node": "wildcard"}

