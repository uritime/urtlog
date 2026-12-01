"""Regression tests for lock-free settled REST replays and configurable JSONL append fsync."""
from __future__ import annotations

from contextlib import closing
import json
import os
import threading
from urllib.request import Request, urlopen

from urtlog import UnifiedRegistry, UrtLogStore, UrnVault
from urtlog.dsl import OperationUri, UrtEventRecord, UrtTime
from urtlog.server import UrtServiceFacade, build_rest_server

STATUS_URI = OperationUri.parse("proc://example/service/status")


def _post_json(url: str, body: dict, *, timeout: float = 5.0) -> tuple[int, dict]:
    req = Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(req, timeout=timeout) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def _log_record(event_id: str, at_us: int) -> UrtEventRecord:
    return UrtEventRecord(
        event_id=event_id,
        kind="log",
        source="uribus",
        uri=STATUS_URI,
        urt=UrtTime(at_us=at_us),
        status="succeeded",
    )


def test_event_journal_fsync_default_on_and_opt_out(tmp_path, monkeypatch):
    calls: list[int] = []
    real_fsync = os.fsync

    def tracked_fsync(fd: int) -> None:
        calls.append(fd)
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", tracked_fsync)

    default_dir = tmp_path / "default"
    with UrtLogStore(default_dir) as store:
        assert store.append(_log_record("evt-sync-seed", 90)) is True
        calls.clear()
        assert store.append(_log_record("evt-sync-default", 100)) is True
        assert len(calls) == 1
        assert store.verify_chain()["ok"] is True

    optout_dir = tmp_path / "optout"
    monkeypatch.setenv("URTLOG_JSONL_FSYNC", "0")
    with UrtLogStore(optout_dir) as store:
        assert store.append(_log_record("evt-optout-seed", 190)) is True
        calls.clear()
        assert store.append(_log_record("evt-sync-optout", 200)) is True
        assert calls == []
        lines = (optout_dir / "events.jsonl").read_text(encoding="utf-8").splitlines()
        assert len(lines) == 2
        assert json.loads(lines[1])["event_id"] == "evt-sync-optout"
        assert store.verify_chain()["ok"] is True


def test_rest_settled_uribus_replay_bypasses_blocked_req_lock(tmp_path):
    with (
        closing(UrtLogStore(tmp_path / "store")) as store,
        closing(UnifiedRegistry(tmp_path / "reg")) as reg,
    ):
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg)
        gate = threading.Event()
        entered = threading.Event()

        facade.uribus.register_handler(
            "proc://test/fast/echo",
            lambda args, _env: {"echo": args.get("msg")},
            allowed_roles={"assistant"},
        )

        def blocking_handler(args, _env):
            entered.set()
            assert gate.wait(timeout=5.0)
            return {"unblocked": True}

        facade.uribus.register_handler(
            "proc://test/slow/block",
            blocking_handler,
            allowed_roles={"assistant"},
        )

        server = build_rest_server(facade, host="127.0.0.1", port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        blocker_exc: list[BaseException] = []
        blocker_res: list[dict] = []
        try:
            code, settled = _post_json(
                f"{base}/v1/uribus/call",
                {
                    "uri": "proc://test/fast/echo",
                    "arguments": {"msg": "hello"},
                    "idempotency_key": "settled-bypass-1",
                },
            )
            assert code == 200 and settled["ok"] is True and settled["replayed"] is False

            def run_blocking():
                try:
                    _, res = _post_json(
                        f"{base}/v1/uribus/call",
                        {"uri": "proc://test/slow/block", "arguments": {}},
                        timeout=6.0,
                    )
                    blocker_res.append(res)
                except BaseException as exc:  # pragma: no cover - surfaced below
                    blocker_exc.append(exc)

            blocker = threading.Thread(target=run_blocking, daemon=True)
            blocker.start()
            assert entered.wait(timeout=3.0)

            code2, replayed = _post_json(
                f"{base}/v1/uribus/call",
                {
                    "uri": "proc://test/fast/echo",
                    "arguments": {"msg": "hello"},
                    "idempotency_key": "settled-bypass-1",
                },
                timeout=1.5,
            )
            assert code2 == 200
            assert replayed["ok"] is True
            assert replayed["replayed"] is True
            assert replayed["plan_event_id"] == settled["plan_event_id"]
            assert replayed["result"] == {"echo": "hello"}

            gate.set()
            blocker.join(timeout=5.0)
            assert not blocker_exc
            assert blocker_res and blocker_res[0]["result"] == {"unblocked": True}
        finally:
            gate.set()
            server.shutdown()
            server.server_close()
