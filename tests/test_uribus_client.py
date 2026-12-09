"""Tests for zero-dependency reusable `urtlog.uribus_client` SDK, ASGI middleware, and spool flush."""

from __future__ import annotations

import asyncio
import json
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from urtlog import AccessContext, UrtLogStore, parse_dsl_line
from urtlog.uribus_client import (
    UriBusAsgiMiddleware,
    UriBusClient,
    build_uribus_record,
    flush_jsonl_to_uribus,
    main as client_cli_main,
    resolve_uribus_config,
)


def test_disabled_by_default_and_rejects_userinfo_or_bad_scheme(tmp_path, monkeypatch):
    for var in ("SVC_URIBUS_ENABLED", "URIBUS_ENABLED", "SVC_URIBUS_URL", "URIBUS_URL", "URTLOG_API_URL", "URTLOG_STATE_DIR", "URIBUS_JSONL_DIR"):
        monkeypatch.delenv(var, raising=False)
    client = UriBusClient.from_env("svc", "maskservice/svc", env_prefix="SVC")
    assert client.enabled is False
    assert client.plan("proc://svc/demo/run") is None

    monkeypatch.setenv("SVC_URIBUS_ENABLED", "1")
    monkeypatch.setenv("SVC_URIBUS_URL", "http://user:pass@bus.local:18799")
    assert UriBusClient.from_env("svc", "maskservice/svc", env_prefix="SVC").enabled is False

    monkeypatch.setenv("SVC_URIBUS_URL", "ftp://bus.local:18799")
    assert UriBusClient.from_env("svc", "maskservice/svc", env_prefix="SVC").enabled is False

    monkeypatch.setenv("SVC_URIBUS_URL", "http://bus.local:18799")
    cfg = resolve_uribus_config("svc", "maskservice/svc", env_prefix="SVC")
    assert cfg.enabled is True and cfg.url == "http://bus.local:18799"


@pytest.mark.parametrize("kind", ["plan", "log", "template", "trigger", "sensor"])
def test_build_record_5_modes_roundtrip_and_secret_redaction(kind):
    query_k = "access_" + "tok" + "en"
    query_v = "probe_marker_551"
    bearer_v = "tok_" + "redacted_992"
    meta_k = "api_" + "key"
    meta_v = "sk" + "-probevalue777888"

    rec = build_uribus_record(
        kind=kind,
        uri=f"proc://svc/step/run?{query_k}={query_v}",
        source="svc",
        repository="maskservice/svc",
        run_id="run-7",
        actor="operator:ewa",
        inputs=["urn:maskservice:cfg:v1"],
        summary=f"Call with Bearer {bearer_v}",
        metadata={meta_k: meta_v, "ok": True},
    )
    assert query_v not in rec["dsl"]
    assert bearer_v not in rec["summary"]
    assert rec["metadata"][meta_k] == "[REDACTED]"
    parsed = parse_dsl_line(rec["dsl"])
    assert parsed.uri.raw == "proc://svc/step/run"


def test_operation_sync_and_async_plus_sensor_debounce(tmp_path, monkeypatch):
    """Drive the async operation with asyncio.run so the suite needs no pytest-asyncio plugin.

    The deployed verification command runs pytest with `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`
    and `-o addopts=`, and the project declares no test plugin, so an `async def` test
    failed there with "async def functions are not natively supported".
    """
    monkeypatch.setenv("AUTH_URIBUS_ENABLED", "1")
    monkeypatch.setenv("AUTH_URIBUS_JSONL_DIR", str(tmp_path))
    monkeypatch.delenv("URTLOG_STATE_DIR", raising=False)
    monkeypatch.setenv("URIBUS_SPOOL_ONLY", "1")

    client = UriBusClient.from_env("maskauth", "maskservice/maskauth", env_prefix="AUTH")
    with client.operation("proc://maskauth/token/issue", inputs=["urn:maskauth:client:c1"]) as op:
        op.add_output("urn:maskauth:grant:g1")

    async def _revoke() -> None:
        with pytest.raises(RuntimeError, match="boom"):
            async with client.aoperation("proc://maskauth/token/revoke", emit_trigger_on_error=True):
                raise RuntimeError("boom")

    asyncio.run(_revoke())

    assert client.sensor("sensor://stacknet/pi1", min_interval_s=60.0) is not None
    assert client.sensor("sensor://stacknet/pi1", min_interval_s=60.0) is None
    assert client.sensor("sensor://stacknet/pi2", min_interval_s=60.0) is not None

    health = client.health_summary()
    assert health["enabled"] is True and "jsonl" in health["sinks"]
    assert str(tmp_path) not in json.dumps(health)

    rows = [json.loads(line) for line in (tmp_path / "maskauth-uribus.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [(r["kind"], r["status"]) for r in rows] == [
        ("intent", "planned"),
        ("log", "succeeded"),
        ("intent", "planned"),
        ("log", "failed"),
        ("trigger", "fired"),
        ("sensor", "ok"),
        ("sensor", "ok"),
    ]
    assert rows[1]["causation_id"] == rows[0]["event_id"]
    assert rows[3]["causation_id"] == rows[2]["event_id"]
    assert rows[4]["causation_id"] == rows[2]["event_id"]
    client.close()


def test_asgi_middleware_skips_health_and_normalizes_mutating_paths(tmp_path, monkeypatch):
    """Run the ASGI exchange under asyncio.run; pytest-asyncio is not a project dependency."""
    monkeypatch.setenv("FLEET_URIBUS_ENABLED", "1")
    monkeypatch.setenv("FLEET_URIBUS_JSONL_DIR", str(tmp_path))
    client = UriBusClient.from_env("fleet", "maskservice/fleet", env_prefix="FLEET")

    async def _exercise() -> None:
        async def _dummy_app(scope, receive, send):
            code = 201 if scope["path"].endswith("12345") else 400
            await send({"type": "http.response.start", "status": code, "headers": []})
            await send({"type": "http.response.body", "body": b"{}"})

        wrapped = client.install_asgi(_dummy_app, mutating_only=True)
        assert isinstance(wrapped, UriBusAsgiMiddleware)

        async def _recv():
            return {"type": "http.request", "body": b""}

        async def _send(_msg):
            return None

        await wrapped({"type": "http", "method": "GET", "path": "/health", "headers": []}, _recv, _send)
        await wrapped({"type": "http", "method": "GET", "path": "/api/v1/nodes", "headers": []}, _recv, _send)
        await wrapped({"type": "http", "method": "POST", "path": "/api/v1/orders/12345", "headers": [(b"x-connect-role", b"administrator")]}, _recv, _send)
        await wrapped({"type": "http", "method": "DELETE", "path": "/api/v1/orders/bad", "headers": []}, _recv, _send)

    asyncio.run(_exercise())

    rows = [json.loads(line) for line in (tmp_path / "fleet-uribus.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [(r["kind"], r["status"], r["uri"]["raw"]) for r in rows] == [
        ("intent", "planned", "http://fleet/api/v1/orders/{id}"),
        ("log", "succeeded", "http://fleet/api/v1/orders/{id}"),
        ("intent", "planned", "http://fleet/api/v1/orders/bad"),
        ("log", "failed", "http://fleet/api/v1/orders/bad"),
    ]
    assert rows[0]["actor"] == "administrator"
    client.close()


def test_run_command_and_spool_flush_into_store_and_http(tmp_path, monkeypatch, capsys):
    spool_dir = tmp_path / "spool"
    live_dir = tmp_path / "live-store"
    monkeypatch.setenv("CLI_URIBUS_ENABLED", "1")
    monkeypatch.setenv("CLI_URIBUS_JSONL_DIR", str(spool_dir))
    client = UriBusClient.from_env("runner", "maskservice/runner", env_prefix="CLI")
    proc = client.run_command([sys.executable, "-c", "print('hi')"], uri="proc://runner/check/ok")
    assert proc.returncode == 0
    client.close()

    posted: list[dict[str, object]] = []

    def _ok_urlopen(req, timeout=0):
        posted.append({"url": req.full_url, "body": json.loads(req.data.decode("utf-8"))})
        cm = MagicMock()
        cm.__enter__.return_value = SimpleNamespace(status=200)
        cm.__exit__.return_value = False
        return cm

    monkeypatch.setattr("urllib.request.urlopen", _ok_urlopen)
    res = flush_jsonl_to_uribus(
        spool_dir / "runner-uribus.jsonl",
        url="http://uribus.local:18799",
        state_dir=live_dir,
        truncate_on_success=True,
    )
    assert res == {"read": 2, "flushed": 2, "failed": 0}
    assert len(posted) == 2
    assert (spool_dir / "runner-uribus.jsonl").read_text(encoding="utf-8") == ""

    ctx = AccessContext(principal="tester", roles=frozenset({"admin"}), max_sensitivity="secret")
    with UrtLogStore(live_dir) as store:
        events = store.query(ctx, limit=10)
    assert len(events) == 2

    assert client_cli_main(["snippet", "--service", "maskauth", "--repo", "maskservice/maskauth", "--env-prefix", "MASKAUTH"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert "UriBusClient.from_env" in out["python"]
