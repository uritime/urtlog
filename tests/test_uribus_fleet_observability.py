"""Tests for Phase 2 read-only UriBus fleet, LLM, validator, conformance, drift, and registry handlers."""
from __future__ import annotations

from contextlib import closing
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import threading
import pytest

from urtlog import (
    AccessContext,
    CapabilityGrant,
    ServicePermissionEngine,
    UnifiedRegistry,
    UrtLogStore,
    UrtServiceFacade,
    UrnVault,
)

from functools import partial
from tests.support import uribus_access_context, uribus_facade

_ctx = uribus_access_context
_facade = partial(uribus_facade, grant_id="grant-fleet-obs")
from urtlog.resource_access import export_resource_access_catalog
from urtlog.uribus_fleet_observability import FLEET_OBSERVABILITY_HANDLERS, _CACHE, _validate_loopback_url


def _start_health_server(payload: dict[str, object]) -> tuple[HTTPServer, str]:
    body = json.dumps(payload).encode("utf-8")

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return None

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"


def test_llm_providers_status_probes_loopback_and_redacts_secrets(tmp_path: Path) -> None:
    _CACHE._data.clear()
    s1, u1 = _start_health_server({"status": "ok", "version": "1.14.0"})
    s2, u2 = _start_health_server({"status": "ok"})
    order_file = tmp_path / "order.env"
    order_file.write_text("SUBLLM_PROVIDER_ORDER=cursor-cli,claude-cli,zai\nAPI_KEY=secret-should-hide\n")
    policy_file = tmp_path / "policy.toml"
    policy_file.write_text(
        '[providers.cursor-cli]\nenabled = true\npriority = 11\nmodel = "cursor-auto"\napi_key = "topsecret"\n'
    )
    try:
        with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
            facade = _facade(tmp_path, store, reg)
            res = facade.uribus_call(
                _ctx(),
                {
                    "uri": "proc://uribus/llm/providers/status",
                    "arguments": {
                        "urls": {"subllm_proxy": u1, "subllm_cursor_api": u2, "oqllm_lan": u1},
                        "order_env_file": str(order_file),
                        "policy_file": str(policy_file),
                        "bypass_cache": True,
                    },
                },
            )
            assert res["ok"] is True
            out = res["result"]
            assert out["schema"] == "uritime.uribus.llm-providers-status/v1"
            assert out["healthy_count"] == 3
            assert out["all_healthy"] is True
            assert out["provider_order"] == ["cursor-cli", "claude-cli", "zai"]
            assert out["primary_provider"] == "cursor-cli"
            assert out["policy_providers"]["cursor-cli"] == {"enabled": True, "priority": 11, "model": "cursor-auto"}
            assert "topsecret" not in json.dumps(out)
            assert "secret-should-hide" not in json.dumps(out)

            with pytest.raises(ValueError, match="non-loopback"):
                _validate_loopback_url("http://192.168.1.10:11435")
            bad = facade.uribus_call(
                _ctx(),
                {
                    "uri": "proc://uribus/llm/providers/status",
                    "arguments": {"urls": {"subllm_proxy": "http://192.168.1.10:11435"}, "bypass_cache": True},
                },
            )
            assert bad["ok"] is False
    finally:
        s1.shutdown()
        s2.shutdown()


def test_validator_status_aggregates_receipts_and_omits_secrets(tmp_path: Path) -> None:
    _CACHE._data.clear()
    env_file = tmp_path / "validator.env"
    env_file.write_text(
        "VALIDATOR_ROOT=/tmp/releases/28a8d4d6\nEXECUTION_PROFILE=production\nGITHUB_PRIVATE_KEY_PEM=SECRET_PEM\n"
    )
    receipts = tmp_path / "receipts"
    (receipts / "r1").mkdir(parents=True)
    (receipts / "r2").mkdir(parents=True)
    (receipts / "r1/validator-direct-pr-report.json").write_text(
        json.dumps({"repository": "semcod/monag", "pull_request": 206, "ticket": "ticket-174", "status": "merged", "merged": True, "llm_verdict": "APPROVE"})
    )
    (receipts / "r2/validator-direct-pr-report.json").write_text(
        json.dumps({"repository": "subactor/repair-agent", "pull_request": 47, "status": "blocked", "merged": False, "error": "PUBLICATION_REPOSITORY_BUSY", "reasons": ["PUBLICATION_REPOSITORY_BUSY"]})
    )

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        res = facade.uribus_call(
            _ctx(),
            {
                "uri": "proc://uribus/validator/status",
                "arguments": {"env_file": str(env_file), "receipts_dir": str(receipts), "bypass_cache": True},
            },
        )
        assert res["ok"] is True
        out = res["result"]
        assert out["active_release"] == "28a8d4d6"
        assert out["execution_profile"] == "production"
        assert out["counts"]["merged"] == 1
        assert out["counts"]["blocked"] == 1
        assert out["counts"]["busy_count"] == 1
        assert "SECRET_PEM" not in json.dumps(out)


def test_wellman_fleet_conformance_detects_missing_and_projection_drift(tmp_path: Path) -> None:
    _CACHE._data.clear()
    ws = tmp_path / "github"
    r1 = ws / "semcod/okrepo"
    (r1 / ".git").mkdir(parents=True)
    (r1 / ".governance").mkdir(parents=True)
    m_bytes = b'{"standard":{"version":"0.20.168"}}'
    (r1 / ".governance/manifest.json").write_bytes(m_bytes)
    (r1 / ".governance/standard-adoption.json").write_text(
        json.dumps({"mode": "enforce", "adoptions": [{"id": "a", "artifacts": [{"target": ".governance/manifest.json", "sha256": hashlib.sha256(m_bytes).hexdigest()}]}]})
    )
    (r1 / "deployment.json").write_text(
        json.dumps({"schema": "wellmanifest.deployment/v1", "automation": {"mode": "auto-update-pull", "requireValidatorAttestation": True}})
    )

    r2 = ws / "semcod/driftrepo"
    (r2 / ".git").mkdir(parents=True)
    (r2 / ".governance").mkdir(parents=True)
    (r2 / ".governance/manifest.json").write_bytes(m_bytes)
    (r2 / ".governance/standard-adoption.json").write_text(
        json.dumps({"mode": "enforce", "adoptions": [{"id": "a", "artifacts": [{"target": ".governance/manifest.json", "sha256": "0" * 64}]}]})
    )

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        res = facade.uribus_call(
            _ctx(),
            {
                "uri": "proc://uribus/wellman/fleet/conformance",
                "arguments": {"workspace_root": str(ws), "orgs": ["semcod"], "bypass_cache": True},
            },
        )
        assert res["ok"] is True
        out = res["result"]
        assert out["total_repos"] == 2
        assert out["deployment_adopted_count"] == 1
        assert out["auto_update_pull_count"] == 1
        assert out["missing_repos"] == ["semcod/driftrepo"]
        assert out["drifted_repos"] == ["semcod/driftrepo"]


def test_deployment_drift_and_registry_list_and_resource_access_export(tmp_path: Path) -> None:
    _CACHE._data.clear()
    prod_cfg = tmp_path / "production.json"
    prod_cfg.write_text("{}")
    prod_cfg.chmod(0o600)
    prod_status = tmp_path / "production.json.status.json"
    prod_status.write_text(json.dumps({"phase": "failed", "code": "endpoint_unavailable", "consecutiveFailures": 1134}))
    val_env = tmp_path / "local-validator.env"
    val_env.write_text("VALIDATOR_ROOT=/tmp/releases/28a8d4d6\n")
    rel_dir = tmp_path / "releases"
    (rel_dir / "28a8d4d6").mkdir(parents=True)

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        drift = facade.uribus_call(
            _ctx(),
            {
                "uri": "proc://uribus/deployment/drift",
                "arguments": {
                    "production_config": str(prod_cfg),
                    "production_status": str(prod_status),
                    "validator_env": str(val_env),
                    "validator_releases_dir": str(rel_dir),
                    "bypass_cache": True,
                },
            },
        )["result"]
        assert drift["production_update"]["config_mode"] == "0600"
        assert drift["production_update"]["unsafe_permissions"] is False
        assert drift["production_update"]["status"]["code"] == "endpoint_unavailable"
        assert drift["validator"]["active_release"] == "28a8d4d6"
        assert drift["validator"]["release_drift"] is False

        listed = facade.uribus_call(_ctx(), {"uri": "proc://uribus/registry/list", "arguments": {"family": "uribus"}})
        assert listed["ok"] is True
        assert set(FLEET_OBSERVABILITY_HANDLERS) - {"proc://uribus/registry/list"} <= set(listed["result"]["handlers"])
        all_listed = facade.uribus_call(_ctx(), {"uri": "proc://uribus/registry/list", "arguments": {}})["result"]
        assert set(FLEET_OBSERVABILITY_HANDLERS) <= set(all_listed["handlers"])

        catalog = export_resource_access_catalog(reg, _ctx(), uribus=facade.uribus, limit=100)
        exported = {entry["address"]: entry["effects"] for entry in catalog.get("resources", []) if entry.get("address", "").startswith("proc://")}
        for uri in FLEET_OBSERVABILITY_HANDLERS:
            assert exported[uri] == ["observe"]


def test_deployment_drift_edge_cases_and_repo_drift(tmp_path: Path) -> None:
    import os
    import subprocess
    from urtlog.uribus_fleet_observability import _handle_deployment_drift

    _CACHE._data.clear()
    prod_cfg = tmp_path / "production.json"
    prod_cfg.write_text("{}")
    prod_cfg.chmod(0o644)
    prod_status = tmp_path / "production.json.status.json"
    prod_status.write_text("{not-json")

    val_env = tmp_path / "local-validator.env"
    val_env.write_text("VALIDATOR_ROOT=/tmp/releases/oldrel\n")
    rel_dir = tmp_path / "releases"
    old_d = rel_dir / "oldrel"
    new_d = rel_dir / "newrel"
    old_d.mkdir(parents=True)
    new_d.mkdir(parents=True)
    os.utime(old_d, (1000.0, 1000.0))
    os.utime(new_d, (2000.0, 2000.0))

    ws = tmp_path / "ws"
    repo_dir = ws / "semcod" / "demo"
    repo_dir.mkdir(parents=True)
    subprocess.run(["git", "-C", str(repo_dir), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "t@example.invalid"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Test"], check=True)
    (repo_dir / "deployment.json").write_text(json.dumps({"source": {"revision": "0" * 40}}))
    subprocess.run(["git", "-C", str(repo_dir), "add", "deployment.json"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "init"], check=True)

    res = _handle_deployment_drift({
        "production_config": str(prod_cfg),
        "production_status": str(prod_status),
        "validator_env": str(val_env),
        "validator_releases_dir": str(rel_dir),
        "workspace_root": str(ws),
        "repositories": ["../bad", "noslash", "semcod/missing", "semcod/demo"],
        "bypass_cache": True,
    })
    assert res["production_update"]["unsafe_permissions"] is True
    assert res["production_update"]["status"] == {"phase": "unreadable"}
    assert res["validator"]["active_release"] == "oldrel"
    assert res["validator"]["newest_release"] == "newrel"
    assert res["validator"]["release_drift"] is True
    assert res["repository_drift_count"] == 1
    assert res["repositories"][0]["repository"] == "semcod/demo"
    assert res["repositories"][0]["drifted"] is True

    with pytest.raises(ValueError, match="at most 20"):
        _handle_deployment_drift({"repositories": [f"semcod/r{i}" for i in range(21)]})
