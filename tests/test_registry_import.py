"""Tests for `urtlog registry-import` CLI command (PLF-29701)."""
from __future__ import annotations

import json
from pathlib import Path
import sqlite3
from typing import Any

import pytest

from urtlog import benchmark, poa_refresh, registry as registry_module
from urtlog.cli import main


def _sample_poa_payloads() -> dict[str, dict[str, Any]]:
    return {
        "http://127.0.0.1:11437/v1/poa/registry": {
            "version": "1.0.0",
            "systems": ["oqllm"],
            "operations": [
                {
                    "id": "oqllm:status",
                    "uri": "proc://oqllm/ops/status/v1",
                    "system": "oqllm",
                    "kind": "proc",
                    "desc": "Read OQLLM proxy runtime health",
                    "effects": ["read"],
                    "canonical": True,
                },
                {
                    "id": "dockuri:list",
                    "uri": "proc://dockuri/ops/container/list",
                    "system": "dockuri",
                    "kind": "proc",
                    "desc": "List Docker containers",
                    "effects": ["read"],
                    "canonical": True,
                },
            ],
        },
        "http://127.0.0.1:8780/v1/poa/registry": {
            "version": "1.0.0",
            "systems": ["willman"],
            "operations": [
                {
                    "id": "willman:status",
                    "uri": "proc://willman/projects/status/v1",
                    "system": "willman",
                    "kind": "proc",
                    "desc": "Read Willman project queue status",
                    "effects": ["pure"],
                    "canonical": True,
                }
            ],
        },
    }


def test_registry_import_poa_and_search_acl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    snapshot = benchmark.build_benchmark_catalog_snapshot()
    payloads = _sample_poa_payloads()

    monkeypatch.setattr(registry_module, "fetch_poa_catalog", lambda timeout=5.0: snapshot)
    monkeypatch.setattr(poa_refresh, "fetch_poa_catalog", lambda timeout=5.0: snapshot)
    monkeypatch.setattr(poa_refresh, "fetch_loopback_json", lambda url, timeout=5.0: payloads[url])

    state_dir = tmp_path / "urtlog-state"
    rc = main(["--state", str(state_dir), "registry-import"])
    out = json.loads(capsys.readouterr().out)

    assert rc == 0
    assert out["schema"] == "uritime.urtlog.registry-import/v1"
    assert out["dry_run"] is False
    assert out["ok"] is True
    assert out["catalog_imported"] == 0
    assert out["mcp_imported"] == 0
    assert out["total_imported"] == 3
    assert out["poa_refresh"]["catalog"]["active_snapshot"] is True
    assert out["poa_refresh"]["catalog"]["declarations"] == len(snapshot["declarations"])
    assert out["errors"] == []

    # Internal clearance sees imported URIs with their declared effects
    assert main(["--state", str(state_dir), "registry-search", "--kind", "uri", "--limit", "50"]) == 0
    search_internal = json.loads(capsys.readouterr().out)
    by_uri = {item["address"]: item for item in search_internal["items"]}
    assert "proc://oqllm/ops/status/v1" in by_uri
    assert by_uri["proc://oqllm/ops/status/v1"]["effects"] == ["read"]
    assert by_uri["proc://willman/projects/status/v1"]["effects"] == ["pure"]

    # Public clearance hides internal URI entries (ACL fail-closed)
    assert main(["--state", str(state_dir), "--clearance", "public", "registry-search", "--kind", "uri", "--limit", "50"]) == 0
    search_public = json.loads(capsys.readouterr().out)
    assert search_public["count"] == 0


def test_registry_import_local_catalog_and_mcp(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dockuri_file = tmp_path / "dockuri.json"
    dockuri_file.write_text(
        json.dumps(
            {
                "operations": [
                    {
                        "uri": "proc://dockuri/ops/inspect/v1",
                        "effects": ["read"],
                        "language": "python",
                        "target": "dockuri.ops:inspect",
                        "version": "1.2.0",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    mcp_file = tmp_path / "mcp.json"
    mcp_file.write_text(
        json.dumps(
            {
                "schema": "wellmanifest.mcp/registry/v1",
                "revision": "rev-mcp-1",
                "operations": [
                    {
                        "id": "mcp:taskand:reconcile",
                        "uri": "proc://taskand/standards/reconcile",
                        "owner": "taskand/core",
                        "effect": "pure",
                        "available": True,
                        "description": "Reconcile standards snapshot",
                    },
                    {
                        "id": "mcp:paxlet:compose",
                        "uri": "proc://heyasa/apps/compose/v1",
                        "owner": "heyasa/apps",
                        "effect": ["write", "manifest"],
                        "available": True,
                        "description": "Compose Paxlet app manifest",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    state_dir = tmp_path / "state"
    rc = main(
        [
            "--state",
            str(state_dir),
            "registry-import",
            "--skip-catalog",
            "--no-default-poa-urls",
            "--dockuri-registry",
            str(dockuri_file),
            "--mcp-registry",
            str(mcp_file),
        ]
    )
    out = json.loads(capsys.readouterr().out)

    assert rc == 0
    assert out["ok"] is True
    assert out["poa_refresh"] is None
    assert out["catalog_imported"] == 1
    assert out["mcp_imported"] == 2
    assert out["total_imported"] == 3
    assert out["errors"] == []

    # Importing local catalogs/MCP manifests must not touch poa_current
    conn = sqlite3.connect(state_dir / "registry.sqlite3")
    try:
        assert conn.execute("SELECT count(*) FROM poa_current").fetchone()[0] == 0
    finally:
        conn.close()

    assert main(["--state", str(state_dir), "registry-search", "--kind", "uri", "--limit", "50"]) == 0
    items = json.loads(capsys.readouterr().out)["items"]
    by_uri = {item["address"]: item for item in items}
    assert by_uri["proc://dockuri/ops/inspect/v1"]["owner"] == "dockuri"
    assert by_uri["proc://dockuri/ops/inspect/v1"]["effects"] == ["read"]
    assert by_uri["proc://taskand/standards/reconcile"]["owner"] == "taskand/core"
    assert by_uri["proc://heyasa/apps/compose/v1"]["effects"] == ["write", "manifest"]


def test_registry_import_dry_run_does_not_create_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    snapshot = benchmark.build_benchmark_catalog_snapshot()
    payloads = _sample_poa_payloads()
    monkeypatch.setattr(poa_refresh, "fetch_poa_catalog", lambda timeout=5.0: snapshot)
    monkeypatch.setattr(poa_refresh, "fetch_loopback_json", lambda url, timeout=5.0: payloads[url])

    mcp_file = tmp_path / "mcp.json"
    mcp_file.write_text(
        json.dumps(
            {
                "operations": [
                    {"uri": "proc://dockuri/ops/dry/v1", "owner": "dockuri", "effect": "read", "available": True}
                ]
            }
        ),
        encoding="utf-8",
    )

    untouched = tmp_path / "untouched-state"
    rc = main(["--state", str(untouched), "registry-import", "--dry-run", "--mcp-registry", str(mcp_file)])
    out = json.loads(capsys.readouterr().out)

    assert rc == 0
    assert out["dry_run"] is True
    assert out["ok"] is True
    assert out["mcp_imported"] == 1
    assert out["total_imported"] == 4
    assert not untouched.exists()


def test_registry_import_error_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. No sources selected
    rc_empty = main(["--state", str(tmp_path / "s1"), "registry-import", "--skip-catalog", "--no-default-poa-urls"])
    out_empty = json.loads(capsys.readouterr().out)
    assert rc_empty == 1
    assert out_empty["ok"] is False
    assert out_empty["errors"] == ["No import sources selected"]

    # 2. Non-loopback POA URL rejected
    rc_bad_url = main(
        [
            "--state",
            str(tmp_path / "s2"),
            "registry-import",
            "--skip-catalog",
            "--no-default-poa-urls",
            "--poa-url",
            "https://example.com/v1/poa/registry",
        ]
    )
    out_bad_url = json.loads(capsys.readouterr().out)
    assert rc_bad_url == 1
    assert out_bad_url["ok"] is False
    assert out_bad_url["errors"]

    # 3. --strict fails when POA source raises OSError
    snapshot = benchmark.build_benchmark_catalog_snapshot()
    monkeypatch.setattr(registry_module, "fetch_poa_catalog", lambda timeout=5.0: snapshot)
    monkeypatch.setattr(poa_refresh, "fetch_poa_catalog", lambda timeout=5.0: snapshot)

    def _boom(url: str, timeout: float = 5.0) -> dict[str, Any]:
        raise OSError("connection refused")

    monkeypatch.setattr(poa_refresh, "fetch_loopback_json", _boom)
    rc_strict = main(["--state", str(tmp_path / "s3"), "registry-import", "--strict"])
    out_strict = json.loads(capsys.readouterr().out)
    assert rc_strict == 1
    assert out_strict["ok"] is False

    # 4. Malformed MCP JSON returns exit code 1 with error recorded
    bad_mcp = tmp_path / "bad_mcp.json"
    bad_mcp.write_text('{"operations": "not-a-list"}', encoding="utf-8")
    rc_bad_mcp = main(
        [
            "--state",
            str(tmp_path / "s4"),
            "registry-import",
            "--skip-catalog",
            "--no-default-poa-urls",
            "--mcp-registry",
            str(bad_mcp),
        ]
    )
    out_bad_mcp = json.loads(capsys.readouterr().out)
    assert rc_bad_mcp == 1
    assert out_bad_mcp["ok"] is False
    assert out_bad_mcp["errors"]
