"""MCP serverInfo reports the real build version (ticket-028)."""
from __future__ import annotations

from pathlib import Path

from urtlog import AccessContext, PolyglotUriCatalog, UrtClient, UrtMcpServer, UrtServiceFacade
from urtlog import server as server_module

REPO_VERSION = (Path(__file__).resolve().parents[1] / "VERSION").read_text(encoding="utf-8").strip()


def test_package_version_matches_source_tree_version_file() -> None:
    assert server_module.package_version() == REPO_VERSION
    assert REPO_VERSION != "0.3.0"


def test_mcp_initialize_reports_package_version(tmp_path) -> None:
    ctx = AccessContext(principal="heyasa", roles=frozenset({"assistant"}), max_sensitivity="internal")
    with UrtClient(tmp_path / "state", source="t") as client:
        facade = UrtServiceFacade(client.store, client.vault, client.registry, PolyglotUriCatalog())
        resp = UrtMcpServer(facade, ctx).handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert resp["result"]["serverInfo"] == {"name": "uritime-urtlog", "version": REPO_VERSION}


def test_package_version_falls_back_to_installed_metadata(monkeypatch, tmp_path) -> None:
    fake = tmp_path / "pkg" / "src" / "urtlog" / "server.py"
    fake.parent.mkdir(parents=True)
    monkeypatch.setattr(server_module, "__file__", str(fake))
    monkeypatch.setattr("importlib.metadata.version", lambda name: "9.9.9")
    assert server_module.package_version() == "9.9.9"
