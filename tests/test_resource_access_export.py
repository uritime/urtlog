from __future__ import annotations

from datetime import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re

import pytest

from urtlog import PolyglotUriCatalog, RegistryEntry, UnifiedRegistry
from urtlog import registry as registry_module
from urtlog.cli import main as cli_main
from urtlog.delegation_runtime import sync_tellmesh_services_and_devices
from urtlog.dsl import format_utc_us, parse_utc_us
from urtlog.resource_access import BOUNDARY, SCHEMA_ID, SELF_ADDRESS, export_resource_access_catalog
from urtlog.security import AccessContext

OPERATOR = AccessContext(principal="operator", roles=frozenset({"assistant"}), max_sensitivity="secret")
GUEST = AccessContext(principal="guest", roles=frozenset({"viewer"}), max_sensitivity="public")
START = parse_utc_us("2026-12-01T09:00:00Z")
LOCATOR = re.compile(r"\A[a-z][a-z0-9+.-]{0,31}:[A-Za-z0-9._~:/@%+-]{1,287}\Z")
IDENT = re.compile(r"\A[a-z][a-z0-9._-]{0,95}\Z")
MUTATING = {"write", "provision", "actuate", "destroy"}


def _snapshot(*uris: str, issued_us: int) -> dict:
    payload = {
        "schema": "oqllm.poa.catalog/v1",
        "issuer": "oqllm/proxy",
        "declarations": [
            {"uri": u, "system": "heyasa", "kind": "proc", "desc": "Inspect", "effects": ["read"],
             "aliases": [], "canonical": True}
            for u in uris
        ],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return {
        **payload,
        "revision": "sha256:" + hashlib.sha256(encoded).hexdigest(),
        "issued_at": format_utc_us(issued_us),
        "expires_at": format_utc_us(issued_us + 300_000_000),
    }


def _seed(reg: UnifiedRegistry, monkeypatch: pytest.MonkeyPatch) -> tuple[PolyglotUriCatalog, str]:
    bound = "proc://heyasa/status/inspect/v1"
    monkeypatch.setattr(registry_module, "_utc_now_us", lambda: START)
    monkeypatch.setattr(registry_module, "fetch_poa_catalog", lambda _: _snapshot(bound, issued_us=START))
    reg.refresh_poa_catalog()
    catalog = PolyglotUriCatalog()
    catalog.register_python(bound, lambda ctx, refs: None, effects=("read",))
    reg.upsert(RegistryEntry("observed:proc://heyasa/backlog/scan/v1", "uri",
                             "proc://heyasa/backlog/scan/v1", effects=(), available=False,
                             canonical=False, revision="observed"))
    reg.upsert(RegistryEntry("mutating", "uri", "proc://heyasa/files/delete/v1", effects=("write",)))
    sync_tellmesh_services_and_devices(
        reg,
        services=[
            {"url": "http://127.0.0.1:11437", "owner": "oqllm/proxy", "effects": ["read"]},
            {"url": "https://panel.example.test:8443/api", "owner": "tellmesh", "effects": ["write"]},
        ],
        devices=[{"urn": "urn:heyasa:device:lab-relay", "device_id": "lab-relay", "owner": "heyasa"}],
        credentials=[{"urn": "urn:tellmesh:cred:panel-key", "owner": "tellmesh"}],
    )
    return catalog, bound


def _assert_conforming_shape(doc: dict) -> None:
    """Hermetic subset of `wellmanifest.resource-access-catalog/v1` invariants."""
    assert doc["schema"] == SCHEMA_ID and doc["boundary"] == BOUNDARY and doc["gaps"] == []
    assert set(doc) == {"$schema", "schema", "catalogId", "sourceRevision", "observedAt",
                        "resources", "gaps", "boundary"}
    catalog_time = datetime.fromisoformat(doc["observedAt"].replace("Z", "+00:00"))
    ids, keys = set(), set()
    for item in doc["resources"]:
        assert IDENT.fullmatch(item["id"]) and item["id"] not in ids
        ids.add(item["id"])
        assert (item["kind"], item["address"]) not in keys
        keys.add((item["kind"], item["address"]))
        assert LOCATOR.fullmatch(item["address"]) and "?" not in item["address"]
        assert not set(item["effects"]) & MUTATING
        prov = item["provenance"]
        observed = datetime.fromisoformat(prov["observedAt"].replace("Z", "+00:00"))
        assert observed <= catalog_time
        if prov["expiresAt"] is not None:
            assert datetime.fromisoformat(prov["expiresAt"].replace("Z", "+00:00")) > observed
        if prov["mode"] == "discovered":
            assert item["invocable"] is False and prov["expiresAt"] is not None
        if item["kind"] == "credential-ref":
            assert item["address"].startswith("vault://") and not item["effects"] and not item["invocable"]
        if item["invocable"]:
            assert item["effects"]


def _full_validator():
    root = os.environ.get("WELLMANIFEST_ACCOUNT_RUNTIME_STANDARD")
    if not root:
        return None
    path = Path(root) / "resource_access_conformance.py"
    spec = importlib.util.spec_from_file_location("resource_access_conformance", path)
    module = importlib.util.module_from_spec(spec)
    import sys
    sys.path.insert(0, str(Path(root)))
    spec.loader.exec_module(module)
    contracts = module.ResourceAccessContracts()
    contracts.integrity()
    return lambda doc: module.validate_resource_access(contracts, doc)


def test_export_maps_kinds_and_keeps_fail_closed_availability(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with UnifiedRegistry(tmp_path) as reg:
        catalog, bound = _seed(reg, monkeypatch)
        skipped: dict[str, int] = {}
        doc = export_resource_access_catalog(reg, OPERATOR, catalog=catalog, now_us=START + 1_000_000,
                                             skipped_out=skipped)
    _assert_conforming_shape(doc)
    by_address = {item["address"]: item for item in doc["resources"]}

    op = by_address[bound]
    assert op["kind"] == "operation" and op["invocable"] is True and op["effects"] == ["read"]
    assert op["provenance"]["sourceRef"] == "registry://uritime.urtlog/poa-catalog/v1"

    observed = by_address["proc://heyasa/backlog/scan/v1"]
    assert observed["provenance"]["mode"] == "discovered" and observed["invocable"] is False

    assert by_address["http://127.0.0.1:11437"]["kind"] == "service"
    assert by_address["http://127.0.0.1:11437"]["invocable"] is True
    assert by_address["urn:heyasa:device:lab-relay"]["kind"] == "device"
    cred = by_address["vault://uritime.urtlog/urn:tellmesh:cred:panel-key"]
    assert cred["kind"] == "credential-ref" and cred["invocable"] is False
    assert by_address[SELF_ADDRESS]["kind"] == "data-source"

    # Mutating entries cannot be expressed without grant + readback, so they are skipped.
    assert "proc://heyasa/files/delete/v1" not in by_address
    assert "https://panel.example.test:8443/api" not in by_address
    assert skipped["mutating"] == 2

    validate = _full_validator()
    if validate is not None:
        validate(doc)


def test_unbound_uri_entries_never_become_invocable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with UnifiedRegistry(tmp_path) as reg:
        _seed(reg, monkeypatch)
        doc = export_resource_access_catalog(reg, OPERATOR, catalog=None, now_us=START + 1_000_000)
    _assert_conforming_shape(doc)
    assert not [i for i in doc["resources"] if i["kind"] == "operation" and i["invocable"]]


def test_acl_hides_secret_credentials_and_empty_registry_stays_valid(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with UnifiedRegistry(tmp_path / "a") as reg:
        catalog, _ = _seed(reg, monkeypatch)
        doc = export_resource_access_catalog(reg, GUEST, catalog=catalog, now_us=START + 1_000_000)
    _assert_conforming_shape(doc)
    assert not [i for i in doc["resources"] if i["kind"] == "credential-ref"]

    with UnifiedRegistry(tmp_path / "b") as reg:
        empty = export_resource_access_catalog(reg, GUEST, now_us=START)
    _assert_conforming_shape(empty)
    assert [i["address"] for i in empty["resources"]] == [SELF_ADDRESS]
    validate = _full_validator()
    if validate is not None:
        validate(doc)
        validate(empty)


def test_expired_poa_snapshot_drops_invocable_operations(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with UnifiedRegistry(tmp_path) as reg:
        catalog, bound = _seed(reg, monkeypatch)
        later = START + 600_000_000
        monkeypatch.setattr(registry_module, "_utc_now_us", lambda: later)
        doc = export_resource_access_catalog(reg, OPERATOR, catalog=catalog, now_us=later)
    _assert_conforming_shape(doc)
    assert bound not in {i["address"] for i in doc["resources"] if i["invocable"]}


def test_cli_registry_export_writes_catalog(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    state = tmp_path / "state"
    out = tmp_path / "catalog.json"
    code = cli_main(["--state", str(state), "--principal", "operator", "--clearance", "secret",
                     "registry-export", "--output", str(out)])
    assert code == 0
    doc = json.loads(out.read_text(encoding="utf-8"))
    _assert_conforming_shape(doc)
    assert json.loads(capsys.readouterr().err.strip().splitlines()[-1])["resources"] >= 1


def test_url_and_urn_not_starved_by_many_uri_entries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with UnifiedRegistry(tmp_path) as reg:
        catalog, _ = _seed(reg, monkeypatch)
        for idx in range(600):
            reg.upsert(RegistryEntry(f"obs:{idx}", "uri", f"proc://heyasa/obs/op_{idx:03d}/v1",
                                     effects=(), available=False, canonical=False, revision="observed"))
        doc = export_resource_access_catalog(reg, OPERATOR, catalog=catalog, limit=256, now_us=START + 1_000_000)
    _assert_conforming_shape(doc)
    by_address = {item["address"]: item for item in doc["resources"]}
    assert by_address["http://127.0.0.1:11437"]["invocable"] is True
    assert by_address["urn:heyasa:device:lab-relay"]["kind"] == "device"


def test_rest_resource_access_catalog_exports_declared_uribus_handlers(tmp_path: Path) -> None:
    from contextlib import closing
    import http.client
    import threading
    from urtlog import UrtLogStore, UrnVault
    from urtlog.server import UrtServiceFacade, build_rest_server

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg)
        server = build_rest_server(facade, host="127.0.0.1", port=0, default_ctx=OPERATOR)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
            conn.request("GET", "/v1/resource-access/catalog")
            resp = conn.getresponse()
            assert resp.status == 200
            doc = json.loads(resp.read().decode("utf-8"))
        finally:
            server.shutdown()
            server.server_close()
    _assert_conforming_shape(doc)
    by_address = {item["address"]: item for item in doc["resources"]}
    assert by_address["proc://uribus/system/ping"]["invocable"] is True
    assert by_address["proc://uribus/system/ping"]["provenance"]["mode"] == "declared"
    assert by_address["proc://uribus/device/discover"]["invocable"] is True


def test_declared_uribus_handlers_are_not_starved_by_registry_limit(tmp_path: Path) -> None:
    from contextlib import closing
    from urtlog import UrtLogStore, UrnVault
    from urtlog.server import UrtServiceFacade

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        for idx in range(30):
            urn = f"urn:demo:dataset:item-{idx:02d}"
            reg.upsert(RegistryEntry(urn, "urn", urn, effects=("read",), available=True))
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg)
        doc = export_resource_access_catalog(reg, OPERATOR, uribus=facade.uribus, limit=25)
    _assert_conforming_shape(doc)
    by_address = {item["address"]: item for item in doc["resources"]}
    assert by_address["proc://uribus/system/ping"]["invocable"] is True
    assert by_address["proc://uribus/system/ping"]["provenance"]["mode"] == "declared"
    assert by_address["proc://uribus/decision/d1"]["invocable"] is True
    assert by_address["proc://uribus/device/discover"]["invocable"] is True


def test_rest_exports_all_read_only_uribus_handlers_and_uses_higher_default_limit(tmp_path: Path) -> None:
    from contextlib import closing
    import http.client
    import threading
    from urtlog import UrtLogStore, UrnVault
    from urtlog.server import UrtServiceFacade, build_rest_server
    from urtlog.uribus_attach import register_urirun_framework_discovery_handler

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        for idx in range(300):
            urn = f"urn:obs:sensor:item-{idx:03d}"
            reg.upsert(RegistryEntry(f"observed:{idx}", "urn", urn, effects=("observe",), available=False, canonical=False, revision="observed"))
        reg.upsert(RegistryEntry("tellmesh:res:users", "urn", "urn:tellmesh:resource:users-view",
                                 system="tellmesh", effects=("read",), available=True, canonical=True, revision="1.0.0"))
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg)
        register_urirun_framework_discovery_handler(facade.uribus, reg)
        server = build_rest_server(facade, host="127.0.0.1", port=0, default_ctx=OPERATOR)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
            conn.request("GET", "/v1/resource-access/catalog")
            resp = conn.getresponse()
            assert resp.status == 200
            doc = json.loads(resp.read().decode("utf-8"))
        finally:
            server.shutdown()
            server.server_close()

    _assert_conforming_shape(doc)
    by_address = {item["address"]: item for item in doc["resources"]}
    for uri in ("proc://urirun/frameworks/list", "proc://uribus/delegation/authorize", "proc://uribus/task/plan"):
        assert by_address[uri]["invocable"] is True
        assert by_address[uri]["provenance"]["mode"] == "declared"
    assert "urn:tellmesh:resource:users-view" in by_address
    assert len(doc["resources"]) > 256


def test_canonical_urn_and_uri_not_starved_by_many_observed_urns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with UnifiedRegistry(tmp_path) as reg:
        catalog, _ = _seed(reg, monkeypatch)
        for idx in range(350):
            urn = f"urn:aaa:observed:item-{idx:03d}"
            reg.upsert(RegistryEntry(f"observed:urn:{idx}", "urn", urn, effects=("observe",), available=False, canonical=False, revision="observed"))
        reg.upsert(RegistryEntry("tellmesh:res:invoices", "urn", "urn:tellmesh:resource:invoices-view",
                                 system="tellmesh", effects=("read",), available=True, canonical=True, revision="1.0.0"))
        reg.upsert(RegistryEntry("tellmesh:op:weather", "uri", "proc://tellmesh/capability/workflow.weather.flow",
                                 system="tellmesh", effects=("read",), available=True, canonical=True, revision="1.0.0"))
        doc = export_resource_access_catalog(reg, OPERATOR, catalog=catalog, limit=256, now_us=START + 1_000_000)

    _assert_conforming_shape(doc)
    by_address = {item["address"]: item for item in doc["resources"]}
    assert by_address["urn:tellmesh:resource:invoices-view"]["invocable"] is True
    assert by_address["proc://tellmesh/capability/workflow.weather.flow"]["invocable"] is False
    assert by_address["http://127.0.0.1:11437"]["invocable"] is True


def test_canonical_tellmesh_uris_not_truncated_by_600_observed_uris(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with UnifiedRegistry(tmp_path) as reg:
        catalog, _ = _seed(reg, monkeypatch)
        for idx in range(600):
            uri = f"proc://aaa/obs/op_{idx:03d}/v1"
            reg.upsert(RegistryEntry(f"observed:uri:{idx}", "uri", uri, effects=("observe",), available=False, canonical=False, revision="observed"))
        reg.upsert(RegistryEntry("tellmesh:op:weather", "uri", "proc://tellmesh/capability/workflow.weather.flow",
                                 system="tellmesh", effects=("read",), available=True, canonical=True, revision="sha256:1234"))
        doc = export_resource_access_catalog(reg, OPERATOR, catalog=catalog, limit=512, now_us=START + 1_000_000)

    _assert_conforming_shape(doc)
    by_address = {item["address"]: item for item in doc["resources"]}
    assert "proc://tellmesh/capability/workflow.weather.flow" in by_address
    assert by_address["proc://tellmesh/capability/workflow.weather.flow"]["invocable"] is False
