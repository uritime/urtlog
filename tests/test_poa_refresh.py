"""Tests for bounded periodic POA catalog + registry refresh and stale-entry expiry."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
from types import SimpleNamespace
from typing import Any

import pytest

from urtlog import AccessContext, PolyglotUriCatalog, UnifiedRegistry
from urtlog import poa_refresh
from urtlog import registry as registry_module
from urtlog.dsl import format_utc_us, parse_utc_us
from urtlog.poa_refresh import (
    PoaRefreshConfig,
    main as poa_refresh_main,
    refresh_poa_registry,
    refresh_state_dir,
    run_periodic_refresh,
    validate_loopback_poa_url,
)

HEYASA = AccessContext(principal="heyasa", roles=frozenset({"assistant"}), max_sensitivity="internal")


def _catalog_payload(*declarations: dict[str, Any], issued_us: int) -> dict[str, Any]:
    payload = {
        "schema": "oqllm.poa.catalog/v1",
        "issuer": "oqllm/proxy",
        "declarations": list(declarations),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return {
        **payload,
        "revision": "sha256:" + hashlib.sha256(encoded).hexdigest(),
        "issued_at": format_utc_us(issued_us),
        "expires_at": format_utc_us(issued_us + 300_000_000),
    }


def _catalog_decl(uri: str, *, desc: str = "Observe backlog queue", effects: tuple[str, ...] = ("read",)) -> dict[str, Any]:
    return {
        "uri": uri,
        "system": "heyasa",
        "kind": "query",
        "desc": desc,
        "effects": list(effects),
        "aliases": [],
        "canonical": True,
    }


def _serve_dynamic_registry(state_box: dict[str, Any]) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path != "/v1/poa/registry":
                self.send_response(404)
                self.end_headers()
                return
            status = int(state_box.get("status", 200))
            if status != 200:
                body = json.dumps({"error": "unavailable"}).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = json.dumps(state_box["payload"], ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/v1/poa/registry"


def test_config_and_url_validation_fail_closed(tmp_path: Path) -> None:
    _, _, _, canon = validate_loopback_poa_url("http://localhost:11437/v1/poa/registry")
    assert canon == "http://127.0.0.1:11437/v1/poa/registry"

    for bad_url in (
        "",
        "https://127.0.0.1:11437/v1/poa/registry",
        "http://192.168.1.10:8780/v1/poa/registry",
        "http://user@127.0.0.1:8780/v1/poa/registry",
        "http://127.0.0.1:0/v1/poa/registry",
        "http://127.0.0.1:8780/v1/poa/registry#frag",
    ):
        with pytest.raises(ValueError):
            validate_loopback_poa_url(bad_url)

    with pytest.raises(ValueError, match="240"):
        PoaRefreshConfig(refresh_catalog=True, interval_seconds=250.0)
    with pytest.raises(ValueError, match="ttl_seconds"):
        PoaRefreshConfig(ttl_seconds=10)
    with pytest.raises(ValueError, match="timeout_seconds"):
        PoaRefreshConfig(timeout_seconds=0)
    with pytest.raises(ValueError, match="max_cycles"):
        PoaRefreshConfig(max_cycles=0)
    with pytest.raises(ValueError, match="requires refresh_catalog"):
        PoaRefreshConfig(refresh_catalog=False, source_urls=())

    real_target = tmp_path / "real.sqlite3"
    real_target.write_text("not-a-db", encoding="utf-8")
    (tmp_path / "registry.sqlite3").symlink_to(real_target)
    with pytest.raises(ValueError, match="symlinked"):
        refresh_state_dir(tmp_path, PoaRefreshConfig(refresh_catalog=True, source_urls=()))


def test_verified_catalog_refresh_renewal_outage_expiry_and_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    uri = "proc://heyasa/backlog/observe/v1"
    start_us = parse_utc_us("2026-11-21T17:00:00Z")
    now_us = start_us
    monkeypatch.setattr(registry_module, "_utc_now_us", lambda: now_us)

    catalog = PolyglotUriCatalog()
    catalog.register_python(uri, lambda ctx, refs: {"ok": True}, effects=("read",))

    publisher_up = True
    current_payload = _catalog_payload(_catalog_decl(uri, desc="Initial observation"), issued_us=start_us)

    def fake_fetch(_timeout: float) -> dict[str, Any]:
        if not publisher_up:
            raise OSError("connection refused")
        return current_payload

    monkeypatch.setattr(registry_module, "fetch_poa_catalog", fake_fetch)
    cfg = PoaRefreshConfig(refresh_catalog=True, source_urls=(), interval_seconds=120.0)

    with UnifiedRegistry(tmp_path) as reg:
        rep1 = refresh_poa_registry(reg, cfg, now_fn=lambda: now_us)
        assert rep1.ok is True
        assert rep1.catalog.ok is True
        assert rep1.catalog.active_snapshot is True
        assert rep1.catalog.revision == current_payload["revision"]
        cands1 = reg.decision_candidates(HEYASA, catalog)
        assert len(cands1) == 1
        assert cands1[0]["address"] == uri
        assert cands1[0]["revision"] == current_payload["revision"]

        # Renewal before the 300s TTL expires promotes the fresh revision.
        now_us = start_us + 120_000_000
        current_payload = _catalog_payload(_catalog_decl(uri, desc="Renewed observation"), issued_us=now_us)
        rep2 = refresh_poa_registry(reg, cfg, now_fn=lambda: now_us)
        assert rep2.ok is True
        assert rep2.catalog.revision == current_payload["revision"]
        assert reg.decision_candidates(HEYASA, catalog)[0]["revision"] == current_payload["revision"]

        # Publisher outage before expiry fails catalog refresh, while unexpired snapshot remains readable.
        publisher_up = False
        now_us = start_us + 240_000_000
        rep_outage_active = refresh_poa_registry(reg, cfg, now_fn=lambda: now_us)
        assert rep_outage_active.ok is False
        assert rep_outage_active.catalog.ok is False
        assert rep_outage_active.catalog.active_snapshot is True
        assert len(reg.decision_candidates(HEYASA, catalog)) == 1

        # Once TTL expires during outage (issued at +120s, expires at +420s), visibility drops to 0.
        now_us = start_us + 425_000_000
        rep_expired = refresh_poa_registry(reg, cfg, now_fn=lambda: now_us)
        assert rep_expired.ok is False
        assert rep_expired.catalog.active_snapshot is False
        assert reg.decision_candidates(HEYASA, catalog) == []

        # Publisher recovery immediately restores visibility with the new revision.
        publisher_up = True
        current_payload = _catalog_payload(_catalog_decl(uri, desc="Recovered observation"), issued_us=now_us)
        rep_recovered = refresh_poa_registry(reg, cfg, now_fn=lambda: now_us)
        assert rep_recovered.ok is True
        assert rep_recovered.catalog.ok is True
        assert rep_recovered.catalog.active_snapshot is True
        assert rep_recovered.catalog.revision == current_payload["revision"]
        cands_rec = reg.decision_candidates(HEYASA, catalog)
        assert len(cands_rec) == 1
        assert cands_rec[0]["revision"] == current_payload["revision"]


def test_multi_source_discovery_import_stale_pruning_outage_ttl_expiry_and_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    start_us = parse_utc_us("2026-11-21T17:00:00Z")
    now_us = start_us
    monkeypatch.setattr(registry_module, "_utc_now_us", lambda: now_us)

    oqllm_box: dict[str, Any] = {
        "status": 200,
        "payload": {
            "version": "0.8.2",
            "systems": ["heyasa"],
            "operations": [
                {
                    "id": "poa:proc://heyasa/backlog/observe/v1",
                    "uri": "proc://heyasa/backlog/observe/v1",
                    "system": "heyasa",
                    "kind": "query",
                    "desc": "Observe backlog queue",
                    "effects": ["read"],
                    "canonical": True,
                    "available": True,
                }
            ],
        },
    }
    willman_box: dict[str, Any] = {
        "status": 200,
        "payload": {
            "version": "1.0.0",
            "systems": ["willman"],
            "operations": [
                {
                    "uri": "proc://willman/projects/status/v1",
                    "system": "willman",
                    "kind": "proc",
                    "desc": "Report campaign status",
                    "effects": ["pure"],
                    "canonical": True,
                    "available": True,
                },
                {
                    "uri": "proc://willman/projects/doctor/v1",
                    "system": "willman",
                    "kind": "proc",
                    "desc": "Fleet diagnostics",
                    "effects": ["pure"],
                    "canonical": True,
                    "available": True,
                },
            ],
        },
    }

    srv_oqllm, url_oqllm = _serve_dynamic_registry(oqllm_box)
    srv_willman, url_willman = _serve_dynamic_registry(willman_box)
    try:
        cfg = PoaRefreshConfig(
            refresh_catalog=False,
            source_urls=(url_oqllm, url_willman),
            ttl_seconds=120,
        )
        with UnifiedRegistry(tmp_path) as reg:
            rep1 = refresh_poa_registry(reg, cfg, now_fn=lambda: now_us)
            assert rep1.ok is True
            assert [s.imported for s in rep1.sources] == [1, 2]
            assert reg.conn.execute("SELECT COUNT(*) FROM poa_current").fetchone()[0] == 0
            assert reg.search(HEYASA, kind="uri", prefix="op/proc/willman/") and len(
                reg.search(HEYASA, kind="uri", prefix="op/proc/willman/")
            ) == 2

            # Drop one operation on willman -> immediate stale expiry for dropped URI only.
            now_us = start_us + 30_000_000
            willman_box["payload"]["operations"] = willman_box["payload"]["operations"][:1]
            rep2 = refresh_poa_registry(reg, cfg, now_fn=lambda: now_us)
            assert rep2.ok is True
            assert rep2.sources[1].expired_removed == 1
            doctor_row = reg.conn.execute(
                "SELECT available, canonical FROM registry_entries WHERE address = ?",
                ("proc://willman/projects/doctor/v1",),
            ).fetchone()
            assert (doctor_row["available"], doctor_row["canonical"]) == (0, 0)

            # Outage on willman (HTTP 503) isolates failure while keeping oqllm fresh; after TTL, stale willman rows expire.
            willman_box["status"] = 503
            now_us = start_us + 200_000_000
            rep3 = refresh_poa_registry(reg, cfg, now_fn=lambda: now_us)
            assert rep3.ok is False
            assert rep3.sources[0].ok is True
            assert rep3.sources[1].ok is False
            assert rep3.expired_by_ttl >= 1
            status_row = reg.conn.execute(
                "SELECT available, canonical FROM registry_entries WHERE address = ?",
                ("proc://willman/projects/status/v1",),
            ).fetchone()
            assert (status_row["available"], status_row["canonical"]) == (0, 0)
            assert len(reg.search(HEYASA, kind="url", only_available=True)) == 1

            # Recovery restores willman entries + URL service availability with fresh expires_at.
            willman_box["status"] = 200
            now_us = start_us + 250_000_000
            rep4 = refresh_poa_registry(reg, cfg, now_fn=lambda: now_us)
            assert rep4.ok is True
            assert rep4.sources[1].imported == 1
            status_row_rec = reg.conn.execute(
                "SELECT available, canonical, expires_at FROM registry_entries WHERE address = ?",
                ("proc://willman/projects/status/v1",),
            ).fetchone()
            assert (status_row_rec["available"], status_row_rec["canonical"]) == (1, 1)
            assert parse_utc_us(status_row_rec["expires_at"]) == now_us + 120_000_000
    finally:
        srv_oqllm.shutdown()
        srv_oqllm.server_close()
        srv_willman.shutdown()
        srv_willman.server_close()


def test_discovery_import_never_populates_poa_current(tmp_path: Path) -> None:
    box = {
        "status": 200,
        "payload": {
            "version": "0.8.2",
            "systems": ["heyasa"],
            "operations": [
                {
                    "uri": "proc://heyasa/backlog/observe/v1",
                    "system": "heyasa",
                    "desc": "Observe queue",
                    "effects": ["read"],
                }
            ],
        },
    }
    srv, url = _serve_dynamic_registry(box)
    try:
        rep = refresh_state_dir(
            tmp_path,
            PoaRefreshConfig(refresh_catalog=False, source_urls=(url,)),
        )
        assert rep.ok is True
        assert rep.catalog.attempted is False
        assert rep.catalog.active_snapshot is False
        with UnifiedRegistry(tmp_path) as reg:
            assert reg.conn.execute("SELECT COUNT(*) FROM poa_current").fetchone()[0] == 0
            assert reg.conn.execute("SELECT COUNT(*) FROM registry_entries WHERE kind = 'uri' AND available = 1").fetchone()[0] == 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_bounded_loop_and_cli_entrypoint(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    box = {
        "status": 200,
        "payload": {
            "version": "1.0.0",
            "systems": ["willman"],
            "operations": [
                {
                    "uri": "proc://willman/projects/doctor/v1",
                    "system": "willman",
                    "desc": "Fleet doctor",
                    "effects": ["pure"],
                }
            ],
        },
    }
    srv, url = _serve_dynamic_registry(box)
    sleeps: list[float] = []
    monkeypatch.setattr(poa_refresh, "time", SimpleNamespace(monotonic=lambda: 0.0))
    try:
        cfg = PoaRefreshConfig(refresh_catalog=False, source_urls=(url,), interval_seconds=5.0, max_cycles=2)
        reports = run_periodic_refresh(tmp_path, cfg, sleep_fn=sleeps.append)
        assert len(reports) == 2
        assert sleeps == [5.0]
        assert all(r.ok for r in reports)

        rc = poa_refresh_main(
            [
                "--state",
                str(tmp_path),
                "--skip-catalog",
                "--no-default-sources",
                "--source-url",
                url,
                "--strict",
            ]
        )
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["schema"] == poa_refresh.REPORT_SCHEMA
        assert out["ok"] is True
        assert out["sources"][0]["imported"] == 1

        # Failing source with --strict exits non-zero.
        box["status"] = 500
        rc_fail = poa_refresh_main(
            [
                "--state",
                str(tmp_path),
                "--skip-catalog",
                "--no-default-sources",
                "--source-url",
                url,
                "--strict",
            ]
        )
        assert rc_fail == 1
    finally:
        srv.shutdown()
        srv.server_close()



@pytest.mark.parametrize("existing_state", [False, True])
def test_catalog_dry_run_validates_without_mutating_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], existing_state: bool
) -> None:
    state = tmp_path / "state"
    if existing_state:
        state.mkdir()
        db = state / "registry.sqlite3"
        conn = sqlite3.connect(db)
        try:
            conn.execute("CREATE TABLE existing (value TEXT)")
            conn.commit()
        finally:
            conn.close()
    before = {path.name: path.read_bytes() for path in state.iterdir()} if state.exists() else None

    now = parse_utc_us("2026-11-21T17:00:00Z")
    payload = _catalog_payload(_catalog_decl("proc://heyasa/backlog/observe/v1"), issued_us=now)
    calls = []
    def fetch(timeout):
        calls.append(timeout)
        return payload

    monkeypatch.setattr(poa_refresh, "_utc_now_us", lambda: now)
    monkeypatch.setattr(poa_refresh, "fetch_poa_catalog", fetch)

    assert poa_refresh_main(["--state", str(state), "--no-default-sources", "--dry-run"]) == 0
    report = json.loads(capsys.readouterr().out)
    after = {path.name: path.read_bytes() for path in state.iterdir()} if state.exists() else None
    assert after == before
    assert calls == [5.0]
    assert report["catalog"]["ok"] is True
    assert report["catalog"]["revision"] == payload["revision"]
    assert report["catalog"]["declarations"] == 1
    assert report["catalog"]["active_snapshot"] is False


@pytest.mark.parametrize("failure", ["outage", "invalid"])
def test_catalog_dry_run_reports_publisher_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], failure: str
) -> None:
    def fetch(_timeout):
        if failure == "outage":
            raise OSError("publisher unavailable")
        return {"schema": "invalid"}

    state = tmp_path / "state"
    monkeypatch.setattr(poa_refresh, "fetch_poa_catalog", fetch)
    assert poa_refresh_main(["--state", str(state), "--no-default-sources", "--dry-run"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert not state.exists()
    assert report["catalog"]["ok"] is False
    assert report["catalog"]["error"] is not None


def test_indefinite_refresh_retains_only_latest_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runs = list(range(64))
    source = iter(runs)
    streamed = []

    def refresh(*_args, **_kwargs):
        try:
            return next(source)
        except StopIteration:
            raise KeyboardInterrupt from None

    monkeypatch.setattr(poa_refresh, "refresh_state_dir", refresh)
    retained = run_periodic_refresh(
        tmp_path, PoaRefreshConfig(), sleep_fn=lambda _: None, on_report=streamed.append
    )
    assert streamed == runs
    assert retained == [runs[-1]]



@pytest.mark.parametrize(
    ("interval", "source_timeout", "second_start", "waits"),
    [(240, 60, 240, [120]), (60, 40, 80, [])],
)
def test_periodic_refresh_measures_interval_between_cycle_starts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    interval: float,
    source_timeout: float,
    second_start: float,
    waits: list[float],
) -> None:
    epoch = parse_utc_us("2026-11-21T18:00:00Z")
    elapsed = 0.0
    starts: list[float] = []
    sleeps: list[float] = []
    declaration = _catalog_decl("proc://heyasa/backlog/observe/v1")

    def clock_us() -> int:
        return epoch + round(elapsed * 1_000_000)

    def fetch_catalog(_timeout: float) -> dict[str, Any]:
        starts.append(elapsed)
        return _catalog_payload(declaration, issued_us=clock_us())

    def slow_discovery(_url: str, timeout: float) -> dict[str, Any]:
        nonlocal elapsed
        elapsed += timeout
        raise TimeoutError("simulated discovery deadline")

    def sleep(seconds: float) -> None:
        nonlocal elapsed
        sleeps.append(seconds)
        elapsed += seconds

    monkeypatch.setattr(poa_refresh, "time", SimpleNamespace(monotonic=lambda: elapsed))
    monkeypatch.setattr(registry_module, "_utc_now_us", clock_us)
    monkeypatch.setattr(registry_module, "fetch_poa_catalog", fetch_catalog)
    config = PoaRefreshConfig(interval_seconds=interval, timeout_seconds=source_timeout, max_cycles=2)
    reports = run_periodic_refresh(
        tmp_path, config, sleep_fn=sleep, now_fn=clock_us, fetcher=slow_discovery
    )

    assert len(reports) == 2 and all(report.catalog.active_snapshot for report in reports)
    assert starts == [0, second_start]
    assert sleeps == waits


def test_sync_poa_file_imports_operations_urns_and_expires_removed(tmp_path: Path) -> None:
    epoch = parse_utc_us("2026-11-24T20:00:00Z")
    manifest = tmp_path / "polycell-poa.json"
    manifest.write_text(
        json.dumps(
            {
                "schema": "polycell.poa-registry/v1",
                "version": "1.0.0",
                "systems": ["polycell"],
                "operations": [
                    {
                        "id": "poa:proc://wellmanifest/polycell/cell/pricing.quote/v1",
                        "uri": "proc://wellmanifest/polycell/cell/pricing.quote/v1",
                        "system": "polycell",
                        "kind": "proc",
                        "desc": "Quote cart pricing",
                        "effects": ["db:write"],
                        "triggers": ["wycen koszyk"],
                        "urn": "urn:wm:cell:shop:pricing.quote:v1",
                    },
                    {
                        "id": "poa:proc://wellmanifest/polycell/parity/v1",
                        "uri": "proc://wellmanifest/polycell/parity/v1",
                        "system": "polycell",
                        "kind": "query",
                        "desc": "Check cell parity",
                        "effects": ["pure"],
                        "triggers": ["polycell parity"],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    state = tmp_path / "state"
    cfg = PoaRefreshConfig(
        refresh_catalog=False,
        source_urls=(),
        source_files=(manifest,),
        ttl_seconds=300,
    )
    first = refresh_state_dir(state, cfg, now_fn=lambda: epoch)
    assert first.ok is True
    assert len(first.sources) == 1
    assert first.sources[0].imported == 2
    assert first.sources[0].expired_removed == 0

    with UnifiedRegistry(state) as reg:
        uris = {r["address"] for r in reg.search(HEYASA, kind="uri", system="polycell")}
        urns = {r["address"] for r in reg.search(HEYASA, kind="urn", system="polycell")}
        assert "proc://wellmanifest/polycell/cell/pricing.quote/v1" in uris
        assert "proc://wellmanifest/polycell/parity/v1" in uris
        assert "urn:wm:cell:shop:pricing.quote:v1" in urns

    manifest.write_text(
        json.dumps(
            {
                "schema": "polycell.poa-registry/v1",
                "version": "1.0.1",
                "systems": ["polycell"],
                "operations": [
                    {
                        "id": "poa:proc://wellmanifest/polycell/parity/v1",
                        "uri": "proc://wellmanifest/polycell/parity/v1",
                        "system": "polycell",
                        "kind": "query",
                        "desc": "Check cell parity",
                        "effects": ["pure"],
                        "triggers": ["polycell parity"],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    second = refresh_state_dir(state, cfg, now_fn=lambda: epoch + 10_000_000)
    assert second.ok is True
    assert second.sources[0].imported == 1
    assert second.sources[0].expired_removed == 1
    with UnifiedRegistry(state) as reg:
        row_parity = reg.conn.execute(
            "SELECT available, canonical FROM registry_entries WHERE address = ?",
            ("proc://wellmanifest/polycell/parity/v1",),
        ).fetchone()
        row_quote = reg.conn.execute(
            "SELECT available, canonical FROM registry_entries WHERE address = ?",
            ("proc://wellmanifest/polycell/cell/pricing.quote/v1",),
        ).fetchone()
        assert (row_parity["available"], row_parity["canonical"]) == (1, 1)
        assert (row_quote["available"], row_quote["canonical"]) == (0, 0)


def test_sync_poa_file_rejects_symlink_directory_and_oversized_fail_closed(tmp_path: Path) -> None:
    target = tmp_path / "target.json"
    target.write_text(json.dumps({"operations": []}), encoding="utf-8")
    link = tmp_path / "symlink.json"
    link.symlink_to(target)
    with pytest.raises(ValueError, match="symlink"):
        PoaRefreshConfig(refresh_catalog=False, source_urls=(), source_files=(link,))

    subdir = tmp_path / "subdir"
    subdir.mkdir()
    big = tmp_path / "oversized.json"
    big.write_bytes(b"{" + b" " * (poa_refresh.MAX_RESPONSE_BYTES + 16) + b"}")

    good = tmp_path / "good.json"
    good.write_text(
        json.dumps(
            {
                "systems": ["reflex"],
                "operations": [
                    {
                        "uri": "proc://subactor/reflex/triage-urtlog/v1",
                        "system": "reflex",
                        "desc": "Triage URTLog",
                        "effects": ["pure"],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    state = tmp_path / "state"
    cfg = PoaRefreshConfig(refresh_catalog=False, source_urls=(), source_files=(subdir, big, good))
    report = refresh_state_dir(state, cfg, now_fn=lambda: parse_utc_us("2026-11-24T20:05:00Z"))
    assert report.ok is False
    assert [s.ok for s in report.sources] == [False, False, True]
    assert report.sources[2].imported == 1


def test_cli_source_file_dry_run_and_env_sources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest = tmp_path / "reflex-poa.json"
    manifest.write_text(
        json.dumps(
            {
                "systems": ["reflex"],
                "operations": [
                    {"uri": "proc://subactor/reflex/triage-urtlog/v1", "system": "reflex", "effects": ["pure"]}
                ],
            }
        ),
        encoding="utf-8",
    )
    state_dry = tmp_path / "dry-state"
    rc = poa_refresh_main(
        [
            "--state",
            str(state_dry),
            "--skip-catalog",
            "--no-default-sources",
            "--source-file",
            str(manifest),
            "--dry-run",
        ]
    )
    assert rc == 0
    dry_report = json.loads(capsys.readouterr().out)
    assert not state_dry.exists()
    assert dry_report["ok"] is True
    assert dry_report["sources"][0]["imported"] == 1

    server, reg_url = _serve_dynamic_registry(
        {
            "payload": {
                "systems": ["polycell"],
                "operations": [
                    {"uri": "proc://wellmanifest/polycell/parity/v1", "system": "polycell", "effects": ["pure"]}
                ],
            }
        }
    )
    try:
        state_env = tmp_path / "env-state"
        monkeypatch.setenv("URTLOG_POA_SOURCE_URLS", reg_url)
        monkeypatch.setenv("URTLOG_POA_SOURCE_FILES", str(manifest))
        rc_env = poa_refresh_main(
            ["--state", str(state_env), "--skip-catalog", "--no-default-sources", "--strict"]
        )
        assert rc_env == 0
        env_report = json.loads(capsys.readouterr().out)
        assert len(env_report["sources"]) == 2
        assert all(s["ok"] for s in env_report["sources"])
        with UnifiedRegistry(state_env) as reg:
            assert reg.search(HEYASA, kind="uri", system="reflex")
            assert reg.search(HEYASA, kind="uri", system="polycell")
            assert len(reg.search(HEYASA, kind="url", only_available=True)) == 1
    finally:
        server.shutdown()
        server.server_close()
