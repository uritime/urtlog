"""Verify fail-closed projection & sidecar verification in urtlog.dsl_registry."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from urtlog.dsl_registry import RegistryProjectionError, load_verified_entries, verify_projection_sidecar


def _write_projection(base: Path, *, tamper: bool = False, grant_auth: bool = False) -> Path:
    spec_sha = "sha256:" + ("e" * 64)
    doc = {
        "schema": "wellmanifest.registry/projection/v1",
        "target_schema": "wellmanifest.mcp/registry/v1",
        "authority": "catalog_only_no_execution_grant",
        "grants_execution_authority": grant_auth,
        "spec_sha256": spec_sha,
        "entries": [
            {
                "id": "urtlog_query",
                "uri": "proc://urtlog/query/v1",
                "effects": ["read"],
                "content_sha256": "sha256:" + ("f" * 64),
            }
        ],
    }
    proj_path = base / "registry.projection.json"
    raw = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
    proj_path.write_bytes(raw)
    meta = {
        "schema": "wellmanifest.registry/sidecar/v1",
        "artifactSha256": f"sha256:{hashlib.sha256(raw).hexdigest()}",
        "specSha256": spec_sha,
    }
    Path(f"{proj_path}.meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    if tamper:
        proj_path.write_bytes(raw + b" ")
    return proj_path


def test_load_verified_entries_succeeds_for_valid_projection(tmp_path: Path) -> None:
    proj = _write_projection(tmp_path)
    entries = load_verified_entries(proj)
    assert len(entries) == 1
    assert entries[0]["uri"] == "proc://urtlog/query/v1"


def test_verify_projection_sidecar_fails_closed_on_drift_and_authority(tmp_path: Path) -> None:
    (tmp_path / "drift").mkdir()
    with pytest.raises(RegistryProjectionError, match="REG-DRIFT-001"):
        verify_projection_sidecar(_write_projection(tmp_path / "drift", tamper=True))

    (tmp_path / "auth").mkdir()
    with pytest.raises(RegistryProjectionError, match="REG-AUTH-001"):
        verify_projection_sidecar(_write_projection(tmp_path / "auth", grant_auth=True))
