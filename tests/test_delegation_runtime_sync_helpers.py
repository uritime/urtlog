"""Unit tests for decomposed sync_tellmesh_services_and_devices helpers."""
from __future__ import annotations

from pathlib import Path

import pytest

from urtlog.delegation_runtime import (
    _build_tellmesh_credential_entry,
    _build_tellmesh_device_entry,
    _build_tellmesh_service_entry,
    _entry_available,
    _nonempty_text,
    _optional_str,
    _upsert_entries,
    sync_tellmesh_services_and_devices,
)
from urtlog.registry import UnifiedRegistry


def test_text_optional_and_availability_helpers() -> None:
    assert _nonempty_text(None, "tellmesh") == "tellmesh"
    assert _nonempty_text("   ", "vault") == "vault"
    assert _nonempty_text("  custom  ", "tellmesh") == "custom"

    assert _optional_str({}, "expires_at") is None
    assert _optional_str({"expires_at": ""}, "expires_at") is None
    assert _optional_str({"expires_at": "2026-12-31T00:00:00Z"}, "expires_at") == "2026-12-31T00:00:00Z"

    assert _entry_available({}) is True
    assert _entry_available({"online": False}) is False
    assert _entry_available({"available": False, "online": True}) is False
    assert _entry_available({"available": True, "online": False}) is True


def test_service_device_and_credential_builders() -> None:
    with pytest.raises(ValueError, match="non-empty url"):
        _build_tellmesh_service_entry({"url": "   "})

    svc = _build_tellmesh_service_entry(
        {
            "address": "https://svc.example/v1/health",
            "effects": ("read", "write"),
            "online": False,
            "metadata": {"region": "eu"},
        }
    )
    assert svc.kind == "url"
    assert svc.address == "https://svc.example/v1/health"
    assert svc.system == "tellmesh"
    assert svc.owner == "tellmesh"
    assert svc.effects == ("read", "write")
    assert svc.available is False
    assert svc.metadata == {"region": "eu"}

    dev = _build_tellmesh_device_entry(
        {
            "urn": "urn:tellmesh:device:sensor-1",
            "device_id": " sensor-1 ",
            "metadata": {"location": "lab"},
        }
    )
    assert dev.kind == "urn"
    assert dev.sensitivity == "internal"
    assert dev.metadata == {"location": "lab", "device_id": "sensor-1"}

    dev_keep = _build_tellmesh_device_entry(
        {
            "urn": "urn:tellmesh:device:sensor-2",
            "device_id": "ignored",
            "metadata": {"device_id": "explicit"},
        }
    )
    assert dev_keep.metadata["device_id"] == "explicit"

    with pytest.raises(ValueError):
        _build_tellmesh_credential_entry({"urn": "raw-bearer-value"})

    cred = _build_tellmesh_credential_entry({"urn": "urn:vault:cred:github-app"})
    assert cred.kind == "urn"
    assert cred.system == "vault"
    assert cred.sensitivity == "secret"
    assert cred.revision == "vault"


def test_upsert_entries_and_sync_counts(tmp_path: Path) -> None:
    registry = UnifiedRegistry(tmp_path / "registry.json")
    assert _upsert_entries(registry, [{"url": "https://a.example/x"}], _build_tellmesh_service_entry) == 1

    counts = sync_tellmesh_services_and_devices(
        registry,
        services=[{"url": "https://svc.example/api"}],
        devices=[{"urn": "urn:tellmesh:device:d1"}, {"urn": "urn:tellmesh:device:d2"}],
        credentials=[{"urn": "urn:vault:cred:key1"}],
    )
    assert counts == {"services": 1, "devices": 2, "credentials": 1}
