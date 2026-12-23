"""Tests for scheme-aware default ports and case-sensitive paths in UnifiedRegistry (UL-03)."""
from __future__ import annotations

from pathlib import Path

import pytest

from urtlog.registry import RegistryEntry, UnifiedRegistry, url_prefix_path
from urtlog.security_acl import AccessContext


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("ftp://example.invalid/Data", "url/ftp/example.invalid/21/Data"),
        ("ftps://example.invalid/Data", "url/ftps/example.invalid/990/Data"),
        ("http://example.invalid/Data", "url/http/example.invalid/80/Data"),
        ("ws://example.invalid/Stream", "url/ws/example.invalid/80/Stream"),
        ("https://example.invalid/Data", "url/https/example.invalid/443/Data"),
        ("wss://example.invalid/Stream", "url/wss/example.invalid/443/Stream"),
        ("sftp://example.invalid/Data", "url/sftp/example.invalid/22/Data"),
        ("ssh://example.invalid/Data", "url/ssh/example.invalid/22/Data"),
        ("HTTP://EXAMPLE.INVALID/Data/Sub", "url/http/example.invalid/80/Data/Sub"),
        ("custom://example.invalid/Data", "url/custom/example.invalid/-/Data"),
        ("custom://example.invalid:8443/Data", "url/custom/example.invalid/8443/Data"),
    ],
)
def test_url_prefix_path_default_ports_and_case_sensitivity(url: str, expected: str) -> None:
    assert url_prefix_path(url) == expected


def test_url_prefix_path_distinguishes_case_and_unknown_port_slot() -> None:
    assert url_prefix_path("https://example.invalid/Data") != url_prefix_path("https://example.invalid/data")
    assert url_prefix_path("custom://example.invalid/80/Data") != url_prefix_path("custom://example.invalid:80/Data")
    assert url_prefix_path("custom://example.invalid/Data") != url_prefix_path("custom://example.invalid:80/Data")


def test_registry_uri_discovery_does_not_grant_availability_or_decision(tmp_path: Path) -> None:
    with UnifiedRegistry(tmp_path) as reg:
        reg.upsert(RegistryEntry("url-ftp", "url", "ftp://example.invalid/Data", sensitivity="public"))
        reg.upsert(RegistryEntry("url-ftp-lower", "url", "ftp://example.invalid/data", sensitivity="public"))
        reg.upsert(RegistryEntry("sensor-op", "uri", "proc://sensor/temperature/read", sensitivity="public"))

        ctx = AccessContext("demo")
        rows = {row["entry_id"]: row for row in reg.search(ctx, limit=20)}
        assert rows["url-ftp"]["path_key"] == "url/ftp/example.invalid/21/Data"
        assert rows["url-ftp-lower"]["path_key"] == "url/ftp/example.invalid/21/data"
        assert rows["sensor-op"]["available"] is False
        assert rows["sensor-op"]["canonical"] is False
        assert reg.decision_candidates(ctx, None) == []
