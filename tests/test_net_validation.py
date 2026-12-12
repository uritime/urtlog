from __future__ import annotations

import pytest

from urtlog.net_validation import (
    NoRedirect,
    is_loopback_host,
    validate_loopback_url,
    validate_origin,
)


def test_is_loopback_host_accepts_only_loopback_addresses():
    for host in ("localhost", "LOCALHOST", "127.0.0.1", "127.0.0.2", "::1"):
        assert is_loopback_host(host), host
    for host in (None, "", "10.0.0.1", "192.168.1.1", "example.com", "not-an-ip"):
        assert not is_loopback_host(host), host


def test_validate_origin_accepts_http_and_strips_trailing_slash():
    assert validate_origin("https://tellmesh.com/") == "https://tellmesh.com"
    assert validate_origin("http://127.0.0.1:8080") == "http://127.0.0.1:8080"


@pytest.mark.parametrize(
    "origin",
    ["ftp://tellmesh.com", "https://user:pass@tellmesh.com", "https://tellmesh.com?x=1", "https://tellmesh.com#frag"],
)
def test_validate_origin_rejects_unsafe_values(origin):
    with pytest.raises(ValueError):
        validate_origin(origin)


def test_validate_loopback_url_accepts_loopback_and_rejects_external():
    assert validate_loopback_url("http://127.0.0.1:18769/health/") == "http://127.0.0.1:18769/health"
    assert validate_loopback_url("http://localhost:7080") == "http://localhost:7080"
    for url in ("https://example.com/health", "http://user:pass@127.0.0.1:1", "http://127.0.0.1:1?x=1", "ftp://127.0.0.1"):
        with pytest.raises(ValueError):
            validate_loopback_url(url)


def test_no_redirect_rejects_redirects():
    assert NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://elsewhere") is None
