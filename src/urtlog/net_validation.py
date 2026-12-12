"""Shared loopback and origin validation for outbound HTTP clients."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    """Reject HTTP redirects so credentials and bearer tokens never cross hops."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def is_loopback_host(host: str | None) -> bool:
    """Return True when host resolves cleanly to a loopback address."""
    text = (host or "").strip().lower()
    if text in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return bool(ipaddress.ip_address(text).is_loopback)
    except ValueError:
        return False


def validate_origin(origin: str) -> str:
    """Validate a TellMesh origin URL (http/https, hostname, no userinfo/query/fragment)."""
    parsed = urlsplit(origin)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Unsupported TellMesh origin URL: {origin!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("TellMesh origin URL must not contain credentials")
    if parsed.query or parsed.fragment or "?" in origin or "#" in origin:
        raise ValueError("TellMesh origin URL must not contain query or fragment components")
    return origin.rstrip("/")


def validate_loopback_url(raw_url: str) -> str:
    """Validate a local probe URL and refuse non-loopback hosts."""
    candidate = str(raw_url or "").strip().rstrip("/")
    parsed = urlsplit(candidate)
    host = (parsed.hostname or "").strip().lower()
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(f"invalid loopback url: {candidate!r}")
    if host != "localhost":
        try:
            if not ipaddress.ip_address(host).is_loopback:
                raise ValueError(f"non-loopback url refused: {host!r}")
        except ValueError as exc:
            raise ValueError(f"non-loopback url refused: {host!r}") from exc
    return candidate


def default_opener(req: Request, *, timeout: float):
    """Open an HTTP(S) request with redirect suppression and loopback proxy isolation."""
    host = urlsplit(req.full_url).hostname
    opener = build_opener(ProxyHandler({}), NoRedirect()) if is_loopback_host(host) else build_opener(NoRedirect())
    return opener.open(req, timeout=timeout)
