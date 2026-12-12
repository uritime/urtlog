"""Verify the local OQLLM publisher's versioned declarations."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from http.client import HTTPConnection, HTTPException
import json
from typing import Any

from .dsl import DataRef, OperationUri, parse_utc_us

SCHEMA = "oqllm.poa.catalog/v1"
ISSUER = "oqllm/proxy"
MAX_AGE_US = 300_000_000
MAX_BYTES = 1024 * 1024
ADVISORY_EFFECTS = frozenset({"pure", "read", "fs:read", "docker:read", "view:render"})


@dataclass(frozen=True)
class CatalogSnapshot:
    revision: str
    issued_at_us: int
    expires_at_us: int
    declarations: list[dict[str, Any]]


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate catalog field")
        result[key] = value
    return result


def fetch_poa_catalog(timeout: float) -> dict[str, Any]:
    """Read the installed publisher directly, without proxies or redirects."""
    connection = HTTPConnection("127.0.0.1", 11437, timeout=timeout)
    try:
        connection.request("GET", "/v1/poa/catalog", headers={"Accept": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"catalog publisher returned HTTP {response.status}")
        raw = response.read(MAX_BYTES + 1)
    except HTTPException as exc:
        raise ValueError("invalid catalog publisher response") from exc
    finally:
        connection.close()
    if len(raw) > MAX_BYTES:
        raise ValueError("catalog response exceeds size limit")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)


def _text_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) and item and item == item.strip() for item in value)


def validate_snapshot(payload: dict[str, Any], now_us: int) -> CatalogSnapshot:
    if not isinstance(payload, dict) or payload.get("schema") != SCHEMA or payload.get("issuer") != ISSUER:
        raise ValueError("unexpected POA catalog source or schema")
    declarations = payload.get("declarations")
    if not isinstance(declarations, list):
        raise ValueError("invalid POA declarations")
    contract = {"schema": SCHEMA, "issuer": ISSUER, "declarations": declarations}
    body = json.dumps(contract, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    revision = "sha256:" + sha256(body.encode("utf-8")).hexdigest()
    if payload.get("revision") != revision:
        raise ValueError("POA catalog revision mismatch")
    issued = payload.get("issued_at")
    expires = payload.get("expires_at")
    if not isinstance(issued, str) or not isinstance(expires, str):
        raise ValueError("missing POA catalog validity")
    issued_us, expires_us = parse_utc_us(issued), parse_utc_us(expires)
    if not issued_us <= now_us < expires_us <= issued_us + MAX_AGE_US:
        raise ValueError("POA catalog is outside its validity window")

    names: set[str] = set()
    paths: set[str] = set()
    for item in declarations:
        if not isinstance(item, dict):
            raise ValueError("invalid POA declaration")
        uri, effects, aliases = item.get("uri"), item.get("effects"), item.get("aliases")
        system, kind, description = item.get("system"), item.get("kind"), item.get("desc")
        urn = item.get("urn")
        if (
            not isinstance(uri, str) or not uri.startswith(("proc://", "task://", "subllm://", "urn:"))
            or uri != uri.strip() or "?" in uri or item.get("canonical") is not True
            or not _text_list(effects) or len(effects) != len(set(effects))
            or not _text_list(aliases)
            or not all(isinstance(value, str) and value.strip() for value in (system, kind, description))
            or (urn is not None and (not isinstance(urn, str) or not urn.startswith(("urn:", "ni:"))))
        ):
            raise ValueError("invalid POA declaration")
        if urn is not None:
            DataRef(urn=urn)
        path = OperationUri.parse(uri).op_path
        addresses = {uri, *aliases}
        if len(addresses) != len(aliases) + 1 or names & addresses or path in paths:
            raise ValueError("conflicting POA catalog addresses")
        names.update(addresses)
        paths.add(path)
    return CatalogSnapshot(revision, issued_us, expires_us, declarations)
