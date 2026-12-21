"""Unit tests and AST complexity guards for urtlog.delegation_runtime registry helpers."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path

import pytest

from urtlog.delegation_runtime import (
    DELEGATION_SURFACE_SCHEMA,
    MCP_REGISTRY_SCHEMA,
    RegistryValidationError,
    _canonical_json,
    _unwrap_mcp_registry_document,
    _validate_mcp_operation_availability,
    _validate_mcp_operation_fields,
    _validate_mcp_operation_identity,
    _validate_mcp_operation_schemas,
    _validate_mcp_registry_header,
    _verify_mcp_registry_digests,
)


def _ast_cc(node: ast.FunctionDef) -> int:
    score = 1
    for child in ast.walk(node):
        if isinstance(
            child,
            (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.IfExp, ast.comprehension),
        ):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += len(child.values) - 1
        elif isinstance(child, ast.Match):
            score += len(child.cases)
    return score


def _sample_op() -> dict:
    return {
        "id": "op-status",
        "uri": "mcp://service/status",
        "description": "Read status",
        "owner": "team:platform",
        "effect": "read",
        "available": True,
        "deploymentRevision": "rev-1",
        "inputSchema": {"type": "object", "properties": {}},
        "outputSchema": {"type": "object", "properties": {}},
    }


def _sample_registry() -> dict:
    return {
        "schema": MCP_REGISTRY_SCHEMA,
        "revision": "rev-1",
        "expiresAt": "2026-12-31T23:59:59Z",
        "operations": [_sample_op()],
    }


def test_validate_mcp_registry_document_helpers_keep_low_complexity() -> None:
    path = Path(__file__).resolve().parents[1] / "src" / "urtlog" / "delegation_runtime.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    funcs = {n.name: _ast_cc(n) for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    assert funcs["validate_mcp_registry_document"] <= 4
    helpers = [
        "_unwrap_mcp_registry_document",
        "_validate_mcp_registry_header",
        "_validate_mcp_operation_identity",
        "_validate_mcp_operation_availability",
        "_validate_mcp_operation_fields",
        "_validate_mcp_operation_schemas",
        "_verify_mcp_registry_digests",
    ]
    for name in helpers:
        assert funcs[name] <= 10, f"{name} exceeded CC budget: {funcs[name]}"


def test_unwrap_and_header_validation() -> None:
    reg = _sample_registry()
    unwrapped, d, u = _unwrap_mcp_registry_document(
        {
            "schema": DELEGATION_SURFACE_SCHEMA,
            "mcp_registry": reg,
            "registry_digest": "ABC",
            "registry_urn": "NI:///SHA-256;ABC",
        }
    )
    assert unwrapped == reg
    assert d == "abc"
    assert u == "ni:///sha-256;abc"

    with pytest.raises(RegistryValidationError, match="must be an object"):
        _unwrap_mcp_registry_document(["not-a-dict"])  # type: ignore[arg-type]
    with pytest.raises(RegistryValidationError, match="missing 'mcp_registry'"):
        _unwrap_mcp_registry_document({"schema": DELEGATION_SURFACE_SCHEMA})

    assert len(_validate_mcp_registry_header(reg)) == 1
    with pytest.raises(RegistryValidationError, match="invalid registry root keys"):
        _validate_mcp_registry_header({"schema": MCP_REGISTRY_SCHEMA})
    bad_ts = dict(reg, expiresAt="not-a-date")
    with pytest.raises(RegistryValidationError, match="invalid expiresAt timestamp"):
        _validate_mcp_registry_header(bad_ts)
    empty_ops = dict(reg, operations=[])
    with pytest.raises(RegistryValidationError, match="operations must contain"):
        _validate_mcp_registry_header(empty_ops)


def test_operation_identity_fields_availability_schemas_and_digests() -> None:
    op = _sample_op()
    seen_ids: set[str] = set()
    seen_uris: set[str] = set()
    _validate_mcp_operation_identity(0, op, seen_ids, seen_uris)
    with pytest.raises(RegistryValidationError, match="invalid or duplicate id"):
        _validate_mcp_operation_identity(1, op, seen_ids, set())
    with pytest.raises(RegistryValidationError, match="invalid or duplicate uri"):
        _validate_mcp_operation_identity(1, op, set(), seen_uris)

    _validate_mcp_operation_fields(0, op)
    with pytest.raises(RegistryValidationError, match="omit unavailableReason"):
        _validate_mcp_operation_availability(0, dict(op, unavailableReason="redundant"))
    with pytest.raises(RegistryValidationError, match="unavailableReason required"):
        _validate_mcp_operation_availability(0, dict(op, available=False))
    _validate_mcp_operation_availability(0, dict(op, available=False, unavailableReason="maintenance"))

    with pytest.raises(RegistryValidationError, match="invalid effect"):
        _validate_mcp_operation_fields(0, dict(op, effect="admin"))

    _validate_mcp_operation_schemas(0, op)
    bad_schema = dict(op, inputSchema={"type": "object", "$ref": "#/defs/x"})
    with pytest.raises(RegistryValidationError, match="must not contain"):
        _validate_mcp_operation_schemas(0, bad_schema)

    reg = _sample_registry()
    actual = hashlib.sha256(_canonical_json(reg).encode("utf-8")).hexdigest().lower()
    _verify_mcp_registry_digests(reg, (actual,), (f"ni:///sha-256;{actual}",))
    with pytest.raises(RegistryValidationError, match="sha256 digest mismatch"):
        _verify_mcp_registry_digests(reg, ("deadbeef",), (None,))
    with pytest.raises(RegistryValidationError, match="ni:// URN mismatch"):
        _verify_mcp_registry_digests(reg, (actual,), ("ni:///sha-256;deadbeef",))
