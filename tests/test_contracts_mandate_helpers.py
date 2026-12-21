"""Unit tests and AST complexity guards for urtlog.contracts mandate helpers."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from urtlog.contracts import (
    CONTRACT_MANDATE_SCHEMA,
    _normalize_mandate_credentials,
    _normalize_mandate_grantor,
    _normalize_mandate_resources,
    _normalize_mandate_rules,
    _normalize_mandate_time_window,
    _require_int_floor,
    _require_int_range,
    _validate_mandate_header,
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


def test_normalize_contract_mandate_helpers_keep_low_complexity() -> None:
    path = Path(__file__).resolve().parents[1] / "src" / "urtlog" / "contracts.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    funcs = {n.name: _ast_cc(n) for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    assert funcs["normalize_contract_mandate"] <= 4
    helpers = [
        "_require_int_floor",
        "_require_int_range",
        "_validate_mandate_header",
        "_normalize_mandate_grantor",
        "_normalize_mandate_time_window",
        "_normalize_mandate_resources",
        "_normalize_mandate_credentials",
        "_normalize_mandate_rules",
    ]
    for name in helpers:
        assert funcs[name] <= 10, f"{name} exceeded CC budget: {funcs[name]}"


def test_require_int_floor_and_range_reject_bools_and_bounds() -> None:
    assert _require_int_floor("rules.max_calls", 2, 1) == 2
    with pytest.raises(ValueError, match="rules.max_calls must be an integer >= 1"):
        _require_int_floor("rules.max_calls", True, 1)
    with pytest.raises(ValueError, match="rules.max_calls must be an integer >= 1"):
        _require_int_floor("rules.max_calls", 0, 1)

    assert _require_int_range("credentials.lease_ttl_s", 120, 1, 3600) == 120
    with pytest.raises(ValueError, match="credentials.lease_ttl_s must be between 1 and 3600"):
        _require_int_range("credentials.lease_ttl_s", False, 1, 3600)
    with pytest.raises(ValueError, match="credentials.lease_ttl_s must be between 1 and 3600"):
        _require_int_range("credentials.lease_ttl_s", 4000, 1, 3600)


def test_validate_mandate_header_grantor_and_time_window() -> None:
    cid, scope = _validate_mandate_header(
        {"schema": CONTRACT_MANDATE_SCHEMA, "contract_id": "cnt-1234", "scope_uri": "scope://ops/prod/run"}
    )
    assert (cid, scope) == ("cnt-1234", "scope://ops/prod/run")
    with pytest.raises(ValueError, match="mandate schema must be"):
        _validate_mandate_header({"schema": "wrong"})
    with pytest.raises(ValueError, match="invalid mandate contract_id"):
        _validate_mandate_header({"schema": CONTRACT_MANDATE_SCHEMA, "contract_id": "bad id"})
    with pytest.raises(ValueError, match="invalid mandate scope_uri"):
        _validate_mandate_header({"schema": CONTRACT_MANDATE_SCHEMA, "contract_id": "cnt-1", "scope_uri": "invalid"})

    grantor = _normalize_mandate_grantor({"grantor": {"principal": "human:tom", "issuer": "personauth"}})
    assert grantor == {"principal": "human:tom", "issuer": "personauth", "auth_strength": ["personauth_oidc"]}
    with pytest.raises(ValueError, match="non-empty principal and issuer"):
        _normalize_mandate_grantor({"grantor": {"principal": "human:*", "issuer": "personauth"}})

    tw = _normalize_mandate_time_window(
        {"time_window": {"effective": "2026-12-01T00:00:00Z", "expires": "2026-12-01T01:00:00Z"}}
    )
    assert tw["max_step_ttl_s"] == 300
    with pytest.raises(ValueError, match="mandate expires must follow effective"):
        _normalize_mandate_time_window(
            {"time_window": {"effective": "2026-12-01T01:00:00Z", "expires": "2026-12-01T00:00:00Z"}}
        )


def test_normalize_mandate_resources_credentials_and_rules() -> None:
    res = _normalize_mandate_resources(
        {
            "resources": {
                "allowed_uri_patterns": ["https://api.example/v1/*"],
                "allowed_effects": ["READ"],
            }
        }
    )
    assert res["allowed_effects"] == ["read"]
    assert res["allowed_placements"] == ["local"]
    with pytest.raises(ValueError, match="invalid resources.allowed_effects"):
        _normalize_mandate_resources(
            {"resources": {"allowed_uri_patterns": ["https://api.example/a"], "allowed_effects": ["bogus"]}}
        )
    with pytest.raises(ValueError, match="invalid resources.allowed_placements"):
        _normalize_mandate_resources(
            {
                "resources": {
                    "allowed_uri_patterns": ["https://api.example/a"],
                    "allowed_effects": ["read"],
                    "allowed_placements": ["moon"],
                }
            }
        )

    creds = _normalize_mandate_credentials(
        {"credentials": {"allowed_credential_refs": ["urn:lockerless:entry:demo:cred"], "require_operation_lease": True}}
    )
    assert creds == {
        "allowed_credential_refs": ["urn:lockerless:entry:demo:cred"],
        "require_operation_lease": True,
        "lease_ttl_s": 120,
    }
    with pytest.raises(ValueError, match="wildcards"):
        _normalize_mandate_credentials({"credentials": {"allowed_credential_refs": ["urn:lockerless:entry:demo:*"]}})

    rules = _normalize_mandate_rules({})
    assert rules["max_risk_class"] == "reversible"
    assert rules["on_out_of_scope"] == "awaiting_human"
    with pytest.raises(ValueError, match="invalid rules.max_risk_class"):
        _normalize_mandate_rules({"rules": {"max_risk_class": "extreme"}})
    with pytest.raises(ValueError, match="invalid rules.on_out_of_scope"):
        _normalize_mandate_rules({"rules": {"on_out_of_scope": "ignore"}})
