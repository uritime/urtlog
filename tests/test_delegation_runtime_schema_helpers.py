"""Unit tests for decomposed _validate_schema_value constraint helpers."""
from __future__ import annotations

import pytest

from urtlog.delegation_runtime import (
    ArgumentConstraintError,
    _validate_credential_prop,
    _validate_schema_const_enum,
    _validate_schema_numeric_bounds,
    _validate_schema_numeric_type,
    _validate_schema_string,
    _validate_schema_type,
    _validate_schema_value,
)


def test_schema_string_and_numeric_type_helpers() -> None:
    _validate_schema_string("title", "abc", {"minLength": 2, "maxLength": 5})
    with pytest.raises(ArgumentConstraintError, match="must be a string"):
        _validate_schema_string("title", 123, {})
    with pytest.raises(ArgumentConstraintError, match="length < 3"):
        _validate_schema_string("title", "ab", {"minLength": 3})
    with pytest.raises(ArgumentConstraintError, match="length > 2"):
        _validate_schema_string("title", "abc", {"maxLength": 2})

    _validate_schema_numeric_type("count", 5, "integer")
    _validate_schema_numeric_type("ratio", 1.5, "number")
    with pytest.raises(ArgumentConstraintError, match="must be an integer"):
        _validate_schema_numeric_type("count", True, "integer")
    with pytest.raises(ArgumentConstraintError, match="must be a number"):
        _validate_schema_numeric_type("ratio", False, "number")


def test_schema_type_const_enum_and_bounds_helpers() -> None:
    _validate_schema_type("flag", True, {"type": "boolean"})
    _validate_schema_type("items", [1, 2], {"type": "array"})
    _validate_schema_type("cfg", {"a": 1}, {"type": "object"})
    with pytest.raises(ArgumentConstraintError, match="must be a boolean"):
        _validate_schema_type("flag", "yes", {"type": "boolean"})
    with pytest.raises(ArgumentConstraintError, match="must be an array"):
        _validate_schema_type("items", {}, {"type": "array"})
    with pytest.raises(ArgumentConstraintError, match="must be an object"):
        _validate_schema_type("cfg", [], {"type": "object"})

    _validate_schema_const_enum("mode", "fast", {"const": "fast", "enum": ["fast", "safe"]})
    with pytest.raises(ArgumentConstraintError, match="!= const="):
        _validate_schema_const_enum("mode", "slow", {"const": "fast"})
    with pytest.raises(ArgumentConstraintError, match="not in allowed enum"):
        _validate_schema_const_enum("mode", "slow", {"enum": ["fast", "safe"]})

    _validate_schema_numeric_bounds("retries", True, {"minimum": 5})
    _validate_schema_numeric_bounds("retries", 3, {"minimum": 1, "maximum": 5})
    with pytest.raises(ArgumentConstraintError, match="< minimum="):
        _validate_schema_numeric_bounds("retries", 0, {"minimum": 1})
    with pytest.raises(ArgumentConstraintError, match="> maximum="):
        _validate_schema_numeric_bounds("retries", 9, {"maximum": 5})


def test_credential_prop_and_full_validate_schema_value() -> None:
    _validate_credential_prop("plain_name", "not-a-urn-is-fine")
    _validate_credential_prop("credential_ref", "urn:vault:cred:gh-app")
    with pytest.raises(ArgumentConstraintError, match="opaque URN/ni reference string"):
        _validate_credential_prop("credential_ref", 42)
    with pytest.raises(ArgumentConstraintError, match="only URN/ni credential references"):
        _validate_credential_prop("auth_credential_ref", "raw-plaintext-credential")

    _validate_schema_value(
        "count",
        4,
        {"type": "integer", "minimum": 1, "maximum": 10, "enum": [2, 4, 6]},
    )
    _validate_schema_value("auth_credential_ref", "urn:vault:cred:svc-1", {"type": "string", "minLength": 5})
