"""Unit tests for decomposed _narrow_input_schema constraint helpers."""

from __future__ import annotations

from types import SimpleNamespace

from urtlog.delegation import (
    _apply_grant_schema_constraints,
    _apply_numeric_limit_to_property,
    _apply_shell_policy_to_command,
    _apply_string_property_constraint,
    _finalize_narrowed_schema,
    _narrow_input_schema,
)


def test_constraint_and_finalize_helpers() -> None:
    props: dict[str, dict[str, object]] = {"repository": {"description": "repo"}, "path": {}}
    _apply_string_property_constraint(props, "repository", "const", "uritime/urtlog")
    _apply_string_property_constraint(props, "path", "enum", ("a", "b"))
    _apply_string_property_constraint(props, "missing", "const", "x")
    assert props["repository"] == {"description": "repo", "type": "string", "const": "uritime/urtlog"}
    assert props["path"] == {"type": "string", "enum": ["a", "b"]}

    tight = _apply_numeric_limit_to_property(
        {"type": "integer", "minimum": 1, "maximum": 100},
        SimpleNamespace(min_value=5, max_value=50),
    )
    assert (tight["minimum"], tight["maximum"]) == (5, 50)
    fresh = _apply_numeric_limit_to_property({"type": "number"}, SimpleNamespace(min_value=2, max_value=9))
    assert (fresh["minimum"], fresh["maximum"]) == (2, 9)

    cmd_props: dict[str, dict[str, object]] = {"command": {"type": "string", "description": "Run"}}
    _apply_shell_policy_to_command(cmd_props, SimpleNamespace(allow_prefixes=("git ", "pytest")))
    assert cmd_props["command"]["description"] == "Run (Allowed prefixes: git , pytest)"

    cmd_no_desc: dict[str, dict[str, object]] = {"command": {"type": "string"}}
    _apply_shell_policy_to_command(cmd_no_desc, SimpleNamespace(allow_prefixes=("ls",)))
    assert cmd_no_desc["command"]["description"] == "Allowed prefixes: ls"
    _apply_shell_policy_to_command(cmd_no_desc, SimpleNamespace(allow_prefixes=()))
    assert cmd_no_desc["command"]["description"] == "Allowed prefixes: ls"

    grant = SimpleNamespace(
        numeric_limits=[("limit", SimpleNamespace(min_value=1, max_value=10))],
        shell_policy=SimpleNamespace(allow_prefixes=("echo",)),
    )
    g_props: dict[str, dict[str, object]] = {"limit": {"type": "integer", "minimum": 3}, "command": {"type": "string"}}
    _apply_grant_schema_constraints(g_props, grant)
    assert g_props["limit"]["minimum"] == 3 and g_props["limit"]["maximum"] == 10
    assert g_props["command"]["description"] == "Allowed prefixes: echo"

    assert _finalize_narrowed_schema({"type": "object"}, {"a": {}}, None) == {
        "type": "object",
        "properties": {"a": {}},
        "additionalProperties": False,
    }
    assert _finalize_narrowed_schema({"type": "object"}, {}, {"additionalProperties": True}) == {
        "type": "object",
        "additionalProperties": True,
    }


def test_narrow_input_schema_end_to_end() -> None:
    task = SimpleNamespace(repository="uritime/urtlog")
    grant = SimpleNamespace(
        numeric_limits=[("timeout", SimpleNamespace(min_value=5, max_value=60))],
        shell_policy=SimpleNamespace(allow_prefixes=("pytest",)),
    )
    out = _narrow_input_schema(
        {
            "properties": {
                "repository": {"type": "string"},
                "path": {"type": "string"},
                "device_id": {"type": "string"},
                "credential_ref": {"type": "string"},
                "lease_ref": {"type": "string"},
                "timeout": {"type": "integer", "maximum": 120},
                "command": {"type": "string"},
            }
        },
        task=task,  # type: ignore[arg-type]
        effective_lease_ref="lease-1",
        online_device_ids=("dev-1",),
        all_paths=("src/",),
        all_cred_refs=("cred-1",),
        matched_grant=grant,
    )
    assert out["additionalProperties"] is False
    assert out["properties"]["repository"]["const"] == "uritime/urtlog"
    assert out["properties"]["device_id"]["enum"] == ["dev-1"]
    assert out["properties"]["timeout"]["minimum"] == 5
    assert out["properties"]["timeout"]["maximum"] == 60
