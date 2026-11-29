"""Tests for the security_acl + vault split and facade compatibility."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from urtlog import security
from urtlog.security_acl import AccessContext, AccessDeniedError, AclRule, SecurityPolicy, compute_ni_sha256
from urtlog.vault import UrnVault


def test_security_facade_reexports_and_dag_is_acyclic() -> None:
    assert security.UrnVault is UrnVault
    assert security.SecurityPolicy is SecurityPolicy
    assert security.AccessContext is AccessContext
    assert security.AccessDeniedError is AccessDeniedError
    assert security.compute_ni_sha256 is compute_ni_sha256

    src_dir = Path(__file__).resolve().parents[1] / "src" / "urtlog"
    for mod, forbidden in (("security_acl.py", {"security", "vault"}), ("vault.py", {"security"})):
        tree = ast.parse((src_dir / mod).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module in forbidden:
                raise AssertionError(f"{mod} unexpectedly imports .{node.module}")


def test_vault_put_get_and_explicit_deny_roundtrip(tmp_path: Path) -> None:
    audit_events = []
    policy = SecurityPolicy(
        rules=(AclRule(target="urn", path_prefix="res/demo/secret", denied_principals=frozenset({"blocked"})),),
        audit_sink=audit_events.append,
    )
    vault = UrnVault(tmp_path / "vault", policy=policy)
    ref = vault.put("urn:demo:secret:item-1", {"ok": True}, sensitivity="internal", owner_principal="alice")
    assert ref.digest == compute_ni_sha256(b'{"ok":true}')

    raw, meta = vault.get("urn:demo:secret:item-1", AccessContext(principal="alice"))
    assert raw == b'{"ok":true}'
    assert meta["digest"] == ref.digest

    with pytest.raises(AccessDeniedError):
        vault.get("urn:demo:secret:item-1", AccessContext(principal="blocked"))
    assert [entry.decision for entry in audit_events] == ["ALLOW", "DENY"]
