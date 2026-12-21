"""Unit tests for decomposed UrnVault.get ACL, digest, and audit helpers."""
from __future__ import annotations

from pathlib import Path

import pytest

from urtlog.security_acl import AccessContext, AccessDeniedError, AclRule, SecurityPolicy, compute_ni_sha256
from urtlog.vault import (
    UrnVault,
    _extract_vault_acl,
    _find_explicit_urn_deny,
    _has_explicit_vault_grant,
    _is_vault_access_allowed,
    _load_verified_blob,
    _matches_prefixed_member,
    _matches_vault_recipient,
    _resolve_vault_allow_rule,
)


def test_extract_vault_acl_defaults_and_sets() -> None:
    assert _extract_vault_acl({}) == (set(), set(), set(), set())
    acl = _extract_vault_acl(
        {
            "allowed_principals": ["alice"],
            "allowed_roles": ["auditor"],
            "allowed_groups": ["ops"],
            "recipients": ["user:bob"],
        }
    )
    assert acl == ({"alice"}, {"auditor"}, {"ops"}, {"user:bob"})


def test_recipient_and_prefixed_matching() -> None:
    recipients = {"user:alice", "group:eng", "raw-group", "role:admin"}
    assert _matches_prefixed_member(recipients, ["eng"], "group") is True
    assert _matches_prefixed_member(recipients, ["raw-group"], "group") is True
    assert _matches_prefixed_member(recipients, ["other"], "group") is False

    assert _matches_vault_recipient(set(), AccessContext(principal="alice")) is False
    assert _matches_vault_recipient(recipients, AccessContext(principal="alice")) is True
    assert _matches_vault_recipient({"direct"}, AccessContext(principal="direct")) is True
    assert _matches_vault_recipient(recipients, AccessContext(principal="carol", groups=("eng",))) is True
    assert _matches_vault_recipient(recipients, AccessContext(principal="carol", roles=("admin",))) is True
    assert _matches_vault_recipient(recipients, AccessContext(principal="carol", roles=("viewer",))) is False


def test_explicit_grant_and_allow_rule_helpers() -> None:
    assert _has_explicit_vault_grant("owner", set(), set(), set(), False, AccessContext(principal="owner")) is True
    assert _has_explicit_vault_grant(None, {"alice"}, set(), set(), False, AccessContext(principal="alice")) is True
    assert (
        _has_explicit_vault_grant(None, set(), {"sec"}, set(), False, AccessContext(principal="bob", roles=("sec",)))
        is True
    )
    assert (
        _has_explicit_vault_grant(None, set(), set(), {"team"}, False, AccessContext(principal="bob", groups=("team",)))
        is True
    )
    assert _has_explicit_vault_grant(None, set(), set(), set(), True, AccessContext(principal="bob")) is True
    assert _has_explicit_vault_grant("owner", set(), set(), set(), False, AccessContext(principal="bob")) is False

    assert _resolve_vault_allow_rule(recipient_grant=True, explicit_grant=True, rule_reason="rule:p") == "vault:recipient"
    assert _resolve_vault_allow_rule(recipient_grant=False, explicit_grant=True, rule_reason="rule:p") == "vault:explicit"
    assert _resolve_vault_allow_rule(recipient_grant=False, explicit_grant=False, rule_reason="acl-rule:ok") == "acl-rule"

    assert _is_vault_access_allowed(True, False, ({"alice"},)) is True
    assert _is_vault_access_allowed(False, True, ({"alice"},)) is False
    assert _is_vault_access_allowed(False, True, (set(), set())) is True


def test_find_explicit_urn_deny_and_load_verified_blob(tmp_path: Path) -> None:
    policy = SecurityPolicy(
        rules=(
            AclRule(target="uri", path_prefix="res/demo/item", denied_principals=frozenset({"bob"})),
            AclRule(target="urn", path_prefix="res/demo/item", rule_id="deny-bob", denied_principals=frozenset({"bob"})),
        )
    )
    assert _find_explicit_urn_deny(policy, "urn:demo:item:1", "res/demo/item/1", AccessContext(principal="bob")) == (
        "deny-bob",
        "denied_principal",
    )
    assert _find_explicit_urn_deny(policy, "urn:demo:item:1", "res/demo/item/1", AccessContext(principal="alice")) is None

    blobs = tmp_path / "blobs"
    blobs.mkdir()
    blob_file = blobs / "abc"
    payload = b"hello-vault"
    blob_file.write_bytes(payload)
    meta = {"sha256": "abc", "digest": compute_ni_sha256(payload)}
    assert _load_verified_blob(blobs, "urn:demo:item:1", meta) == payload

    meta_bad = {"sha256": "abc", "digest": compute_ni_sha256(b"other")}
    with pytest.raises(ValueError, match="integrity mismatch"):
        _load_verified_blob(blobs, "urn:demo:item:1", meta_bad)


def test_vault_get_missing_recipient_acl_and_policy_audit(tmp_path: Path) -> None:
    events = []
    policy = SecurityPolicy(
        rules=(
            AclRule(
                target="urn",
                path_prefix="res/demo/open",
                rule_id="allow-ops",
                allowed_roles=frozenset({"ops"}),
                min_sensitivity="internal",
            ),
        ),
        audit_sink=events.append,
    )
    vault = UrnVault(tmp_path / "vault", policy=policy)

    with pytest.raises(KeyError, match="unknown URN"):
        vault.get("urn:demo:missing:1", AccessContext(principal="alice"))

    vault.put(
        "urn:demo:open:rec",
        b"recipient-data",
        sensitivity="internal",
        recipients=("group:readers",),
    )
    raw, _ = vault.get("urn:demo:open:rec", AccessContext(principal="carol", groups=("readers",)))
    assert raw == b"recipient-data"
    assert events[-1].matched_rule == "vault:recipient"

    with pytest.raises(AccessDeniedError, match="denied access"):
        vault.get("urn:demo:open:rec", AccessContext(principal="stranger", roles=("ops",)))
    assert events[-1].decision == "DENY"
    assert events[-1].reason == "vault_acl_denied"

    vault.put("urn:demo:open:pub", b"policy-data", sensitivity="internal")
    raw_pub, _ = vault.get("urn:demo:open:pub", AccessContext(principal="stranger", roles=("ops",)))
    assert raw_pub == b"policy-data"
    assert events[-1].decision == "ALLOW"
    assert events[-1].matched_rule == "policy"
