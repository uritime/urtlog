"""Tests for immutable revision URNs, digest-on-read pinning, and tombstones in UrnVault (UL-02)."""
from __future__ import annotations

from pathlib import Path

import pytest

from urtlog.security_acl import AccessContext, AccessDeniedError, AclRule, SecurityPolicy
from urtlog.vault import UrnVault


OWNER = AccessContext(principal="tenant-a", max_sensitivity="restricted")
OTHER = AccessContext(principal="tenant-b", max_sensitivity="restricted")


def test_revision_urn_rejects_rebind_and_allows_idempotent_put(tmp_path: Path) -> None:
    vault = UrnVault(tmp_path / "vault")
    rev_urn = "urn:demo:artifact:one@v1"

    first = vault.put(rev_urn, b"payload-v1", owner_principal="tenant-a", allowed_principals=frozenset({"tenant-a"}))
    same = vault.put(rev_urn, b"payload-v1", owner_principal="tenant-b", allowed_principals=frozenset({"tenant-b"}))
    assert same.digest == first.digest

    # Metadata/ACL must remain unchanged after idempotent re-put.
    raw, meta = vault.get(rev_urn, OWNER, expected_digest=first.digest)
    assert raw == b"payload-v1"
    assert meta["owner_principal"] == "tenant-a"
    assert meta["immutable"] is True
    with pytest.raises(AccessDeniedError):
        vault.get(rev_urn, OTHER)

    with pytest.raises(ValueError, match="immutable"):
        vault.put(rev_urn, b"payload-v2", owner_principal="tenant-a", allowed_principals=frozenset({"tenant-a"}))

    # Original revision remains intact.
    raw_after, _ = vault.get(rev_urn, OWNER, expected_digest=first.digest)
    assert raw_after == b"payload-v1"


def test_revision_urn_cannot_be_marked_mutable(tmp_path: Path) -> None:
    vault = UrnVault(tmp_path / "vault")
    with pytest.raises(ValueError, match="cannot be mutable"):
        vault.put("urn:demo:artifact:one@v2", b"v2", owner_principal="tenant-a", immutable=False)


def test_explicit_immutable_bare_urn_blocks_rebind(tmp_path: Path) -> None:
    vault = UrnVault(tmp_path / "vault")
    urn = "urn:demo:artifact:pinned"
    ref = vault.put(urn, b"original", owner_principal="tenant-a", immutable=True)
    with pytest.raises(ValueError, match="immutable"):
        vault.put(urn, b"tampered", owner_principal="tenant-a")
    assert vault.get(urn, OWNER, expected_digest=ref.digest)[0] == b"original"


def test_mutable_unversioned_urn_remains_compatible(tmp_path: Path) -> None:
    vault = UrnVault(tmp_path / "vault")
    urn = "urn:uritime:input:for-plan"
    a = vault.put(urn, b"original", owner_principal="tenant-a")
    b = vault.put(urn, b"updated", owner_principal="tenant-a")
    assert a.digest != b.digest
    assert vault.get(urn, OWNER, expected_digest=b.digest)[0] == b"updated"


def test_expected_digest_verified_on_read(tmp_path: Path) -> None:
    vault = UrnVault(tmp_path / "vault")
    urn = "urn:demo:artifact:digest@v1"
    vault.put(urn, b"hello", owner_principal="tenant-a")
    with pytest.raises(ValueError, match="expected digest mismatch"):
        vault.get(urn, OWNER, expected_digest="ni:///sha-256;wrong")


def test_delete_creates_tombstone_and_blocks_rewrite_and_blob_leak(tmp_path: Path) -> None:
    events = []
    policy = SecurityPolicy(
        rules=(AclRule(target="urn", path_prefix="res/demo/", rule_id="deny-other", denied_principals=frozenset({"tenant-b"})),),
        audit_sink=events.append,
    )
    vault = UrnVault(tmp_path / "vault", policy=policy)
    urn = "urn:demo:doc:one@v1"
    shared_urn = "urn:demo:doc:two@v1"

    ref = vault.put(urn, b"shared-content", owner_principal="tenant-a")
    vault.put(shared_urn, b"shared-content", owner_principal="tenant-a")

    with pytest.raises(AccessDeniedError):
        vault.delete(urn, OTHER)

    tombstone = vault.delete(urn, OWNER, at_us=1_798_036_200_000_000)
    assert tombstone["tombstone"] is True
    assert tombstone["deleted_by"] == "tenant-a"
    assert events[-1].action == "delete"
    assert events[-1].decision == "ALLOW"

    # Unauthorized caller gets AccessDeniedError rather than tombstone existence leak.
    with pytest.raises(AccessDeniedError):
        vault.get(urn, OTHER)

    # Authorized caller sees tombstone error (subclass of KeyError).
    with pytest.raises(KeyError, match="tombstoned"):
        vault.get(urn, OWNER)

    # Tombstoned revision cannot be rewritten with same or different content.
    with pytest.raises(ValueError, match="tombstoned"):
        vault.put(urn, b"other-content", owner_principal="tenant-a")
    with pytest.raises(ValueError, match="tombstoned"):
        vault.put(urn, b"shared-content", owner_principal="tenant-a")

    # Shared blob must survive while another live URN references it.
    assert vault.get(shared_urn, OWNER, expected_digest=ref.digest)[0] == b"shared-content"

    # Deleting the last live reference removes the unreferenced blob file.
    vault.delete(shared_urn, OWNER)
    assert not (tmp_path / "vault" / "blobs" / tombstone["sha256"]).exists()
