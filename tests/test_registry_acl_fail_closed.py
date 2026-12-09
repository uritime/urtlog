"""The registry ACL must cover every entry kind, including URL services.

`UnifiedRegistry.search` filtered `uri` and `urn` entries through the policy and appended
everything else unchecked, so a `secret` URL entry was returned to a caller whose clearance
only reached `internal` — it leaked where a secret service lives. These tests pin the
fail-closed behaviour for URL and for unknown kinds.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3

import pytest

from urtlog import AccessContext, RegistryEntry, UnifiedRegistry
from urtlog.security import SecurityPolicy


def _ctx(max_sensitivity: str = "internal") -> AccessContext:
    return AccessContext(principal="tester", roles=frozenset({"assistant"}), groups=frozenset(), max_sensitivity=max_sensitivity)


def _entry(kind: str, address: str, sensitivity: str, entry_id: str) -> RegistryEntry:
    return RegistryEntry(
        entry_id=entry_id,
        kind=kind,
        address=address,
        system="demo",
        description="demo entry",
        sensitivity=sensitivity,
    )


def _visible(tmp_path: Path, *entries: RegistryEntry, max_sensitivity: str = "internal") -> list[str]:
    with closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        for entry in entries:
            reg.upsert(entry)
        return [row["address"] for row in reg.search(_ctx(max_sensitivity), limit=20)]


def test_secret_url_entry_is_hidden_from_internal_clearance(tmp_path: Path) -> None:
    visible = _visible(tmp_path, _entry("url", "https://secret.example/v1", "secret", "secret.url"))
    assert visible == [], "a secret endpoint must not be published to internal clearance"


def test_secret_uri_and_urn_entries_stay_hidden(tmp_path: Path) -> None:
    visible = _visible(
        tmp_path,
        _entry("uri", "proc://secret/do", "secret", "secret.uri"),
        _entry("urn", "urn:secret:thing", "secret", "secret.urn"),
    )
    assert visible == []


def test_internal_url_entry_stays_visible_to_internal_clearance(tmp_path: Path) -> None:
    visible = _visible(tmp_path, _entry("url", "https://open.example/v1", "internal", "open.url"))
    assert visible == ["https://open.example/v1"], "the fix must not hide ordinary endpoints"


def test_url_entry_above_the_clearance_floor_is_hidden(tmp_path: Path) -> None:
    visible = _visible(
        tmp_path,
        _entry("url", "https://restricted.example/v1", "restricted", "restricted.url"),
        max_sensitivity="public",
    )
    assert visible == []


def test_unknown_entry_kind_is_not_visible(tmp_path: Path) -> None:
    """Documented as defence-in-depth rather than a reachable state.

    The `registry_entries` table carries `CHECK (kind IN ('uri','url','urn'))`, so neither
    `upsert` nor a direct INSERT/UPDATE can store another kind. The ACL switch still ends in
    a fail-closed `else` so that a future migration which widens that constraint cannot
    silently publish rows the ACL never evaluated. It is not claimed to be covered by a
    test that cannot be constructed against this schema.
    """
    with closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        reg.upsert(_entry("url", "https://unknown.example/pub", "internal", "unknown.kind"))
        with pytest.raises(sqlite3.IntegrityError):
            with reg.conn:
                reg.conn.execute(
                    "UPDATE registry_entries SET kind = 'ftp' WHERE address = ?",
                    ("https://unknown.example/pub",),
                )


def test_policy_can_view_url_applies_the_clearance_floor() -> None:
    policy = SecurityPolicy()
    denied, _ = policy.can_view_url("https://secret.example/v1", "secret", _ctx())
    allowed, _ = policy.can_view_url("https://open.example/v1", "internal", _ctx())
    assert denied is False
    assert allowed is True
