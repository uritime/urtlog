"""Unit tests for decomposed collect_change_leases helpers."""
from __future__ import annotations

import json
from pathlib import Path

from urtlog.delegation_runtime import (
    _build_lease_resource_binding,
    _collect_root_change_leases,
    _extract_allowed_paths_from_intent,
    _is_lease_expired,
    _read_active_change_lease,
    _resolve_lease_allowed_paths,
    collect_change_leases,
)
from urtlog.dsl import parse_utc_us


def test_read_active_change_lease_and_expiry(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not-json", encoding="utf-8")
    assert _read_active_change_lease(bad) is None
    assert _read_active_change_lease(tmp_path / "missing.json") is None

    released = tmp_path / "released.json"
    released.write_text(
        json.dumps({"schema": "wellmanifest.change-lease/v1", "phase": "released"}),
        encoding="utf-8",
    )
    assert _read_active_change_lease(released) is None

    claimed = tmp_path / "claimed.json"
    claimed.write_text(
        json.dumps({"schema": "wellmanifest.change-lease/v1", "phase": "claimed", "ticketId": "ticket-1"}),
        encoding="utf-8",
    )
    assert _read_active_change_lease(claimed)["ticketId"] == "ticket-1"

    now_us = parse_utc_us("2026-12-22T00:00:00Z")
    assert _is_lease_expired("", now_us) is True
    assert _is_lease_expired("invalid-date", now_us) is True
    assert _is_lease_expired("2026-12-21T23:59:59Z", now_us) is True
    assert _is_lease_expired("2026-12-22T00:00:01Z", now_us) is False


def test_intent_allowed_paths_and_precedence(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    wt_intent = root / ".worktrees" / "wt-1" / "project" / "ticket-7" / "intent.json"
    prim_intent = root / "project" / "ticket-7" / "intent.json"
    wt_intent.parent.mkdir(parents=True)
    prim_intent.parent.mkdir(parents=True)

    prim_intent.write_text(json.dumps({"allowedPaths": ["src/primary.py"]}), encoding="utf-8")
    wt_intent.write_text(
        json.dumps(
            {
                "allowedPaths": [
                    "project/ticket-7/**",
                    "TODO.md",
                    "src/app.py",
                    "src/app.py",
                    " ",
                ]
            }
        ),
        encoding="utf-8",
    )
    assert _extract_allowed_paths_from_intent(wt_intent, include_governance_paths=False) == ["src/app.py"]
    assert _extract_allowed_paths_from_intent(wt_intent, include_governance_paths=True) == [
        "project/ticket-7/**",
        "TODO.md",
        "src/app.py",
    ]
    assert _resolve_lease_allowed_paths(root, "wt-1", "ticket-7", include_governance_paths=False) == ["src/app.py"]
    assert _resolve_lease_allowed_paths(root, "", "ticket-7", include_governance_paths=False) == ["src/primary.py"]
    assert _resolve_lease_allowed_paths(root, "", "ticket-missing", include_governance_paths=False) == []


def test_build_binding_and_collect_change_leases(tmp_path: Path) -> None:
    root = tmp_path / "urtlog"
    leases_dir = root / ".subactor" / "leases"
    leases_dir.mkdir(parents=True)
    (root / "project" / "ticket-9").mkdir(parents=True)
    (root / "project" / "ticket-9" / "intent.json").write_text(
        json.dumps({"allowedPaths": ["src/urtlog/x.py"]}),
        encoding="utf-8",
    )

    now_us = parse_utc_us("2026-12-22T00:00:00Z")
    expired_lease = {
        "schema": "wellmanifest.change-lease/v1",
        "phase": "claimed",
        "ticketId": "ticket-8",
        "expiresAt": "2026-12-21T00:00:00Z",
    }
    assert _build_lease_resource_binding(
        root, expired_lease, include_expired=False, include_governance_paths=False, ts_us=now_us
    ) is None
    assert _build_lease_resource_binding(
        root, {"phase": "claimed", "expiresAt": "2026-12-23T00:00:00Z"}, include_expired=True, include_governance_paths=False, ts_us=now_us
    ) is None

    active = {
        "schema": "wellmanifest.change-lease/v1",
        "phase": "claimed",
        "ticketId": "ticket-9",
        "repositoryRef": "uritime/urtlog",
        "ownerActor": "agent:antigravity",
        "expiresAt": "2026-12-22T02:00:00Z",
    }
    (leases_dir / "ticket-9.json").write_text(json.dumps(active), encoding="utf-8")
    (leases_dir / "ticket-8.json").write_text(json.dumps(expired_lease), encoding="utf-8")

    assert len(_collect_root_change_leases(root, include_expired=False, include_governance_paths=False, ts_us=now_us)) == 1
    results = collect_change_leases([root, tmp_path / "absent"], include_expired=True, now_us=now_us)
    assert len(results) == 2
    assert results[1]["paths"] == ["src/urtlog/x.py"]
    assert results[1]["urn"] == "urn:wellmanifest:lease:uritime-urtlog:ticket-9"
