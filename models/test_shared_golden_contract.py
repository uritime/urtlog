"""Validate the shared URT golden contract fixture against URTLog DSL."""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

import urtlog.dsl as dsl


def _fixture_path() -> Path | None:
    configured = os.environ.get("URTIME_GOLDEN_CONTRACT")
    candidates: list[Path] = [Path(configured)] if configured else []
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidates.append(parent / "urt" / "models" / "golden-contract-v1.json")
        candidates.extend(sorted((parent / "urt" / ".worktrees").glob("*/models/golden-contract-v1.json")))
    return next((path for path in candidates if path.is_file()), None)


FIXTURE = _fixture_path()
pytestmark = pytest.mark.skipif(FIXTURE is None, reason="shared urt golden contract fixture is unavailable")


def _fixture() -> dict:
    assert FIXTURE is not None
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def test_shared_fixture_matches_urtlog_prefixes_statuses_and_errors():
    fixture = _fixture()
    assert fixture["schema"] == "uritime.golden-contract/v1"
    assert fixture["schema_version"] == 1
    for kind, prefix in fixture["dsl_prefixes"].items():
        assert dsl.DSL_KIND_PREFIXES[kind] == prefix
    statuses = fixture["statuses"]
    assert set(statuses["intent"]) == {"planned", "canceled"}
    assert set(statuses["log"]) == {"planned", "started", "succeeded", "failed", "unknown", "canceled"}
    for values in statuses.values():
        assert set(values) <= dsl.VALID_STATUSES
    errors = fixture["errors"]
    codes = [item["code"] for item in errors]
    assert errors and len(codes) == len(set(codes))
    assert all(re.fullmatch(r"[a-z][a-z0-9_]+", code) for code in codes)
    assert {item["type"] for item in errors} <= {"URTError", "RecordError"}


def test_shared_fixture_roundtrips_through_urtlog_dsl():
    fixture = _fixture()
    identifiers = fixture["identifiers"]
    assert dsl.VALID_KINDS >= {"log", "intent"}
    assert dsl.SCHEMA == "uritime.urtlog.record/v2"
    for record in fixture["records"]:
        parsed = dsl.parse_dsl_line(record["dsl"], source="golden-contract")
        assert parsed.kind == record["kind"]
        assert parsed.status == record["status"]
        assert parsed.uri.raw == identifiers["uri"]
        assert parsed.to_dsl() == record["dsl"]
        match = re.search(r"URT\(at=([^,)]+)", record["dsl"])
        assert match is not None
        expected_us = int(
            datetime.fromisoformat(match.group(1).replace("Z", "+00:00"))
            .astimezone(timezone.utc)
            .timestamp()
            * 1_000_000
        )
        assert parsed.urt.at_us == expected_us
        assert parsed.urt.to_urt_uri() == f"urt:v1:instant:{match.group(1)}"
