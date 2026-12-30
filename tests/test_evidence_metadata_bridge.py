# SPDX-License-Identifier: Apache-2.0
"""Contract tests for the read-only URTLog-to-URI-Bus evidence metadata bridge."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from urtlog.evidence_metadata_bridge import (
    AUTHORITY,
    BRIDGE_SCHEMA,
    TICKET_EVIDENCE_SCHEMA,
    URIBUS_EVIDENCE_VIEW_SCHEMA,
    EvidenceMetadataBridgeError,
    project_classified_evidence_to_metadata,
    project_evidence_batch,
)
from urtlog.ticket_evidence import classify_evidence

_REV = "a" * 40
_OBSERVED_AT = "2026-12-30T09:00:00Z"


def _event(event_id: str = "evt-0001", status: str = "succeeded") -> dict[str, object]:
    return {
        "event_id": event_id,
        "task_id": "PLF-100",
        "status": status,
        "at_us": 1_700_000_000_000_000,
    }


def _code(action) -> str:
    with pytest.raises(EvidenceMetadataBridgeError) as captured:
        action()
    return captured.value.code


def test_attributed_success_projects_cleanly() -> None:
    classified = classify_evidence(_event(), ticket_id="PLF-100", candidate_key="runtime-core")
    rec = project_classified_evidence_to_metadata(
        classified,
        source_identity="uritime/urtlog",
        scope="ticket:PLF-100",
        observed_revision=_REV,
        qualification_state="source_tested",
        observed_at=_OBSERVED_AT,
    )
    expected_digest = (
        "sha256:"
        + hashlib.sha256(
            json.dumps(classified, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
    )
    assert rec["source_identity"] == "uritime/urtlog"
    assert rec["schema_version"] == TICKET_EVIDENCE_SCHEMA
    assert rec["uri_namespace"] == "urtlog://event/evt-0001"
    assert rec["observed_revision"] == _REV
    assert rec["scope"] == "ticket:PLF-100"
    assert rec["qualification_state"] == "source_tested"
    assert rec["missing_capabilities"] == []
    assert rec["evidence_digest"] == expected_digest
    assert rec["observed_at"] == _OBSERVED_AT
    assert rec["authority"] == AUTHORITY
    assert rec["grants_execution_authority"] is False
    assert rec["acceptance_granted"] is False


def test_honest_downgrades_for_unattributed_non_success_and_unpinned() -> None:
    unattributed = classify_evidence(_event(event_id="evt-unattr"))
    rec_unattr = project_classified_evidence_to_metadata(
        unattributed,
        source_identity="uritime/urtlog",
        scope="ticket:PLF-100",
        observed_revision=_REV,
        qualification_state="source_tested",
    )
    assert rec_unattr["qualification_state"] == "unknown_or_not_run"
    assert rec_unattr["missing_capabilities"] == ["ticket_attribution"]
    assert "observed_at" not in rec_unattr

    failed = classify_evidence(_event(event_id="evt-fail", status="failed"), ticket_id="PLF-100")
    rec_fail = project_classified_evidence_to_metadata(
        failed,
        source_identity="uritime/urtlog",
        scope="ticket:PLF-100",
        observed_revision=_REV,
        qualification_state="source_tested",
    )
    assert rec_fail["qualification_state"] == "unknown_or_not_run"
    assert rec_fail["missing_capabilities"] == ["terminal_success_status"]

    running = classify_evidence(_event(event_id="evt-run", status="running"), ticket_id="PLF-100")
    rec_run = project_classified_evidence_to_metadata(
        running,
        source_identity="uritime/urtlog",
        scope="ticket:PLF-100",
        observed_revision=_REV,
        qualification_state="native_tested",
    )
    assert rec_run["qualification_state"] == "unknown_or_not_run"
    assert rec_run["missing_capabilities"] == ["terminal_success_status"]

    running_unattr = classify_evidence(_event(event_id="evt-both", status="running"))
    rec_both = project_classified_evidence_to_metadata(
        running_unattr,
        source_identity="uritime/urtlog",
        scope="ticket:PLF-100",
        observed_revision=None,
        qualification_state="source_tested",
    )
    assert rec_both["qualification_state"] == "unknown_or_not_run"
    assert rec_both["missing_capabilities"] == [
        "pinned_revision",
        "terminal_success_status",
        "ticket_attribution",
    ]

    ok = classify_evidence(_event(event_id="evt-unpinned"), ticket_id="PLF-100")
    for state in ("source_tested", "native_tested"):
        rec_unpinned = project_classified_evidence_to_metadata(
            ok,
            source_identity="uritime/urtlog",
            scope="ticket:PLF-100",
            observed_revision=None,
            qualification_state=state,
        )
        assert rec_unpinned["qualification_state"] == "unknown_or_not_run"
        assert rec_unpinned["missing_capabilities"] == ["pinned_revision"]


def test_rejects_invalid_states_schemas_revisions_and_hygiene() -> None:
    ok = classify_evidence(_event(), ticket_id="PLF-100")

    assert (
        _code(
            lambda: project_classified_evidence_to_metadata(
                ok,
                source_identity="uritime/urtlog",
                scope="ticket:PLF-100",
                observed_revision=_REV,
                qualification_state="independent_acceptance",
            )
        )
        == "independent_acceptance_forbidden"
    )
    assert (
        _code(
            lambda: project_classified_evidence_to_metadata(
                ok,
                source_identity="uritime/urtlog",
                scope="ticket:PLF-100",
                observed_revision=_REV,
                qualification_state="approved_prod",
            )
        )
        == "qualification_state_invalid"
    )
    assert (
        _code(
            lambda: project_classified_evidence_to_metadata(
                {"schema": "other/v1"},
                source_identity="uritime/urtlog",
                scope="ticket:PLF-100",
            )
        )
        == "invalid_classified_schema"
    )
    assert (
        _code(
            lambda: project_classified_evidence_to_metadata(
                "not-a-mapping",  # type: ignore[arg-type]
                source_identity="uritime/urtlog",
                scope="ticket:PLF-100",
            )
        )
        == "classified_not_mapping"
    )
    assert (
        _code(
            lambda: project_classified_evidence_to_metadata(
                ok,
                source_identity="uritime/urtlog",
                scope="ticket:PLF-100",
                observed_revision="short-sha",
            )
        )
        == "invalid_revision"
    )
    assert (
        _code(
            lambda: project_classified_evidence_to_metadata(
                ok,
                source_identity="uritime/urtlog",
                scope="ticket:PLF-100",
                observed_at="2026-12-30T09:00:00+02:00",
            )
        )
        == "invalid_observed_at"
    )
    assert (
        _code(
            lambda: project_classified_evidence_to_metadata(
                ok,
                source_identity="   ",
                scope="ticket:PLF-100",
            )
        )
        == "invalid_text_field"
    )
    for unsafe in (
        "/h" + "ome/alice/secret.log",
        "s" + "k-" + ("B" * 24),
        "gh" + "p_" + ("C" * 24),
        "bad\nline",
    ):
        assert (
            _code(
                lambda u=unsafe: project_classified_evidence_to_metadata(
                    ok,
                    source_identity=u,
                    scope="ticket:PLF-100",
                )
            )
            == "hygiene_violation"
        )
        assert (
            _code(
                lambda u=unsafe: project_classified_evidence_to_metadata(
                    {**ok, "candidate_key": u},
                    source_identity="uritime/urtlog",
                    scope="ticket:PLF-100",
                )
            )
            == "hygiene_violation"
        )


def test_batch_determinism_sorting_and_authority_bounds() -> None:
    items = [
        classify_evidence(_event(event_id="evt-0002")),
        classify_evidence(_event(event_id="evt-0001"), ticket_id="PLF-100"),
    ]
    first = project_evidence_batch(
        items,
        source_identity="uritime/urtlog",
        scope="ticket:PLF-100",
        observed_revision=_REV,
        qualification_state="source_tested",
        observed_at=_OBSERVED_AT,
    )
    second = project_evidence_batch(
        list(reversed(items)),
        source_identity="uritime/urtlog",
        scope="ticket:PLF-100",
        observed_revision=_REV,
        qualification_state="source_tested",
        observed_at=_OBSERVED_AT,
    )
    assert first == second
    assert first["schema"] == BRIDGE_SCHEMA
    assert first["target_schema"] == URIBUS_EVIDENCE_VIEW_SCHEMA
    assert first["authority"] == AUTHORITY
    assert first["grants_execution_authority"] is False
    assert first["execution_allowed"] is False
    assert first["auto_import"] is False
    assert first["acceptance_granted"] is False
    assert first["production_gate"] == "HOLD"
    assert first["record_count"] == 2
    assert first["unattributed_count"] == 1
    assert first["unknown_state_count"] == 1
    assert [r["uri_namespace"] for r in first["records"]] == [
        "urtlog://event/evt-0001",
        "urtlog://event/evt-0002",
    ]
    assert _code(lambda: project_evidence_batch("bad", source_identity="s", scope="t")) == (  # type: ignore[arg-type]
        "items_not_sequence"
    )


def test_module_stays_read_only() -> None:
    source = (
        Path(__file__).resolve().parents[1] / "src" / "urtlog" / "evidence_metadata_bridge.py"
    ).read_text(encoding="utf-8")
    for forbidden in ("open(", "subprocess", "sqlite3", "requests.", "shutil."):
        assert forbidden not in source, forbidden
