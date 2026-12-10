"""Contract tests for the ticket-evidence projection (ticket-183 / REF-087-11)."""

from __future__ import annotations

from pathlib import Path

import pytest

from urtlog.ticket_evidence import (
    SCHEMA,
    TicketEvidenceError,
    classify_evidence,
    evidence_reference,
    summarise_evidence,
)


def _event(**overrides):
    base = {
        "event_id": "evt-0001",
        "task_id": "PLF-087",
        "status": "succeeded",
        "at_us": 1_700_000_000_000_000,
        "uri_raw": "proc://twinpilot/agent/run",
    }
    base.update(overrides)
    return base


def _code(action) -> str:
    with pytest.raises(TicketEvidenceError) as captured:
        action()
    return captured.value.code


def test_success_with_ticket_counts_as_success() -> None:
    row = classify_evidence(_event(), ticket_id="PLF-087", candidate_key="runtime-core")

    assert row["schema"] == SCHEMA
    assert row["evidence_ref"] == "urtlog://event/evt-0001"
    assert row["terminal"] is True
    assert row["attributed"] is True
    assert row["counts_as_success"] is True
    assert row["reason"] == "success_with_ticket"


def test_success_without_ticket_is_never_counted() -> None:
    row = classify_evidence(_event())

    assert row["attributed"] is False
    assert row["counts_as_success"] is False
    assert row["reason"] == "success_without_ticket"


def test_terminal_failure_is_not_success() -> None:
    row = classify_evidence(_event(status="failed"), ticket_id="PLF-087")

    assert row["terminal"] is True
    assert row["counts_as_success"] is False
    assert row["reason"] == "terminal_not_success"


def test_non_terminal_status_is_reported_as_running() -> None:
    row = classify_evidence(_event(status="running"), ticket_id="PLF-087")

    assert row["terminal"] is False
    assert row["counts_as_success"] is False
    assert row["reason"] == "not_terminal"


def test_caller_can_supply_urtlogs_own_status_vocabulary() -> None:
    row = classify_evidence(
        _event(status="green"),
        ticket_id="PLF-087",
        success_statuses={"green"},
        terminal_statuses={"green", "red"},
    )

    assert row["counts_as_success"] is True


def test_binding_rejects_incomplete_or_foreign_identities() -> None:
    assert _code(lambda: evidence_reference([])) == "evidence_not_mapping"
    assert _code(lambda: evidence_reference({"task_id": "t", "status": "succeeded"})) == (
        "evidence_event_id_invalid"
    )
    assert _code(lambda: evidence_reference({"event_id": "e", "status": "succeeded"})) == (
        "evidence_task_id_invalid"
    )
    assert _code(lambda: evidence_reference({"event_id": "e", "task_id": "t"})) == (
        "evidence_status_invalid"
    )
    assert _code(lambda: evidence_reference(_event(at_us="now"))) == "evidence_timestamp_invalid"
    assert _code(lambda: classify_evidence(_event(), ticket_id="x")) == (
        "evidence_ticket_id_invalid"
    )
    assert _code(lambda: classify_evidence(_event(), candidate_key="Runtime_Core")) == (
        "evidence_candidate_key_invalid"
    )


def test_summary_hides_no_unattributed_success() -> None:
    rows = [
        classify_evidence(_event(event_id="e1"), ticket_id="PLF-087"),
        classify_evidence(_event(event_id="e2")),
        classify_evidence(_event(event_id="e3", status="failed"), ticket_id="PLF-087"),
        classify_evidence(_event(event_id="e4", status="running")),
    ]

    summary = summarise_evidence(rows)

    assert summary["schema"] == SCHEMA + ".summary"
    assert summary["evidence"] == 4
    assert summary["terminal"] == 3
    assert summary["attributed"] == 2
    assert summary["counted_as_success"] == 1
    assert summary["unattributed_success"] == ["e2"]
    assert summary["by_ticket"] == {"PLF-087": {"evidence": 2, "terminal": 2, "success": 1}}


def test_summary_rejects_foreign_classifications() -> None:
    assert _code(lambda: summarise_evidence([{"schema": "other"}])) == (
        "evidence_classification_invalid"
    )


def test_module_stays_read_only() -> None:
    source = (
        Path(__file__).resolve().parents[1] / "src" / "urtlog" / "ticket_evidence.py"
    ).read_text(encoding="utf-8")

    for forbidden in ("open(", "subprocess", "sqlite3", "requests.", "shutil."):
        assert forbidden not in source, forbidden

