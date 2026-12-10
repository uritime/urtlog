"""Bind execution evidence to the ticket that produced it.

UrtLog already stores the execution facts: events carry an ``event_id``, a
``task_id`` and a ``status`` (see ``src/urtlog/facts.py``), and approvals are
recorded as receipts (``src/urtlog/approval_receipts.py``). Neither record knows
*which* Planfile ticket the work belonged to, so a successful run can be mistaken
for a delivered ticket.

This module is a read-only projection. It classifies an existing evidence record
against an optional ticket reference and states whether that evidence may count
as success. It stores nothing, rewrites no existing record, and never treats
unbound evidence as success.

The status vocabulary is supplied by the caller with documented defaults, because
UrtLog owns its statuses; this module only decides attribution.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

SCHEMA = "urtlog.ticket-evidence/v1"

#: Statuses that mean "the work reported success" in UrtLog's own vocabulary.
SUCCESS_STATUSES = frozenset({"succeeded", "completed", "passed"})

#: Statuses that mean "the run is over, whatever the outcome".
TERMINAL_STATUSES = frozenset(SUCCESS_STATUSES | {"failed", "error", "canceled", "cancelled", "timedout"})

_TICKET = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$")
_CANDIDATE = re.compile(r"^[a-z][a-z0-9-]{1,63}$")


class TicketEvidenceError(ValueError):
    """Closed projection violation; ``code`` is stable for callers and tests."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def _fail(code: str, detail: str = "") -> Any:
    raise TicketEvidenceError(code, detail)


def _text(event: Mapping[str, Any], field: str, code: str) -> str:
    value = event.get(field)
    if not isinstance(value, str) or not value.strip():
        _fail(code, field)
    return value.strip()


def evidence_reference(event: object) -> dict[str, Any]:
    """Return the minimal identity of one stored evidence record."""

    if not isinstance(event, Mapping):
        _fail("evidence_not_mapping")
    reference: dict[str, Any] = {
        "event_id": _text(event, "event_id", "evidence_event_id_invalid"),
        "task_id": _text(event, "task_id", "evidence_task_id_invalid"),
        "status": _text(event, "status", "evidence_status_invalid"),
    }
    at_us = event.get("at_us")
    if at_us is not None:
        if not isinstance(at_us, int) or isinstance(at_us, bool):
            _fail("evidence_timestamp_invalid", str(at_us))
        reference["at_us"] = at_us
    return reference


def classify_evidence(
    event: object,
    *,
    ticket_id: str | None = None,
    candidate_key: str | None = None,
    success_statuses: Iterable[str] = SUCCESS_STATUSES,
    terminal_statuses: Iterable[str] = TERMINAL_STATUSES,
) -> dict[str, Any]:
    """State whether one evidence record is attributed and counts as success.

    ``counts_as_success`` requires both a success status and an attributed
    ticket. An unbound success is reported as ``success_without_ticket`` and
    never counted: evidence without a ticket is not proof of delivered work.
    """

    reference = evidence_reference(event)
    if ticket_id is not None and (not isinstance(ticket_id, str) or not _TICKET.match(ticket_id)):
        _fail("evidence_ticket_id_invalid", str(ticket_id))
    if candidate_key is not None and (
        not isinstance(candidate_key, str) or not _CANDIDATE.match(candidate_key)
    ):
        _fail("evidence_candidate_key_invalid", str(candidate_key))

    success = frozenset(success_statuses)
    terminal = frozenset(terminal_statuses)
    status = reference["status"]
    attributed = ticket_id is not None
    is_success = status in success
    is_terminal = status in terminal

    if is_success and attributed:
        reason = "success_with_ticket"
    elif is_success:
        reason = "success_without_ticket"
    elif is_terminal:
        reason = "terminal_not_success"
    else:
        reason = "not_terminal"

    return {
        "schema": SCHEMA,
        "evidence_ref": "urtlog://event/" + reference["event_id"],
        **reference,
        "ticket_id": ticket_id,
        "candidate_key": candidate_key,
        "terminal": is_terminal,
        "attributed": attributed,
        "counts_as_success": is_success and attributed,
        "reason": reason,
    }


def summarise_evidence(items: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Aggregate classified evidence without hiding unattributed successes."""

    rows = list(items)
    by_ticket: dict[str, dict[str, int]] = {}
    unattributed_success: list[str] = []
    counted = 0
    for row in rows:
        if not isinstance(row, Mapping) or row.get("schema") != SCHEMA:
            _fail("evidence_classification_invalid")
        ticket = row.get("ticket_id")
        if row.get("counts_as_success"):
            counted += 1
        if row.get("reason") == "success_without_ticket":
            unattributed_success.append(str(row.get("event_id")))
        if isinstance(ticket, str):
            bucket = by_ticket.setdefault(ticket, {"evidence": 0, "terminal": 0, "success": 0})
            bucket["evidence"] += 1
            bucket["terminal"] += 1 if row.get("terminal") else 0
            bucket["success"] += 1 if row.get("counts_as_success") else 0
    return {
        "schema": SCHEMA + ".summary",
        "evidence": len(rows),
        "terminal": sum(1 for row in rows if row.get("terminal")),
        "attributed": sum(1 for row in rows if row.get("attributed")),
        "counted_as_success": counted,
        "unattributed_success": sorted(unattributed_success),
        "by_ticket": {key: by_ticket[key] for key in sorted(by_ticket)},
    }

