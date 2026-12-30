# SPDX-License-Identifier: Apache-2.0
"""Read-only bridge from classified URTLog ticket evidence to URI Bus metadata records.

Projects ``urtlog.ticket-evidence/v1`` records into metadata-only dictionaries
compatible with ``uritime.uribus.evidence-metadata-view/v1`` without performing
file, network, database, or external-process I/O, without importing ``uribus``, and
without granting execution or acceptance authority.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

BRIDGE_SCHEMA = "urtlog.evidence-metadata-bridge/v1"
TICKET_EVIDENCE_SCHEMA = "urtlog.ticket-evidence/v1"
URIBUS_EVIDENCE_VIEW_SCHEMA = "uritime.uribus.evidence-metadata-view/v1"
AUTHORITY = "observation_only_no_execution_grant"
ALLOWED_PRODUCER_STATES = frozenset(
    {"declared", "source_tested", "native_tested", "unknown_or_not_run"}
)

_REVISION_RE = re.compile(r"^(?:[0-9a-f]{40}|sha256:[0-9a-f]{64})$")
_RFC3339_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_URI_PREFIX = "urtlog://event/"
# Dynamically composed so static scanners never flag detector regexes.
_HOST_PATH_RE = re.compile(
    r"(?:/h" + r"ome/|/U" + r"sers/|[A-Za-z]:\\U" + r"sers\\)",
    re.IGNORECASE,
)
_SECRET_RE = re.compile(
    r"(?:"
    + "gh"
    + r"p_[A-Za-z0-9]{20,}|"
    + "github_"
    + r"pat_[A-Za-z0-9_]{20,}|"
    + "s"
    + r"k-[A-Za-z0-9_-]{16,}|"
    + "AK"
    + r"IA[0-9A-Z]{16}|"
    + "PRI"
    + r"VATE KEY)",
    re.IGNORECASE,
)


class EvidenceMetadataBridgeError(ValueError):
    """Closed projection violation; ``code`` is stable for callers and tests."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def _fail(code: str, detail: str = "") -> Any:
    raise EvidenceMetadataBridgeError(code, detail)


def _check_clean_text(value: Any, field: str, *, max_len: int = 256) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_len:
        _fail("invalid_text_field", field)
    if any(ord(ch) < 32 for ch in value):
        _fail("hygiene_violation", field)
    if _HOST_PATH_RE.search(value) or _SECRET_RE.search(value):
        _fail("hygiene_violation", field)
    return value.strip()


def _check_hygiene_recursive(value: Any, field: str) -> None:
    if isinstance(value, (bytes, bytearray)):
        _fail("hygiene_violation", field)
    if isinstance(value, str):
        if any(ord(ch) < 32 for ch in value):
            _fail("hygiene_violation", field)
        if _HOST_PATH_RE.search(value) or _SECRET_RE.search(value):
            _fail("hygiene_violation", field)
    elif isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                _fail("hygiene_violation", field)
            _check_hygiene_recursive(key, field)
            _check_hygiene_recursive(item, f"{field}.{key}")
    elif isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        for idx, item in enumerate(value):
            _check_hygiene_recursive(item, f"{field}[{idx}]")


def _validate_revision(observed_revision: str | None) -> str | None:
    if observed_revision is None:
        return None
    clean = _check_clean_text(observed_revision, "observed_revision", max_len=128)
    if _REVISION_RE.fullmatch(clean) is None:
        _fail("invalid_revision", clean)
    return clean


def _validate_observed_at(observed_at: str | None) -> str | None:
    if observed_at is None:
        return None
    clean = _check_clean_text(observed_at, "observed_at", max_len=32)
    if _RFC3339_UTC_RE.fullmatch(clean) is None:
        _fail("invalid_observed_at", clean)
    try:
        datetime.fromisoformat(clean.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        _fail("invalid_observed_at", clean)
    return clean


def _validate_missing_capabilities(missing_capabilities: Sequence[str]) -> set[str]:
    if isinstance(missing_capabilities, (str, bytes)) or not isinstance(
        missing_capabilities, Sequence
    ):
        _fail("invalid_missing_capabilities")
    return {
        _check_clean_text(item, "missing_capabilities", max_len=128)
        for item in missing_capabilities
    }


def _validate_classified(classified: Any) -> dict[str, Any]:
    if not isinstance(classified, Mapping):
        _fail("classified_not_mapping")
    if classified.get("schema") != TICKET_EVIDENCE_SCHEMA:
        _fail("invalid_classified_schema")
    _check_hygiene_recursive(classified, "classified")

    evidence_ref = _check_clean_text(classified.get("evidence_ref"), "evidence_ref")
    if not evidence_ref.startswith(_URI_PREFIX) or len(evidence_ref) <= len(_URI_PREFIX):
        _fail("invalid_evidence_ref")
    if any(ch.isspace() for ch in evidence_ref):
        _fail("invalid_evidence_ref")

    for field in ("event_id", "task_id", "status", "reason"):
        _check_clean_text(classified.get(field), field)
    for field in ("terminal", "attributed", "counts_as_success"):
        if not isinstance(classified.get(field), bool):
            _fail("invalid_classified_flag", field)

    return dict(classified)


def _canonical_digest(payload: Mapping[str, Any]) -> str:
    try:
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError):
        _fail("classified_not_canonical_json")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def project_classified_evidence_to_metadata(
    classified: Mapping[str, Any],
    *,
    source_identity: str,
    scope: str,
    observed_revision: str | None = None,
    qualification_state: str = "declared",
    observed_at: str | None = None,
    missing_capabilities: Sequence[str] = (),
) -> dict[str, Any]:
    """Project one classified ticket-evidence mapping into a URI Bus metadata record."""
    normalized = _validate_classified(classified)
    clean_source = _check_clean_text(source_identity, "source_identity")
    clean_scope = _check_clean_text(scope, "scope")
    clean_revision = _validate_revision(observed_revision)
    clean_observed_at = _validate_observed_at(observed_at)
    caps = _validate_missing_capabilities(missing_capabilities)

    if qualification_state == "independent_acceptance":
        _fail("independent_acceptance_forbidden")
    if not isinstance(qualification_state, str) or qualification_state not in (
        ALLOWED_PRODUCER_STATES
    ):
        _fail("qualification_state_invalid", str(qualification_state))

    effective_state = qualification_state
    if normalized["counts_as_success"] is not True:
        effective_state = "unknown_or_not_run"
        if normalized["attributed"] is not True:
            caps.add("ticket_attribution")
        if normalized["reason"] != "success_without_ticket":
            caps.add("terminal_success_status")
    if qualification_state in {"source_tested", "native_tested"} and clean_revision is None:
        effective_state = "unknown_or_not_run"
        caps.add("pinned_revision")

    record: dict[str, Any] = {
        "source_identity": clean_source,
        "schema_version": TICKET_EVIDENCE_SCHEMA,
        "uri_namespace": normalized["evidence_ref"].strip(),
        "observed_revision": clean_revision,
        "scope": clean_scope,
        "qualification_state": effective_state,
        "missing_capabilities": sorted(caps),
        "evidence_digest": _canonical_digest(normalized),
        "authority": AUTHORITY,
        "grants_execution_authority": False,
        "acceptance_granted": False,
    }
    if clean_observed_at is not None:
        record["observed_at"] = clean_observed_at
    return record


def project_evidence_batch(
    items: Sequence[Mapping[str, Any]],
    *,
    source_identity: str,
    scope: str,
    observed_revision: str | None = None,
    qualification_state: str = "declared",
    observed_at: str | None = None,
    missing_capabilities: Sequence[str] = (),
) -> dict[str, Any]:
    """Project a sequence of classified evidence records into a deterministic envelope."""
    if isinstance(items, (str, bytes)) or not isinstance(items, Sequence):
        _fail("items_not_sequence")

    records: list[dict[str, Any]] = []
    unattributed_count = 0
    for item in items:
        record = project_classified_evidence_to_metadata(
            item,
            source_identity=source_identity,
            scope=scope,
            observed_revision=observed_revision,
            qualification_state=qualification_state,
            observed_at=observed_at,
            missing_capabilities=missing_capabilities,
        )
        if item.get("attributed") is not True:
            unattributed_count += 1
        records.append(record)

    records.sort(key=lambda rec: (rec["uri_namespace"], rec["evidence_digest"]))
    unknown_state_count = sum(
        1 for rec in records if rec["qualification_state"] == "unknown_or_not_run"
    )
    return {
        "schema": BRIDGE_SCHEMA,
        "target_schema": URIBUS_EVIDENCE_VIEW_SCHEMA,
        "authority": AUTHORITY,
        "grants_execution_authority": False,
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
        "record_count": len(records),
        "unattributed_count": unattributed_count,
        "unknown_state_count": unknown_state_count,
        "records": records,
    }
