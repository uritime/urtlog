"""Classify exact-subject PR delivery observations without taking external actions."""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any


DELIVERY_CATALOG = "proc://uribus/delivery/catalog"
DELIVERY_CLASSIFY = "proc://uribus/delivery/classify"
DELIVERY_TRIAGE = "proc://uribus/delivery/triage"
DELIVERY_HANDLERS = (DELIVERY_CATALOG, DELIVERY_CLASSIFY, DELIVERY_TRIAGE)

_MAX_BATCH = 25
_MAX_EXTENSION_FIELDS = 32
_MAX_EXTENSION_BYTES = 4096
_CATALOG_VERSION = "uritime.uribus.delivery-catalog/v1"
_REPOSITORY = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}")
_SHA = re.compile(r"[a-f0-9]{40}")
_EVIDENCE_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9:/._#-]{0,255}")


@dataclass(frozen=True)
class Finding:
    phase: str
    state: str
    reason_code: str
    owner: str
    next_action: str


# The catalog and the classifier share this vocabulary. A None entry is a
# positive observation used as a prerequisite rather than a finding.
_RULES: dict[str, dict[str, Finding | None]] = {
    "github": {
        "open": None,
        "draft": Finding("intake", "waiting", "pr_draft", "author", "mark_ready_for_review"),
        "conflicting": Finding("execution", "blocked", "pr_conflict", "coding-agent", "repair_branch"),
        "closed": Finding("terminal", "closed", "closed_unmerged", "github", "record_terminal"),
        "merged_by_validator": Finding("terminal", "merged", "autonomous_validator_merge", "validator", "record_terminal"),
        "merged_by_owner": Finding("terminal", "merged", "manual_owner_override", "owner", "record_terminal"),
        "merged_unverified": Finding("terminal", "unknown", "merge_actor_unverified", "validator", "verify_merge_actor"),
    },
    "planfile_queue": {
        "available": None,
        "index_stale": Finding("intake", "blocked", "ticket_index_stale", "planfile", "reconcile_queue_index"),
        "unavailable": Finding("intake", "blocked", "queue_unavailable", "planfile", "restore_queue_access"),
        "store_lock_timeout": Finding("intake", "waiting", "ticket_store_lock_timeout", "planfile", "observe_after_backoff"),
    },
    "planfile": {
        "not_registered": Finding("intake", "blocked", "repair_not_registered", "heyasa", "check_intake_eligibility"),
        "waiting_dependency": Finding("execution", "blocked", "repair_waiting_dependency", "coding-agent", "reconcile_dependency"),
        "ready": Finding("execution", "waiting", "repair_ready", "coding-agent", "wait_for_claim"),
        "claimed": Finding("execution", "waiting", "repair_claimed", "coding-agent", "wait_for_execution_start"),
        "running": Finding("execution", "running", "repair_running", "coding-agent", "wait_for_execution_result"),
        "pending": Finding("execution", "waiting", "repair_pending", "coding-agent", "wait_for_claim"),
        "failed": Finding("execution", "blocked", "repair_failed", "coding-agent", "diagnose_execution_failure"),
        "canceled": Finding("execution", "blocked", "repair_canceled", "coding-agent", "reconcile_canceled_repair"),
        "blocked": Finding("execution", "blocked", "repair_blocked", "coding-agent", "diagnose_blocked_repair"),
        "waiting_input": Finding("execution", "waiting", "repair_waiting_input", "owner", "provide_input"),
        "done": None,
        "finished": None,
        "skipped": None,
    },
    "willman": {
        "available": None,
        "writer_busy": Finding("execution", "waiting", "writer_lease_held", "willman", "reconcile_writer_lease"),
        "capacity_deferred": Finding("execution", "waiting", "execution_capacity_deferred", "willman", "wait_for_execution_capacity"),
    },
    "onedev": {
        "profile_not_admitted": Finding("verification", "blocked", "verification_profile_not_admitted", "onedev", "reconcile_verification_profile"),
        "queued": Finding("verification", "waiting", "onedev_queued", "onedev", "wait_for_verifier"),
        "running": Finding("verification", "running", "onedev_running", "onedev", "wait_for_verification_result"),
        "dependency_pin_mismatch": Finding("verification", "blocked", "dependency_pin_mismatch", "onedev", "align_verifier_inputs"),
        "failed": Finding("verification", "blocked", "onedev_failed", "coding-agent", "diagnose_required_check"),
        "passed": None,
    },
    "checks": {
        "missing": Finding("verification", "blocked", "required_checks_missing", "validator", "reconcile_required_checks"),
        "pending": Finding("verification", "waiting", "required_checks_pending", "github", "wait_for_required_checks"),
        "runner_unavailable": Finding("verification", "blocked", "check_runner_unavailable", "github", "restore_check_runner"),
        "billing_blocked": Finding("verification", "blocked", "check_billing_blocked", "owner", "restore_ci_billing"),
        "governance_failed": Finding("verification", "blocked", "governance_check_failed", "coding-agent", "diagnose_governance_check"),
        "failed": Finding("verification", "blocked", "required_checks_failed", "coding-agent", "diagnose_required_check"),
        "passed": None,
    },
    "publication_policy": {
        "admitted": None,
        "profile_not_admitted": Finding("publication", "blocked", "publication_profile_not_admitted", "validator", "reconcile_publication_profile"),
        "scheduled_scan_disabled": Finding("publication", "blocked", "scheduled_scan_disabled", "validator", "resolve_publication_route"),
    },
    "validator": {
        "review_required": Finding("review", "waiting", "independent_review_required", "validator", "request_independent_review"),
        "changes_requested": Finding("review", "blocked", "review_changes_requested", "coding-agent", "address_review"),
        "approved": None,
        "publishing": Finding("publication", "running", "publication_in_progress", "validator", "wait_for_merge_readback"),
        "publication_blocked": Finding("publication", "blocked", "publication_blocked", "validator", "diagnose_publication_blocker"),
    },
}
_STATE_ALIASES: dict[str, dict[str, str]] = {
    "planfile": {
        "in_progress": "running",
        "in-progress": "running",
        "active": "running",
        "working": "running",
        "assigned": "claimed",
        "queued": "ready",
        "complete": "done",
        "completed": "done",
        "success": "done",
        "succeeded": "done",
        "cancelled": "canceled",
        "error": "failed",
        "waiting-for-input": "waiting_input",
        "waiting_for_input": "waiting_input",
        "waiting-for-dependency": "waiting_dependency",
        "waiting_for_dependency": "waiting_dependency",
    },
    "onedev": {"in-progress": "running", "in_progress": "running", "pending": "queued"},
    "checks": {"in-progress": "pending", "in_progress": "pending", "error": "failed"},
    "github": {"merged": "merged_unverified"},
}

_TERMINAL_GITHUB = frozenset({"closed", "merged_by_validator", "merged_by_owner", "merged_unverified"})
_MERGE_PROVENANCE = {
    "merged_by_validator": "autonomous-validator-proof",
    "merged_by_owner": "manual-owner-override",
}
_READINESS = Finding("publication", "ready", "publication_evidence_ready", "validator", "reconcile_publication")
_INCOMPLETE = Finding("observation", "unknown", "delivery_evidence_incomplete", "observer", "refresh_observations")
_UNKNOWN_STATE = Finding("observation", "unknown", "delivery_state_unrecognized", "observer", "register_state_alias")
_STATE_ORDER = {"blocked": 0, "running": 1, "waiting": 2, "unknown": 3}


def _object(value: Any, required: set[str], optional: set[str], name: str) -> dict[str, Any]:
    if not isinstance(value, dict) or not required <= value.keys() or value.keys() - required - optional:
        raise ValueError(f"invalid {name} fields")
    return value


def _subject(value: Any) -> dict[str, Any]:
    value = _object(value, {"repository", "pull_request", "head_sha", "base_sha"}, set(), "subject")
    repository, number = value["repository"], value["pull_request"]
    if not isinstance(repository, str) or not _REPOSITORY.fullmatch(repository):
        raise ValueError("repository must be owner/name")
    if type(number) is not int or not 1 <= number <= 2**31 - 1:
        raise ValueError("pull_request must be a positive GitHub PR number")
    for key in ("head_sha", "base_sha"):
        if not isinstance(value[key], str) or not _SHA.fullmatch(value[key]):
            raise ValueError(f"{key} must be a full lowercase Git SHA")
    return {**value, "repository": repository.lower()}


def _observation(source: str, raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not {"subject", "state", "observed_at"} <= raw.keys():
        raise ValueError("invalid observation fields")
    extras = {key: value for key, value in raw.items()
              if key not in {"subject", "state", "observed_at", "evidence_ref"}}
    if len(extras) > _MAX_EXTENSION_FIELDS:
        raise ValueError("observation has too many extension fields")
    encoded_extras = json.dumps(extras, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                                default=str).encode("utf-8")
    if len(encoded_extras) > _MAX_EXTENSION_BYTES:
        raise ValueError("observation extension fields exceed the byte budget")
    state, observed_at = raw["state"], raw["observed_at"]
    if (not isinstance(state, str) or not 1 <= len(state.strip()) <= 120
            or any(character < " " or character == "\x7f" for character in state)):
        raise ValueError("observation state must be a bounded printable string")
    folded = state.strip().casefold()
    alias = _STATE_ALIASES.get(source, {}).get(folded)
    if alias is not None:
        folded = alias
    rules = _RULES[source]
    known = folded in rules
    state = folded if known else state.strip()
    if not isinstance(observed_at, str) or not 20 <= len(observed_at) <= 35 or not observed_at.endswith("Z"):
        raise ValueError("observed_at must be a UTC timestamp ending in Z")
    datetime.fromisoformat(observed_at)
    observation: dict[str, Any] = {
        "subject": _subject(raw["subject"]),
        "state": state,
        "observed_at": observed_at,
        "state_unknown": not known,
        "extensions": {"keys": sorted(extras), "sha256": hashlib.sha256(encoded_extras).hexdigest()},
    }
    if "evidence_ref" in raw:
        reference = raw["evidence_ref"]
        if not isinstance(reference, str) or not _EVIDENCE_REF.fullmatch(reference):
            raise ValueError("evidence_ref must be a bounded reference")
        observation["evidence_ref"] = reference
    return observation


def classify_delivery(arguments: dict[str, Any]) -> dict[str, Any]:
    """Use current observations and report independently owned blockers together."""
    arguments = _object(arguments, {"subject", "observations"}, set(), "classify request")
    subject = _subject(arguments["subject"])
    supplied = _object(arguments["observations"], set(), set(_RULES), "observations")
    current: dict[str, dict[str, Any]] = {}
    stale: list[dict[str, Any]] = []
    for source in _RULES:
        if source not in supplied:
            continue
        observation = _observation(source, supplied[source])
        binding = observation["subject"]
        if (binding["repository"], binding["pull_request"]) != (subject["repository"], subject["pull_request"]):
            raise ValueError("observation must refer to the requested repository and PR")
        mismatches = [key for key in ("head_sha", "base_sha") if binding[key] != subject[key]]
        if mismatches:
            stale.append({"source": source, "reason_code": "subject_revision_changed", "mismatches": mismatches, **observation})
        else:
            current[source] = observation

    github_state = current.get("github", {}).get("state")
    findings: list[tuple[str, Finding]] = []
    if github_state in _TERMINAL_GITHUB:
        terminal = _RULES["github"][github_state]
        assert terminal is not None
        findings.append(("github", terminal))
    else:
        repair_state = current.get("planfile", {}).get("state")
        all_checks_passed = current.get("checks", {}).get("state") == "passed"
        needs_queue = repair_state in {"not_registered", "ready", "canceled"} or (
            repair_state is None and not all_checks_passed
        )
        for source, observation in current.items():
            if source == "planfile_queue" and not needs_queue:
                continue
            if observation.get("state_unknown"):
                findings.append((source, _UNKNOWN_STATE))
                continue
            finding = _RULES[source][observation["state"]]
            if finding is not None:
                findings.append((source, finding))
        # A draft or conflict must be dealt with before publishing. Otherwise
        # expose each blocker before reporting running and waiting stages; an
        # unrecognized producer state is quarantined after known blockers.
        findings.sort(key=lambda item: (-1 if item[0] == "github" else _STATE_ORDER.get(item[1].state, 3)))
        if github_state is None:
            findings.insert(0, ("classification", _INCOMPLETE))
        elif not findings:
            approved = current.get("validator", {}).get("state") == "approved"
            admitted = current.get("publication_policy", {}).get("state") == "admitted"
            finding = _READINESS if all_checks_passed and approved and admitted and not stale else _INCOMPLETE
            findings.append(("classification", finding))

    result = [{"source": source, **asdict(finding)} for source, finding in findings]
    return {
        "schema": "uritime.uribus.delivery-classification/v1",
        "subject": subject,
        "primary": result[0],
        "findings": result,
        "observations": current,
        "stale_observations": stale,
        "publication_mode": _MERGE_PROVENANCE.get(github_state),
        "catalog_version": _CATALOG_VERSION,
        "catalog_digest": _catalog_digest(),
        "execution_authorized": False,
    }


def _catalog_digest() -> str:
    payload = {
        "version": _CATALOG_VERSION,
        "sources": {
            source: {state: asdict(finding) if finding else None for state, finding in rules.items()}
            for source, rules in _RULES.items()
        },
        "merge_provenance": dict(_MERGE_PROVENANCE),
        "unknown_state": asdict(_UNKNOWN_STATE),
        "state_aliases": {source: dict(aliases) for source, aliases in sorted(_STATE_ALIASES.items())},
        "max_extension_fields": _MAX_EXTENSION_FIELDS,
        "max_extension_bytes": _MAX_EXTENSION_BYTES,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _catalog(arguments: dict[str, Any]) -> dict[str, Any]:
    _object(arguments, set(), set(), "catalog request")
    return {
        "schema": "uritime.uribus.delivery-catalog/v1",
        "version": _CATALOG_VERSION,
        "digest": _catalog_digest(),
        "procedures": list(DELIVERY_HANDLERS),
        "subject_fields": ["repository", "pull_request", "head_sha", "base_sha"],
        "observation_fields": ["subject", "state", "observed_at"],
        "optional_observation_fields": ["evidence_ref"],
        "extension_fields": {"max_fields": _MAX_EXTENSION_FIELDS, "max_bytes": _MAX_EXTENSION_BYTES,
                             "unknown_state": asdict(_UNKNOWN_STATE)},
        "state_aliases": {source: dict(aliases) for source, aliases in sorted(_STATE_ALIASES.items())},
        "sources": {
            source: {state: asdict(finding) if finding else None for state, finding in rules.items()}
            for source, rules in _RULES.items()
        },
        "classification_findings": [asdict(_READINESS), asdict(_INCOMPLETE)],
        "merge_provenance": dict(_MERGE_PROVENANCE),
        "minimum_poll_bucket_seconds": 60,
        "max_batch_size": _MAX_BATCH,
        "execution_authorized": False,
    }


def _triage(arguments: dict[str, Any]) -> dict[str, Any]:
    arguments = _object(arguments, {"items"}, set(), "triage request")
    items = arguments["items"]
    if not isinstance(items, list) or not 1 <= len(items) <= _MAX_BATCH:
        raise ValueError(f"items must contain between 1 and {_MAX_BATCH} classify requests")
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    subjects: set[tuple[str, int]] = set()
    results = []
    for item in items:
        result = classify_delivery(item)
        subject, primary = result["subject"], result["primary"]
        identity = (subject["repository"], subject["pull_request"])
        if identity in subjects:
            raise ValueError("triage requires exactly one current subject per repository and PR")
        subjects.add(identity)
        results.append(result)
        groups[(primary["owner"], primary["reason_code"])].append(subject)
    return {
        "schema": "uritime.uribus.delivery-triage/v1",
        "items": results,
        "groups": [
            {"owner": owner, "reason_code": reason_code, "count": len(subjects), "subjects": subjects}
            for (owner, reason_code), subjects in sorted(groups.items())
        ],
        "execution_authorized": False,
    }


def register_delivery_handlers(facade: Any) -> None:
    for uri, handler in zip(DELIVERY_HANDLERS, (_catalog, classify_delivery, _triage), strict=True):
        facade.uribus.register_handler(
            uri,
            lambda args, _envelope, run=handler: run(dict(args)),
            allowed_roles=("ops", "admin", "system", "assistant"),
            sensitivity="internal",
            store_result_in_vault=False,
        )
