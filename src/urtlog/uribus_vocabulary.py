"""Versioned vocabulary catalog and classifier for cross-project names and statuses.

Producers and consumers in the fleet spell the same states differently: a control
cycle reports ``controller_cycle_time_budget_exhausted`` where an analytics sink
once accepted only ``autonomy_cycle_failed``; a provider is ``zai`` in one place
and ``z-ai`` in another; Planfile says ``in_progress`` where a worker says
``running``. This module exposes one closed, versioned vocabulary on UriBus so a
caller can classify a raw value before acting on it.

The classifier never raises for an unknown value. It returns ``unknown`` with
``quarantine: true`` and leaves the decision to the owning controller. Nothing
here grants execution authority; the result is evidence only.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any


VOCABULARY_CATALOG = "proc://uribus/vocabulary/catalog"
VOCABULARY_CLASSIFY = "proc://uribus/vocabulary/classify"
VOCABULARY_HANDLERS = (VOCABULARY_CATALOG, VOCABULARY_CLASSIFY)
VOCABULARY_VERSION = "uritime.uribus.vocabulary/v1"
_MAX_BATCH = 100
_MAX_VALUE = 200
_MAX_SOURCE = 120
_DOMAIN = re.compile(r"[a-z][a-z0-9_]{0,63}")


# Canonical values are the names recorded by receipts, tickets and controllers.
# Aliases are the observed spellings of other producers; they map into the same
# canonical value and never create a second vocabulary.
_DOMAINS: dict[str, dict[str, Any]] = {
    "execution_state": {
        "canonical": ["blocked", "canceled", "claimed", "failed", "open", "ready", "running", "succeeded", "unknown"],
        "aliases": {
            "active": "running",
            "assigned": "claimed",
            "cancelled": "canceled",
            "complete": "succeeded",
            "completed": "succeeded",
            "done": "succeeded",
            "error": "failed",
            "errored": "failed",
            "in-progress": "running",
            "in_progress": "running",
            "inprogress": "running",
            "passed": "succeeded",
            "pending": "ready",
            "queued": "ready",
            "waiting": "blocked",
            "waiting_dependency": "blocked",
            "waiting_input": "blocked",
        },
    },
    "provider": {
        "canonical": ["agy", "agy-cli", "claude", "claude-cli", "codex", "codex-cli", "cursor", "cursor-cli",
                      "minis", "ollama", "openrouter", "unknown", "zai"],
        "aliases": {
            "antigravity": "agy",
            "antigravity-cli": "agy",
            "agy_cli": "agy-cli",
            "claude_cli": "claude-cli",
            "claude-code": "claude",
            "codex_cli": "codex-cli",
            "cursor_cli": "cursor-cli",
            "z-ai": "zai",
            "z.ai": "zai",
            "z_ai": "zai",
        },
    },
    "provider_status": {
        "canonical": ["answered", "busy", "cancelled", "completed", "delivered", "failed", "no_answer", "queued",
                      "ringing", "submitted", "unknown"],
        "aliases": {
            "accepted": "submitted",
            "canceled": "cancelled",
            "in-progress": "answered",
            "no-answer": "no_answer",
            "provider-failure": "failed",
            "remote-hangup": "completed",
            "sending": "submitted",
            "sent": "submitted",
            "timeout": "unknown",
            "undelivered": "failed",
        },
    },
    "harness": {
        "canonical": ["agy", "claude", "cline", "codex", "cursor", "opencode", "subllm", "unknown"],
        "aliases": {
            "antigravity": "agy",
            "agy-coding-agent": "agy",
            "claude-code": "claude",
            "subllm-aider": "subllm",
            "subllm_aider": "subllm",
        },
    },
    "process": {
        "canonical": ["analytics", "bridge", "coding-agent", "control", "dockuri", "heyasa", "onedev", "planfile",
                      "subllm", "unknown", "urtlog", "validator", "willman"],
        "aliases": {
            "coding_agent": "coding-agent",
            "hr-bridge": "bridge",
            "hr-control": "control",
            "one-dev": "onedev",
            "subactor-platform-analytics": "analytics",
            "urtime-urtlog": "urtlog",
        },
    },
    "sodl_failure_class": {
        "canonical": ["cycle_budget_exhausted", "cycle_error", "dependency_or_internal_error", "planfile_http_error",
                      "timeout_or_abort", "unknown"],
        "aliases": {
            "abort": "timeout_or_abort",
            "budget_exhausted": "cycle_budget_exhausted",
            "dependency_error": "dependency_or_internal_error",
            "internal_error": "dependency_or_internal_error",
            "planfile_http": "planfile_http_error",
            "time_budget": "cycle_budget_exhausted",
            "time_budget_exhausted": "cycle_budget_exhausted",
            "timeout": "timeout_or_abort",
        },
    },
    "sodl_reason_code": {
        "canonical": ["autonomy_cycle_failed", "controller_cycle_budget_exhausted",
                      "controller_cycle_time_budget_exhausted", "unknown"],
        "aliases": {
            "cycle_budget_exhausted": "controller_cycle_budget_exhausted",
            "cycle_time_budget_exhausted": "controller_cycle_time_budget_exhausted",
            "controller_cycle_timeout": "controller_cycle_time_budget_exhausted",
            "time_budget_exhausted": "controller_cycle_time_budget_exhausted",
        },
    },
    "ticket_state": {
        "canonical": ["blocked", "canceled", "done", "in_progress", "open", "review", "unknown"],
        "aliases": {
            "active": "in_progress",
            "cancelled": "canceled",
            "closed": "done",
            "complete": "done",
            "completed": "done",
            "in-progress": "in_progress",
            "in-review": "review",
            "inreview": "in_progress",
            "new": "open",
            "ready": "open",
            "resolved": "done",
            "todo": "open",
            "waiting": "blocked",
            "working": "in_progress",
        },
    },
}

_INDEX: dict[str, tuple[frozenset[str], dict[str, str], dict[str, str]]] = {}


def _index(domain: str) -> tuple[frozenset[str], dict[str, str], dict[str, str]]:
    cached = _INDEX.get(domain)
    if cached is not None:
        return cached
    rules = _DOMAINS[domain]
    exact = frozenset(rules["canonical"])
    folded = {value.casefold(): value for value in rules["canonical"]}
    aliases = {alias.casefold(): canonical for alias, canonical in rules["aliases"].items()}
    cached = (exact, folded, aliases)
    _INDEX[domain] = cached
    return cached


def catalog_digest() -> str:
    """Bind every consumer to one exact catalog generation."""
    payload = json.dumps({"version": VOCABULARY_VERSION, "domains": _DOMAINS},
                         sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _object(value: Any, required: set[str], optional: set[str], name: str) -> dict[str, Any]:
    if not isinstance(value, dict) or not required <= value.keys() or value.keys() - required - optional:
        raise ValueError(f"invalid {name} fields")
    return value


def _clean(value: Any, name: str, limit: int) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    cleaned = value.strip()
    if not cleaned or len(cleaned) > limit or any(character < " " or character == "\x7f" for character in cleaned):
        raise ValueError(f"{name} must be a bounded printable string")
    return cleaned


def _classify(domain: str, value: str) -> tuple[str, str]:
    exact, folded, aliases = _index(domain)
    if value in exact:
        return value, "exact"
    folded_value = value.casefold()
    if folded_value in folded:
        return folded[folded_value], "casefold"
    if folded_value in aliases:
        return aliases[folded_value], "alias"
    return "unknown", "unknown"


def vocabulary_catalog(arguments: dict[str, Any]) -> dict[str, Any]:
    """Return the complete versioned vocabulary and its exact digest."""
    _object(arguments, set(), set(), "catalog request")
    return {
        "schema": "uritime.uribus.vocabulary-catalog/v1",
        "version": VOCABULARY_VERSION,
        "digest": catalog_digest(),
        "domains": {
            domain: {
                "canonical": list(rules["canonical"]),
                "aliases": dict(rules["aliases"]),
                "unknown": "unknown",
                "unknown_policy": "quarantine",
            }
            for domain, rules in _DOMAINS.items()
        },
        "max_batch_size": _MAX_BATCH,
        "execution_authorized": False,
    }


def classify_vocabulary(arguments: dict[str, Any]) -> dict[str, Any]:
    """Classify one or many raw values; unknown values are quarantined, never raised."""
    arguments = _object(arguments, {"items"}, set(), "classify request")
    items = arguments["items"]
    if not isinstance(items, list) or not 1 <= len(items) <= _MAX_BATCH:
        raise ValueError(f"items must contain between 1 and {_MAX_BATCH} classifications")
    results: list[dict[str, Any]] = []
    quarantined: list[dict[str, Any]] = []
    for item in items:
        item = _object(item, {"domain", "value"}, {"source"}, "classification")
        domain = item["domain"]
        if not isinstance(domain, str) or not _DOMAIN.fullmatch(domain) or domain not in _DOMAINS:
            raise ValueError("unknown vocabulary domain")
        value = _clean(item["value"], "value", _MAX_VALUE)
        source = _clean(item["source"], "source", _MAX_SOURCE) if "source" in item else None
        canonical, matched_by = _classify(domain, value)
        result = {
            "domain": domain,
            "value": value,
            "canonical": canonical,
            "matched_by": matched_by,
            "quarantine": canonical == "unknown",
        }
        if source is not None:
            result["source"] = source
        results.append(result)
        if result["quarantine"]:
            quarantined.append({key: result[key] for key in ("domain", "value", "source") if key in result})
    return {
        "schema": "uritime.uribus.vocabulary-classification/v1",
        "catalog_version": VOCABULARY_VERSION,
        "catalog_digest": catalog_digest(),
        "results": results,
        "quarantined": quarantined,
        "unknown_count": len(quarantined),
        "execution_authorized": False,
    }


def register_vocabulary_handlers(facade: Any) -> None:
    for uri, handler in zip(VOCABULARY_HANDLERS, (vocabulary_catalog, classify_vocabulary), strict=True):
        facade.uribus.register_handler(
            uri,
            lambda args, _envelope, run=handler: run(dict(args)),
            allowed_roles=("assistant", "ops", "admin", "system"),
            sensitivity="internal",
            store_result_in_vault=False,
        )
