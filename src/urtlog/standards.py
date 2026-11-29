"""Standards-grounded decisions (wellmanifest/*) recorded in URTLog.

Deterministic decisions come from the Wellmanifest standards runtime
(``wellman advise --json --llm off``). An item the cited standard leaves to
review may be offered to the local D1 decision model through the loopback
oqllm ``/v1/decide`` endpoint, as a choice among the options that standard
allows plus the usual abstentions. Every decision is recorded as an immutable
advisory audit LOG; nothing is executed and no authority is granted.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Any, Callable

from .decision import (ABSTENTION_OPTIONS, _post_loopback_json, _validate_loopback_origin, _validate_probabilities,
                       d1_model, oqllm_origin)
from .dsl import Custody, DataRef, OperationUri, UrtEventRecord, UrtTime
from .registry import RegistryEntry, UnifiedRegistry
from .store import UrtLogStore

SCHEMA = "uritime.urtlog.standards-decision/v1"
ADVICE_SCHEMA = "wellman.advice/v1"
REVIEW_OPTIONS = {
    "preserve_for_owner": "Keep the lease and data; the owner archives or classifies the listed entries "
                          "(wellmanifest/worktrees: preserve data the adopted classifier does not cover).",
    "archive_then_settle": "The owner archives the listed entries first; the terminal controller then settles "
                           "the merged lease (wellmanifest/new-project).",
}
# Effects of the operation each decision recommends, for registry admission.
DECISION_EFFECTS = {"settle": ("write",), "owner-review": ("read",), "owner-cancel-or-handoff": ("read",),
                    "keep": ("pure",), "fix": ("write",), "review": ("read",)}
_SLUG = re.compile(r"[^a-z0-9-]+")

Runner = Callable[..., subprocess.CompletedProcess]


def _slug(value: str) -> str:
    return _SLUG.sub("-", str(value).lower()).strip("-")[:60] or "unknown"


def decision_uri(standard: str, decision: str) -> str:
    """``proc://wellmanifest/<standard>/<decision>`` for one standards decision."""
    name = str(standard).split("/", 1)[-1] if "/" in str(standard) else str(standard)
    return f"proc://wellmanifest/{_slug(name)}/{_slug(decision)}"


def run_wellman_advise(repo: Path, *, wellman: str = "wellman", runner: Runner = subprocess.run,
                       timeout: float = 900.0) -> dict[str, Any]:
    """Deterministic advice from the installed Wellmanifest runtime; the model path stays off."""
    done = runner([wellman, "advise", "--root", str(repo), "--json", "--llm", "off"],
                  capture_output=True, text=True, timeout=timeout, check=False)
    if done.returncode != 0:
        raise RuntimeError(f"wellman_advise_failed:{done.returncode}")
    advice = json.loads(done.stdout)
    if not isinstance(advice, dict) or advice.get("schema") != ADVICE_SCHEMA or not isinstance(advice.get("actions"), list):
        raise ValueError("wellman_advice_schema_unsupported")
    return advice


def d1_review(action: dict[str, Any], *, origin: str | None = None, model: str | None = None,
              timeout: float = 120.0, post_json: Callable[..., dict[str, Any]] = _post_loopback_json) -> dict[str, Any]:
    """Ask local D1 to choose among the standard's review options; advisory, may abstain."""
    options = {**REVIEW_OPTIONS, **ABSTENTION_OPTIONS}
    origin, model = origin or oqllm_origin(), model or d1_model()
    payload = {
        "model": model, "offline": True, "timeout": timeout,
        "state": {"subject": action.get("subject"), "standard": action.get("standard"), "rule": action.get("rule"),
                  "next_step": action.get("next_step"), "evidence": action.get("evidence")},
        "questions": [{"id": "standards_review", "type": "choice", "options": options,
                       "question": ("Choose how the cited Wellmanifest standard should resolve this item. Prefer "
                                    "preserving data when its uniqueness is unknown. Abstain with NO_MATCH, CLARIFY or "
                                    "PLAN_REQUIRED when the evidence is insufficient. This never grants authority.")}],
    }
    try:
        reply = post_json(_validate_loopback_origin(origin), "/v1/decide", payload, timeout)
        scores = _validate_probabilities((reply.get("probabilities") or {}).get("standards_review"), set(options))
    except Exception as exc:  # noqa: BLE001 - the model is optional; the rule decision stands
        return {"status": "unavailable", "reason": type(exc).__name__}
    top = max(scores.values())
    winners = [key for key, value in scores.items() if value == top]
    if len(winners) != 1:
        return {"status": "ambiguous_tie", "probabilities": scores}
    selected = winners[0]
    return {"status": "abstained" if selected in ABSTENTION_OPTIONS else "proposed", "selected_option": selected,
            "confidence": round(top, 6), "probabilities": scores, "model": model, "advisory_only": True}


def _event_id(repository: str, action: dict[str, Any]) -> str:
    basis = json.dumps([repository, action.get("id"), action.get("decision"), action.get("evidence")],
                       sort_keys=True, default=str)
    return "wsd-" + hashlib.sha256(basis.encode()).hexdigest()[:20]


def record_decisions(store: UrtLogStore, advice: dict[str, Any], *, repository: str,
                     reviews: dict[str, dict[str, Any]] | None = None, now_us: int | None = None) -> list[str]:
    """Append one advisory audit LOG per standards decision; identical evidence is idempotent."""
    now_us = now_us if now_us is not None else int(datetime.now(timezone.utc).timestamp() * 1_000_000)
    reviews = reviews or {}
    written = []
    for action in advice["actions"]:
        if not isinstance(action, dict) or not action.get("decision"):
            continue
        eid = _event_id(repository, action)
        review = reviews.get(str(action.get("id")))
        subject = _slug(action.get("subject"))
        record = UrtEventRecord(
            event_id=eid, kind="log", source="wellman-standards", urt=UrtTime(at_us=now_us),
            uri=OperationUri.parse(decision_uri(action.get("standard", "unknown"), action["decision"])),
            inputs=(DataRef(urn=f"urn:uritime:wellman:subject:{_slug(repository)}:{subject}", role="subject"),),
            outputs=(DataRef(urn=f"urn:uritime:urtlog:standards-decision:{eid}", role="advisory_decision"),),
            status="succeeded", repository=repository, actor="wellman", sensitivity="internal",
            owner_principal="wellman", run_id=eid, stage="completed", log_type="audit",
            summary=f"{action['decision']} {action.get('subject')} per {action.get('standard')}"[:240],
            metadata={"schema": SCHEMA, "standard": action.get("standard"), "rule": action.get("rule"),
                      "decision": action["decision"], "next_step": action.get("next_step"),
                      "kind": action.get("kind"), "advisory_only": True, "execution_allowed": False,
                      **({"d1_review": review} if review else {})},
            custody=Custody(commissioned_by="wellman", executed_by="wellman", recipients=("group:ops",)),
        )
        if store.append(record):
            written.append(eid)
    return written


def register_decision_operations(registry: UnifiedRegistry, advice: dict[str, Any]) -> int:
    """Expose each observed standards decision as a registry URI with its declared effects."""
    seen: dict[str, RegistryEntry] = {}
    for action in advice["actions"]:
        if not isinstance(action, dict) or not action.get("decision"):
            continue
        address = decision_uri(action.get("standard", "unknown"), action["decision"])
        seen[address] = RegistryEntry(
            entry_id="wellmanifest:" + address.removeprefix("proc://"), kind="uri", address=address,
            owner="wellmanifest", system="wellmanifest",
            description=f"{action.get('standard')}: {action.get('rule')}"[:300],
            effects=DECISION_EFFECTS.get(action["decision"], ("read",)), sensitivity="internal",
            revision="wellman-advice", metadata={"advisory_only": True, "source": ADVICE_SCHEMA})
    for entry in seen.values():
        registry.upsert(entry)
    return len(seen)


def decide_standards(store: UrtLogStore, state_dir: Path, repo: Path, *, use_d1: bool = True, wellman: str = "wellman",
                     runner: Runner = subprocess.run, post_json: Callable[..., dict[str, Any]] = _post_loopback_json,
                     d1_origin: str | None = None, d1_timeout: float = 120.0,
                     now_us: int | None = None) -> dict[str, Any]:
    advice = run_wellman_advise(repo, wellman=wellman, runner=runner)
    reviews = {}
    if use_d1:
        for action in advice["actions"]:
            if isinstance(action, dict) and action.get("decision") == "owner-review":
                reviews[str(action.get("id"))] = d1_review(action, origin=d1_origin, timeout=d1_timeout,
                                                           post_json=post_json)
    repository = repo.resolve().name
    written = record_decisions(store, advice, repository=repository, reviews=reviews, now_us=now_us)
    with UnifiedRegistry(state_dir, policy=store.policy) as registry:
        registered = register_decision_operations(registry, advice)
    summary = advice.get("summary") or {}
    return {"schema": SCHEMA, "repository": repository, "decisions": summary, "recorded": len(written),
            "registered_operations": registered, "d1_reviews": reviews, "advisory_only": True,
            "execution_allowed": False}
