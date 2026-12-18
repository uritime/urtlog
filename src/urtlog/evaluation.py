"""Closed-loop operation evaluation, failure circuit-breaker, and executor scorecard."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
import statistics
from typing import Any

from .dsl import DataRef, OperationUri, UrtEventRecord, UrtTime
from .security import AccessContext
from .store import UrtLogStore

OPERATION_EVALUATION_SCHEMA = "uritime.urtlog.operation-evaluation/v1"
EVALUATION_SOURCE = "operation-evaluator"
EVALUATION_OP_URI = "proc://uritime/urtlog/evaluate-operation"

VALID_OUTCOMES = frozenset({"succeeded", "failed", "blocked", "canceled"})
VALID_FAILURE_CLASSES = frozenset({
    "none",
    "code_defect",
    "env_drift",
    "policy_conflict",
    "auth_or_quota",
    "state_corruption",
    "transient_infra",
    "unknown",
})
NON_RETRYABLE_FAILURE_CLASSES = frozenset({
    "env_drift",
    "policy_conflict",
    "auth_or_quota",
    "state_corruption",
})
VALID_NEXT_ACTIONS = frozenset({
    "complete",
    "retry",
    "change_strategy",
    "park_external_blocker",
    "escalate_owner",
    "run_deterministic_repair",
})

_FAILURE_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("policy_conflict", (
        "heyasa_goal_delivery_policy_required",
        "policy_conflict",
        "policy_denied",
        "coding-context-budget-exceeded",
        "exceeds query budget",
        "exceeds extraction budget",
        "file or byte budget",
        "selected_issue_blocked",
        "selected_issue_source_merged",
        "issue_closed",
        "scope_exceeds_budget",
        "planned paths must be exact owned implementation files",
        "needs_delivery_profile",
        "awaiting_protected_controller",
        "needs_capability",
        "publication_profile_missing",
        "shs_blocked:unhandled",
        "shs_blocked:needs_delivery_profile",
        "shs_blocked:needs-delivery-profile",
        "shs_blocked:awaiting_protected_controller",
        "shs_blocked:awaiting-protected-controller",
        "shs_blocked:needs_capability",
        "shs_blocked:needs-capability",
        "payload_too_large",
        "placement_unavailable",
        "cloud_forbidden",
        "evops-data-00",
        "stream_owner_mismatch",
    )),
    ("env_drift", (
        "user_clonerd_dependency_drift",
        "maskauth_documentation_digest",
        "native_adoption_diff_scope_mismatch",
        "native_adoption_managed_content_mismatch",
        "wellman_pin_drift",
        "coding-external-verifier-drift",
        "not pinned by the local adoption lock",
        "env_drift",
        "contract_skew",
        "contracts_digest",
        "contractsdigest",
    )),
    ("auth_or_quota", (
        "http_429",
        "http 429",
        "usage_limit",
        "usage limit",
        "quota_exceeded",
        "insufficient_quota",
        "git_credentials_missing",
        "provider_unavailable",
        "semantic_review_unavailable",
        "coding-provider-quota-exhausted",
        "coding-git-credentials-missing",
        "could not read username",
        "authentication failed",
        "mesh_stale",
        "bad_signature",
        "mesh_replay",
        "untrusted_device",
        "device_revoked",
    )),
    ("state_corruption", (
        "invalid_lease",
        "worktree_cap_reached",
        "branch_occupied",
        "already used by worktree",
        "stale_lease",
        "quarantine_collision",
        "founder_publication_branch_resume_failed",
        "coding-quarantine-branch-occupied",
        "branch-occupied",
        "primary checkout head differs",
        "primary checkout is dirty",
        "project_plan_existing_work_requires_reconciliation",
        "project has reserved work or unresolved ownership",
        "project_plan_snapshot_changed",
        "project_intake_refused:observe",
        "revision_conflict",
        "split_brain",
        "mesh_conflict",
    )),
    ("code_defect", (
        "tests_failed",
        "lint_failed",
        "git_conflict",
        "typecheck_failed",
        "pytest_failed",
        "assertionerror",
    )),
    ("transient_infra", (
        "timeout",
        "timed out",
        "connection_reset",
        "transient",
        "temporarily unavailable",
        "shs_delivery:stalled",
        "shs_blocked:wait_expired",
        "shs_blocked:wait-expired",
        "shs_blocked:planner_unavailable",
        "shs_blocked:planner-unavailable",
        "stream_owner_unavailable",
        "no_responders",
        "wan_link_down",
        "nats_hub_down",
        "dev-silent",
        "device_silent",
    )),
)


def _now_us() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1_000_000)


def classify_failure_class(reason_code: str, detail: str = "") -> str:
    """Map an execution reason code and bounded diagnostic text to a canonical failure class."""
    # This diagnosis disables retries. A mention in free-form details is insufficient.
    if reason_code == "URTLOG-CHAIN-UNLINKED":
        return "state_corruption"
    combined = f"{reason_code or ''} {detail or ''}".strip().casefold()
    if not combined:
        return "unknown"
    for failure_class, markers in _FAILURE_RULES:
        if any(marker in combined for marker in markers):
            return failure_class
    return "unknown"


_ISO_TIMESTAMP_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:z|[+-]\d{2}:?\d{2})?"
)
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
_EPOCH_TS_RE = re.compile(r"\b\d{9,13}(?:\.\d+)?\b")
_HEX_DIGEST_RE = re.compile(r"\b(?=[0-9a-f]*[0-9])[0-9a-f]{12,40}\b")


def _normalize_reason_code_for_fingerprint(reason_code: str) -> str:
    """Strip volatile runtime timestamps, UUIDs, and hex digests so identical blockers deduplicate."""
    normalized = (reason_code or "").strip().lower()
    if not normalized:
        return ""
    normalized = _ISO_TIMESTAMP_RE.sub("<ts>", normalized)
    normalized = _UUID_RE.sub("<uuid>", normalized)
    normalized = _EPOCH_TS_RE.sub("<epoch>", normalized)
    normalized = _HEX_DIGEST_RE.sub("<hex>", normalized)
    return re.sub(r"\s+", " ", normalized).strip()


def compute_failure_fingerprint(
    *,
    repository: str | None,
    target_urn: str,
    failure_class: str,
    reason_code: str,
) -> str:
    """Return a stable 24-hex SHA-256 fingerprint for deduplicating repeated failures."""
    payload = [
        (repository or "").strip().lower(),
        target_urn.strip(),
        failure_class.strip().lower(),
        _normalize_reason_code_for_fingerprint(reason_code),
    ]
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()[:24]


def compute_operation_score(
    *,
    outcome: str,
    progress_delta: int,
    diagnosis_accurate: bool | None,
    state_clean: bool,
    duration_ms: float,
) -> int:
    """Compute a deterministic 0..100 quality score for an executed operation."""
    if outcome not in VALID_OUTCOMES:
        raise ValueError(f"invalid outcome: {outcome}")
    base_scores = {"succeeded": 80, "blocked": 30, "canceled": 20, "failed": 15}
    score = base_scores[outcome]
    if progress_delta > 0:
        score += 15
    elif progress_delta < 0:
        score -= 10
    if diagnosis_accurate is True:
        score += 10
    elif diagnosis_accurate is False:
        score -= 10
    score += 5 if state_clean else -15
    if duration_ms > 600_000:
        score -= 10
    elif duration_ms > 180_000:
        score -= 5
    return max(0, min(100, int(score)))


def recommend_next_action(
    *,
    outcome: str,
    failure_class: str,
    progress_delta: int,
    consecutive_zero_progress_repeats: int = 0,
    max_zero_progress_repeats: int = 2,
) -> str:
    """Determine the closed-loop next action given failure class and progress delta."""
    if outcome == "succeeded":
        return "complete"
    if failure_class == "policy_conflict":
        return "escalate_owner"
    if failure_class in {"env_drift", "auth_or_quota"}:
        return "park_external_blocker"
    if failure_class == "state_corruption":
        return "run_deterministic_repair"
    if progress_delta <= 0 and consecutive_zero_progress_repeats >= max_zero_progress_repeats:
        if consecutive_zero_progress_repeats >= max_zero_progress_repeats + 1:
            return "escalate_owner"
        return "change_strategy"
    return "retry"


@dataclass(frozen=True)
class OperationEvaluation:
    """Structured closed-loop outcome evaluation for an executed autonomous operation."""

    subject_event_id: str
    target_urn: str
    outcome: str
    executor: str
    duration_ms: float
    progress_delta: int
    state_clean: bool
    diagnosis_accurate: bool | None
    failure_class: str
    reason_code: str
    failure_fingerprint: str
    score: int
    next_action: str
    repository: str | None = None

    def __post_init__(self) -> None:
        if not self.subject_event_id.strip():
            raise ValueError("subject_event_id must be non-empty")
        if self.outcome not in VALID_OUTCOMES:
            raise ValueError(f"invalid outcome: {self.outcome}")
        if self.failure_class not in VALID_FAILURE_CLASSES:
            raise ValueError(f"invalid failure_class: {self.failure_class}")
        if self.next_action not in VALID_NEXT_ACTIONS:
            raise ValueError(f"invalid next_action: {self.next_action}")
        if not self.executor.strip():
            raise ValueError("executor must be non-empty")
        if not 0 <= int(self.score) <= 100:
            raise ValueError(f"score out of range: {self.score}")
        if self.duration_ms < 0:
            raise ValueError("duration_ms must be non-negative")

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject_event_id": self.subject_event_id,
            "target_urn": self.target_urn,
            "repository": self.repository,
            "outcome": self.outcome,
            "executor": self.executor,
            "duration_ms": float(self.duration_ms),
            "progress_delta": int(self.progress_delta),
            "state_clean": bool(self.state_clean),
            "diagnosis_accurate": self.diagnosis_accurate,
            "failure_class": self.failure_class,
            "reason_code": self.reason_code,
            "failure_fingerprint": self.failure_fingerprint,
            "score": int(self.score),
            "next_action": self.next_action,
        }

    @classmethod
    def from_metadata(cls, meta: dict[str, Any]) -> "OperationEvaluation":
        return cls(
            subject_event_id=str(meta["subject_event_id"]),
            target_urn=str(meta["target_urn"]),
            repository=meta.get("repository"),
            outcome=str(meta["outcome"]),
            executor=str(meta["executor"]),
            duration_ms=float(meta["duration_ms"]),
            progress_delta=int(meta["progress_delta"]),
            state_clean=bool(meta["state_clean"]),
            diagnosis_accurate=meta.get("diagnosis_accurate"),
            failure_class=str(meta["failure_class"]),
            reason_code=str(meta.get("reason_code") or ""),
            failure_fingerprint=str(meta.get("failure_fingerprint") or ""),
            score=int(meta["score"]),
            next_action=str(meta["next_action"]),
        )


def build_operation_evaluation(
    *,
    subject_event_id: str,
    target_urn: str,
    outcome: str,
    executor: str,
    duration_ms: float,
    progress_delta: int = 0,
    state_clean: bool = True,
    diagnosis_accurate: bool | None = None,
    reason_code: str = "",
    detail: str = "",
    failure_class: str | None = None,
    repository: str | None = None,
    consecutive_zero_progress_repeats: int = 0,
    max_zero_progress_repeats: int = 2,
) -> OperationEvaluation:
    """Construct an `OperationEvaluation` with derived failure class, fingerprint, score, and next action."""
    if outcome == "succeeded" and failure_class is None:
        resolved_class = "none"
    elif failure_class is not None:
        resolved_class = failure_class
    else:
        resolved_class = classify_failure_class(reason_code, detail)

    fingerprint = (
        ""
        if resolved_class == "none"
        else compute_failure_fingerprint(
            repository=repository,
            target_urn=target_urn,
            failure_class=resolved_class,
            reason_code=reason_code or resolved_class,
        )
    )
    score = compute_operation_score(
        outcome=outcome,
        progress_delta=progress_delta,
        diagnosis_accurate=diagnosis_accurate,
        state_clean=state_clean,
        duration_ms=duration_ms,
    )
    next_action = recommend_next_action(
        outcome=outcome,
        failure_class=resolved_class,
        progress_delta=progress_delta,
        consecutive_zero_progress_repeats=consecutive_zero_progress_repeats,
        max_zero_progress_repeats=max_zero_progress_repeats,
    )
    return OperationEvaluation(
        subject_event_id=subject_event_id,
        target_urn=target_urn,
        repository=repository,
        outcome=outcome,
        executor=executor,
        duration_ms=duration_ms,
        progress_delta=progress_delta,
        state_clean=state_clean,
        diagnosis_accurate=diagnosis_accurate,
        failure_class=resolved_class,
        reason_code=reason_code,
        failure_fingerprint=fingerprint,
        score=score,
        next_action=next_action,
    )


def record_operation_evaluation(
    store: UrtLogStore,
    evaluation: OperationEvaluation,
    *,
    owner_principal: str,
    actor: str = "system:operation-evaluator",
    at_us: int | None = None,
) -> UrtEventRecord:
    """Append an immutable operation evaluation LOG record into `UrtLogStore`."""
    ts_us = _now_us() if at_us is None else int(at_us)
    digest_payload = json.dumps(
        {
            "subject_event_id": evaluation.subject_event_id,
            "target_urn": evaluation.target_urn,
            "repository": evaluation.repository,
            "executor": evaluation.executor,
            "outcome": evaluation.outcome,
            "failure_class": evaluation.failure_class,
            "failure_fingerprint": evaluation.failure_fingerprint,
            "owner_principal": owner_principal,
            "actor": actor,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    eval_digest = hashlib.sha256(digest_payload).hexdigest()[:32]
    record = UrtEventRecord(
        event_id=f"eval-{eval_digest}",
        kind="log",
        source=EVALUATION_SOURCE,
        urt=UrtTime(at_us=ts_us),
        uri=OperationUri.parse(EVALUATION_OP_URI),
        inputs=(DataRef(urn=evaluation.target_urn, role="target"),),
        outputs=(DataRef(urn=f"urn:uritime:evaluation:{eval_digest}", role="evaluation"),),
        status="succeeded" if evaluation.outcome == "succeeded" else "failed",
        repository=evaluation.repository,
        actor=actor,
        owner_principal=owner_principal,
        causation_id=evaluation.subject_event_id,
        run_id=evaluation.subject_event_id,
        log_type="audit",
        summary=f"{evaluation.outcome} score={evaluation.score} next={evaluation.next_action}",
        metadata={
            "schema": OPERATION_EVALUATION_SCHEMA,
            **evaluation.to_dict(),
        },
    )
    store.append(record)
    return record


RECONCILE_SOURCE = "circuit-breaker-reconcile"
RECONCILE_SCHEMA = "uritime.urtlog.circuit-breaker-reconcile/v1"
_TARGET_URN_RE = re.compile(r"urn:[A-Za-z0-9][A-Za-z0-9:._/%-]{2,255}")
_EVENT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9:._-]{0,127}")


def record_circuit_breaker_reconcile(
    store: UrtLogStore,
    *,
    target_urn: str,
    evidence: str,
    supersedes: str,
    owner_principal: str,
    repository: str | None = None,
    actor: str = "system:operator",
    at_us: int | None = None,
) -> UrtEventRecord:
    """Record audited reconciliation evidence for exactly one failing evaluation.

    The record never asserts success: it states that a human/agent reconciled the
    state behind `supersedes` (the failing evaluation event) and points at the
    bounded evidence. `evaluate_circuit_breaker` may permit one retry while this
    record is the newest one for that failure; a new evaluation consumes it.
    """
    if not isinstance(target_urn, str) or not _TARGET_URN_RE.fullmatch(target_urn.strip()):
        raise ValueError("target_urn is required and must be a bounded URN")
    if (not isinstance(evidence, str) or not evidence.strip() or len(evidence) > 512
            or any(ord(char) < 32 or ord(char) == 127 for char in evidence)):
        raise ValueError("reconcile evidence must be a bounded single line")
    if not isinstance(supersedes, str) or not _EVENT_ID_RE.fullmatch(supersedes.strip()):
        raise ValueError("supersedes must name the failing evaluation event")
    digest_payload = json.dumps(
        {"target_urn": target_urn, "evidence": evidence, "supersedes": supersedes,
         "owner_principal": owner_principal, "actor": actor},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")
    digest = hashlib.sha256(digest_payload).hexdigest()[:32]
    ts_us = _now_us() if at_us is None else int(at_us)
    record = UrtEventRecord(
        event_id=f"reconcile-{digest}",
        kind="log",
        source=RECONCILE_SOURCE,
        urt=UrtTime(at_us=ts_us),
        uri=OperationUri.parse(EVALUATION_OP_URI),
        inputs=(DataRef(urn=target_urn, role="target"),),
        outputs=(),
        status="succeeded",
        repository=repository,
        actor=actor,
        owner_principal=owner_principal,
        log_type="audit",
        summary=f"reconcile evidence for {supersedes}",
        metadata={"schema": RECONCILE_SCHEMA, "target_urn": target_urn,
                  "evidence": evidence, "supersedes": supersedes,
                  "repository": repository},
    )
    store.append(record)
    return record


def _pending_reconcile(
    store: UrtLogStore,
    ctx: AccessContext,
    *,
    target_urn: str,
    repository: str | None,
    since_us: int,
    until_us: int,
    supersedes: str | None,
) -> dict[str, Any] | None:
    """Return the newest reconciliation record that still covers `supersedes`."""
    if not supersedes:
        return None
    rows = store.query(
        ctx,
        kind="log",
        source=RECONCILE_SOURCE,
        repository=repository,
        input_urn=target_urn,
        since_us=since_us,
        until_us=until_us,
        limit=1,
        order_asc=False,
    )
    if not rows and repository:
        # A record written without a repository still documents the same target.
        rows = store.query(
            ctx, kind="log", source=RECONCILE_SOURCE, input_urn=target_urn,
            since_us=since_us, until_us=until_us, limit=1, order_asc=False,
        )
    if not rows:
        return None
    meta = rows[0].get("metadata") or {}
    if meta.get("schema") != RECONCILE_SCHEMA or meta.get("supersedes") != supersedes:
        return None
    return {"event_id": rows[0].get("event_id"), "evidence": meta.get("evidence")}


def _load_evaluations(
    rows: list[dict[str, Any]],
) -> list[OperationEvaluation]:
    out: list[OperationEvaluation] = []
    for row in rows:
        meta = row.get("metadata") or {}
        if meta.get("schema") != OPERATION_EVALUATION_SCHEMA:
            continue
        out.append(OperationEvaluation.from_metadata(meta))
    return out


def evaluate_circuit_breaker(
    store: UrtLogStore,
    ctx: AccessContext,
    *,
    target_urn: str,
    failure_fingerprint: str | None = None,
    repository: str | None = None,
    window_seconds: int = 86400,
    max_zero_progress_repeats: int = 2,
    max_total_zero_progress: int | None = None,
    now_us: int | None = None,
) -> dict[str, Any]:
    """Inspect recent operation evaluations and decide whether retry is permitted."""
    ts = _now_us() if now_us is None else int(now_us)
    since_us = ts - int(window_seconds) * 1_000_000
    total_limit = (
        max(int(max_zero_progress_repeats) + 1, 3)
        if max_total_zero_progress is None
        else int(max_total_zero_progress)
    )
    rows = store.query(
        ctx,
        kind="log",
        source=EVALUATION_SOURCE,
        repository=repository,
        input_urn=target_urn,
        since_us=since_us,
        until_us=ts,
        limit=200,
        order_asc=False,
    )
    rows.reverse()
    newest_event_id = rows[-1].get("event_id") if rows else None
    evaluations = [ev for ev in _load_evaluations(rows) if ev.target_urn == target_urn]
    if not evaluations:
        return {
            "schema": "uritime.urtlog.circuit-breaker/v1",
            "target_urn": target_urn,
            "tripped": False,
            "allow_retry": True,
            "reason": "no_prior_failures",
            "recommended_action": "retry",
            "consecutive_zero_progress_repeats": 0,
            "total_zero_progress_streak": 0,
            "latest_failure_class": None,
            "latest_fingerprint": None,
            "latest_score": None,
            "sample_size": 0,
        }

    # Trailing unresolved streak: reset whenever a run succeeded or made positive progress.
    trailing: list[OperationEvaluation] = []
    for ev in reversed(evaluations):
        if ev.outcome == "succeeded" or ev.progress_delta > 0:
            break
        trailing.append(ev)
    trailing.reverse()

    if not trailing:
        latest = evaluations[-1]
        return {
            "schema": "uritime.urtlog.circuit-breaker/v1",
            "target_urn": target_urn,
            "tripped": False,
            "allow_retry": True,
            "reason": "reset_by_recent_progress",
            "recommended_action": "retry" if latest.outcome != "succeeded" else "complete",
            "consecutive_zero_progress_repeats": 0,
            "total_zero_progress_streak": 0,
            "latest_failure_class": latest.failure_class,
            "latest_fingerprint": latest.failure_fingerprint,
            "latest_score": latest.score,
            "sample_size": len(evaluations),
        }

    latest = trailing[-1]
    target_fp = failure_fingerprint or latest.failure_fingerprint
    matching_repeats = sum(
        1 for ev in trailing if ev.progress_delta <= 0 and ev.failure_fingerprint == target_fp
    )
    total_zero_progress = sum(1 for ev in trailing if ev.progress_delta <= 0)

    if latest.failure_class in NON_RETRYABLE_FAILURE_CLASSES:
        override = _pending_reconcile(
            store, ctx, target_urn=target_urn, repository=repository,
            since_us=since_us, until_us=ts, supersedes=newest_event_id,
        )
        if override is not None:
            # The state behind this failure was reconciled and the evidence is
            # audited. Stay tripped, but permit exactly one retry: the next
            # evaluation becomes the newest event and consumes this override.
            tripped = True
            allow_retry = True
            reason = "reconciled_override"
            recommended = "retry"
        else:
            tripped = True
            allow_retry = False
            reason = f"non_retryable_failure_class:{latest.failure_class}"
            recommended = recommend_next_action(
                outcome=latest.outcome,
                failure_class=latest.failure_class,
                progress_delta=latest.progress_delta,
                consecutive_zero_progress_repeats=matching_repeats,
                max_zero_progress_repeats=max_zero_progress_repeats,
            )
    elif matching_repeats >= max_zero_progress_repeats:
        tripped = True
        allow_retry = False
        reason = f"zero_progress_repeat_limit_reached:{matching_repeats}"
        recommended = recommend_next_action(
            outcome=latest.outcome,
            failure_class=latest.failure_class,
            progress_delta=latest.progress_delta,
            consecutive_zero_progress_repeats=matching_repeats,
            max_zero_progress_repeats=max_zero_progress_repeats,
        )
    elif total_zero_progress >= total_limit:
        tripped = True
        allow_retry = False
        reason = f"total_zero_progress_limit_reached:{total_zero_progress}"
        recommended = recommend_next_action(
            outcome=latest.outcome,
            failure_class=latest.failure_class,
            progress_delta=latest.progress_delta,
            consecutive_zero_progress_repeats=total_zero_progress,
            max_zero_progress_repeats=max_zero_progress_repeats,
        )
    else:
        tripped = False
        allow_retry = True
        reason = "within_retry_budget"
        recommended = "retry"

    return {
        "schema": "uritime.urtlog.circuit-breaker/v1",
        "target_urn": target_urn,
        "tripped": tripped,
        "allow_retry": allow_retry,
        "reason": reason,
        "recommended_action": recommended,
        "consecutive_zero_progress_repeats": matching_repeats,
        "total_zero_progress_streak": total_zero_progress,
        "latest_failure_class": latest.failure_class,
        "latest_fingerprint": latest.failure_fingerprint,
        "latest_score": latest.score,
        "sample_size": len(evaluations),
    }


def executor_scorecard(
    store: UrtLogStore,
    ctx: AccessContext,
    *,
    repository: str | None = None,
    window_seconds: int = 86400,
    now_us: int | None = None,
) -> dict[str, Any]:
    """Aggregate recent operation evaluations per executor into a ranked scorecard."""
    ts = _now_us() if now_us is None else int(now_us)
    since_us = ts - int(window_seconds) * 1_000_000
    rows = store.query(
        ctx,
        kind="log",
        source=EVALUATION_SOURCE,
        repository=repository,
        since_us=since_us,
        until_us=ts,
        limit=500,
        order_asc=False,
    )
    rows.reverse()
    evaluations = _load_evaluations(rows)
    grouped: dict[str, list[OperationEvaluation]] = defaultdict(list)
    for ev in evaluations:
        grouped[ev.executor].append(ev)

    summaries: list[dict[str, Any]] = []
    for executor_name, items in grouped.items():
        attempts = len(items)
        succeeded = sum(1 for item in items if item.outcome == "succeeded")
        failed = attempts - succeeded
        clean = sum(1 for item in items if item.state_clean)
        diagnosed = [item.diagnosis_accurate for item in items if item.diagnosis_accurate is not None]
        diag_acc = (
            round(sum(1 for flag in diagnosed if flag) / len(diagnosed), 4)
            if diagnosed
            else None
        )
        durations = [float(item.duration_ms) for item in items]
        summaries.append({
            "executor": executor_name,
            "attempts": attempts,
            "succeeded": succeeded,
            "failed": failed,
            "success_rate": round(succeeded / attempts, 4),
            "avg_score": round(sum(item.score for item in items) / attempts, 2),
            "median_duration_ms": round(statistics.median(durations), 2),
            "state_clean_rate": round(clean / attempts, 4),
            "diagnosis_accuracy": diag_acc,
        })

    summaries.sort(
        key=lambda row: (-row["avg_score"], -row["success_rate"], row["median_duration_ms"], row["executor"])
    )
    return {
        "schema": "uritime.urtlog.executor-scorecard/v1",
        "window_seconds": int(window_seconds),
        "repository": repository,
        "executors": summaries,
        "recommended_order": [row["executor"] for row in summaries],
    }
