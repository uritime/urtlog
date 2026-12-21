"""Route evidence-bearing Reflex checks to local OQLLM and correlate their advisories."""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
from http.client import HTTPException
import json
import os
import re
import time
from typing import TextIO
from urllib.error import HTTPError, URLError

from .adapters import adapt_reflex_analysis
from .decision import (
    ABSTENTION_OPTIONS,
    _post_loopback_json,
    _validate_loopback_origin,
    _validate_probabilities,
    oqllm_origin,
)
from .dsl import DataRef, OperationUri, UrtEventRecord, UrtTime, parse_utc_us
from .store import UrtLogStore

SOURCE = "reflex-check"
ADVICE_MODEL = "d1:2b"
ADVICE_PATH = "/v1/decide"
ADVICE_TIMEOUT_SECONDS = 35
ADVICE_BACKOFF_US = 60_000_000
MAX_ADVICE_BACKOFF_US = 1_800_000_000
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}")
OPTIONS = {
    "CHECK_ENVIRONMENT": "Inspect the project's declared dependencies and the actual development environment.",
    "CHECK_PRODUCER": "Inspect the service, writer and artifact receipt at the failing operations boundary.",
    "CHECK_VERIFICATION": "Inspect the verification result and the exact source revision with the owning project.",
    **ABSTENTION_OPTIONS,
}


FINDING_SCHEMA = "subactor.diagnostic-finding/v1"
FINDING_TTL_US = 3_600_000_000
PROFILE_GONE = "decision_profile_gone"
# Reflex qualifies a shared fingerprint only with these shapes (subactor/reflex incident_recurrence).
_FINDING_KEY = re.compile(r"[a-z][a-z0-9_.-]{0,99}")
_FINDING_REPO = re.compile(r"[a-z0-9][a-z0-9_.-]{0,99}/[a-z0-9][a-z0-9_.-]{0,99}")


def _id(*parts: str) -> str:
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


@contextmanager
def _locked(store: UrtLogStore, scope: str, *, purpose: str = "fact"):
    # Bound the number of locks. A crash releases flock before the next attempt.
    with (store.state_dir / f".{purpose}-{scope[:2]}.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _latest(store: UrtLogStore, scope: str) -> UrtEventRecord | None:
    row = store.conn.execute(
        "SELECT event_id FROM events WHERE source=? AND run_id=? ORDER BY at_us DESC, seq DESC LIMIT 1",
        (SOURCE, scope),
    ).fetchone()
    return store.get_record(row[0]) if row else None


def _ni(*values) -> str:
    # Same encoding as Observability canonical(): equal to JSON.stringify for these values.
    encoded = json.dumps(list(values), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return "ni:///sha-256;" + hashlib.sha256(encoded.encode()).hexdigest()


def _stamp(at_us: int) -> str:
    seconds, micros = divmod(at_us, 1_000_000)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(seconds)) + f".{micros:06d}Z"


def profile_gone_finding(repository, profile, episode_id, event_id, at_us):
    """Shared D03 incident record for a retired decision profile, or None.

    Owner and environment come from URTLOG_INCIDENT_OWNER and
    URTLOG_INCIDENT_ENVIRONMENT; without them no record is emitted. Every
    failure and the recovery of one profile share a fingerprint (Observability
    services/ops-observer/src/incident-evidence.mjs), and only the occurrence differs.
    """
    owner = os.environ.get("URTLOG_INCIDENT_OWNER", "")
    environment = os.environ.get("URTLOG_INCIDENT_ENVIRONMENT", "")
    if not (_FINDING_KEY.fullmatch(owner) and _FINDING_KEY.fullmatch(environment)
            and isinstance(repository, str) and _FINDING_REPO.fullmatch(repository)
            and isinstance(profile, str) and re.fullmatch("[0-9a-f]{64}", profile)):
        return None
    return {
        "schema": FINDING_SCHEMA, "producer": "oqllm-fact-attempt", "repository": repository,
        "owner": owner, "environment": environment, "resource": "advice-" + profile,
        "cause": PROFILE_GONE, "impact": "normal", "next_action": "change-decision-profile",
        "observed_at": _stamp(at_us), "valid_until": _stamp(at_us + FINDING_TTL_US),
        "occurrence": _ni(event_id), "evidence": _ni(event_id, profile, 410), "trace": _ni(episode_id),
        "expected": _ni("decision-profile", "available"), "observed": _ni("decision-profile", PROFILE_GONE),
    }


def _unresolved_profile_failure(store, episode_id):
    """The latest 410 failure of this episode that no recovery record resolves yet."""
    row = store.conn.execute(
        """SELECT f.event_id, json_extract(f.record_json, '$.metadata.advice_profile') FROM events f
            WHERE f.source='oqllm-fact-attempt' AND f.run_id=? AND f.status='failed'
              AND json_extract(f.record_json, '$.metadata.http_status')=410
              AND NOT EXISTS (SELECT 1 FROM events r WHERE r.event_id=f.event_id || '-resolved')
            ORDER BY f.seq DESC LIMIT 1""",
        (episode_id,),
    ).fetchone()
    return row if row and row[1] else None


def _advice_failure(exc):
    """Retain bounded diagnostics without persisting response bodies or exception messages."""
    details = {"error_type": type(exc).__name__}
    if isinstance(exc, HTTPError):
        details.update(failure_kind="http_error", http_status=exc.code)
    elif isinstance(exc.reason if isinstance(exc, URLError) else exc, TimeoutError):
        details["failure_kind"] = "timeout"
    elif isinstance(exc, (OSError, HTTPException)):
        details["failure_kind"] = "transport_error"
    else:
        details["failure_kind"] = "invalid_response"
    return details


def _advice_backoff_us(consecutive_failures: int) -> int:
    """Compute bounded exponential retry backoff from consecutive failures."""
    if consecutive_failures <= 1:
        return ADVICE_BACKOFF_US
    return min(ADVICE_BACKOFF_US * (1 << min(consecutive_failures - 1, 5)), MAX_ADVICE_BACKOFF_US)


def _episode_attempt_state(store: UrtLogStore, episode_id: str) -> tuple[int | None, int]:
    row = store.conn.execute(
        """SELECT MAX(CASE WHEN status='started' THEN at_us END),
                  SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END)
           FROM events
           WHERE source='oqllm-fact-attempt' AND run_id=?""",
        (episode_id,),
    ).fetchone()
    return row[0], int(row[1] or 0)


def _permanent_advice_failure(store, episode_id, profile):
    row = store.conn.execute(
        """SELECT event_id FROM events
            WHERE source='oqllm-fact-attempt' AND run_id=? AND status='failed'
              AND json_extract(record_json, '$.metadata.advice_profile')=?
              AND json_extract(record_json, '$.metadata.http_status')=410
            ORDER BY seq DESC LIMIT 1""",
        (episode_id, profile),
    ).fetchone()
    return row[0] if row else None


def _advise(store, first, post_json):
    receipt_id = "fact-advice-" + first.event_id
    existing = store.get_record(receipt_id)
    if existing:
        return {"advice": "recorded", "receipt": receipt_id, "choice": existing.metadata["choice"]}
    configured_origin = oqllm_origin()
    profile = _id(configured_origin.strip().rstrip("/"), ADVICE_PATH, ADVICE_MODEL)
    if failure_id := _permanent_advice_failure(store, first.event_id, profile):
        return {"advice": "blocked", "reason": "decision_profile_gone", "error_event_id": failure_id,
                "model": ADVICE_MODEL, "http_status": 410}
    now = time.time_ns() // 1000
    last, failed_count = _episode_attempt_state(store, first.event_id)
    if last is not None and now - last < _advice_backoff_us(failed_count):
        return {"advice": "pending", "reason": "retry_backoff"}
    attempt_id = f"fact-attempt-{_id(first.event_id, str(now))}"
    uri = OperationUri.parse("subllm://decision/d1_2b/fact-review")
    store.append(UrtEventRecord(
        event_id=attempt_id, kind="log", source="oqllm-fact-attempt",
        urt=UrtTime(at_us=now), uri=uri,
        repository=first.repository, actor=first.actor, owner_principal=first.owner_principal,
        status="started", causation_id=first.event_id, run_id=first.event_id, inputs=first.outputs,
        metadata={"timeout_seconds": ADVICE_TIMEOUT_SECONDS},
    ))
    fields = first.metadata
    state = {"repository": first.repository, "check": fields["check"], "cause": fields["code"]}
    if "failure_category" in fields:
        state["failure_category"] = fields["failure_category"]
    packet = {
        "model": ADVICE_MODEL, "offline": True, "timeout": ADVICE_TIMEOUT_SECONDS,
        "state": state,
        "questions": [{"id": "diagnosis", "type": "choice", "options": OPTIONS,
                       "question": "Which diagnostic should the owner perform first for this observed failure?"}],
    }
    start_us = time.time_ns() // 1000
    started_ns = time.monotonic_ns()
    failure = None
    try:
        origin = _validate_loopback_origin(configured_origin)
        reply = post_json(origin, ADVICE_PATH, packet, ADVICE_TIMEOUT_SECONDS)
        scores = _validate_probabilities(reply.get("probabilities", {}).get("diagnosis"), set(OPTIONS))
    except (ValueError, AttributeError, TypeError, OverflowError, OSError, HTTPException) as exc:
        failure = _advice_failure(exc)
    duration_us = (time.monotonic_ns() - started_ns) // 1000
    end_us = start_us + duration_us
    interval = UrtTime(at_us=end_us, start_us=start_us, end_us=end_us)
    elapsed_ms = round(duration_us / 1000, 2)
    timing = {"attempt_id": attempt_id, "elapsed_ms": elapsed_ms, "timeout_seconds": ADVICE_TIMEOUT_SECONDS}
    if failure is not None:
        next_failures = failed_count + 1
        permanent = failure.get("http_status") == 410
        retry = {"retry_policy": "decision_profile_change"} if permanent else {
            "backoff_seconds": _advice_backoff_us(next_failures) // 1_000_000,
            "retry_not_before_us": now + _advice_backoff_us(next_failures),
        }
        error_id = attempt_id + "-failed"
        finding = profile_gone_finding(first.repository, profile, first.event_id, error_id, end_us) if permanent else None
        store.append(UrtEventRecord(
            event_id=error_id, kind="log", source="oqllm-fact-attempt", urt=interval, uri=uri,
            repository=first.repository, actor=first.actor, owner_principal=first.owner_principal,
            status="failed", causation_id=attempt_id, run_id=first.event_id, inputs=first.outputs,
            summary=failure["failure_kind"],
            metadata={
                **timing,
                **failure,
                **retry,
                "model": ADVICE_MODEL,
                "advice_profile": profile,
                "consecutive_failures": next_failures,
                **({"diagnostic_finding": finding} if finding else {}),
            },
        ))
        result = {"advice": "blocked" if permanent else "pending",
                  "reason": "decision_profile_gone" if permanent else failure["error_type"],
                  "error_event_id": error_id, "attempt_id": attempt_id,
                  "elapsed_ms": elapsed_ms, "model": ADVICE_MODEL}
        if "http_status" in failure:
            result["http_status"] = failure["http_status"]
        return result
    if gone := _unresolved_profile_failure(store, first.event_id):
        # Advice through a new profile resolves the retired one; Reflex marks it recovered.
        failed_id, old_profile = gone
        resolved = profile_gone_finding(first.repository, old_profile, first.event_id, failed_id + "-resolved", end_us)
        store.append(UrtEventRecord(
            event_id=failed_id + "-resolved", kind="log", source="oqllm-fact-attempt", urt=interval, uri=uri,
            repository=first.repository, actor=first.actor, owner_principal=first.owner_principal,
            status="succeeded", causation_id=failed_id, run_id=first.event_id, inputs=first.outputs,
            summary="recovered",
            metadata={**timing, "model": ADVICE_MODEL, "advice_profile": old_profile, "resolved_cause": PROFILE_GONE,
                      **({"diagnostic_finding": resolved} if resolved else {})},
        ))
    winners = [key for key, prob in scores.items() if prob == max(scores.values())]
    choice = winners[0] if len(winners) == 1 else "CLARIFY"
    store.append(UrtEventRecord(
        event_id=receipt_id, kind="log", source="oqllm-fact-advice", urt=interval,
        uri=uri, status="succeeded", run_id=first.event_id,
        repository=first.repository, actor=f"model:{ADVICE_MODEL}", owner_principal=first.owner_principal,
        causation_id=first.event_id, log_type="audit", inputs=first.outputs,
        outputs=(DataRef(urn=f"urn:uritime:fact-advice:{first.event_id}", role="verdict"),),
        summary=choice, metadata={**timing, "choice": choice, "probabilities": scores,
                                  "advisory_only": True, "execution_allowed": False},
    ))
    return {"advice": "received", "receipt": receipt_id, "choice": choice, "elapsed_ms": elapsed_ms}


def _transition(status, active, late):
    if late:
        return "historical"
    if status == "failed":
        return "repeat" if active else "opened"
    return "recovered" if active else "healthy"


def _producer_digest(event):
    ref = event.get("exemplar_ref")
    if isinstance(ref, str) and re.fullmatch(r"sha256:[0-9a-fA-F]{64}", ref):
        return ref.lower()
    return None


def _verify_replay(store, observation, status, at_us, digest, proof):
    if observation.status != status or observation.urt.at_us != at_us:
        raise ValueError("source event id reused with conflicting evidence")
    first_digest = observation.inputs[0].digest
    same_envelope = first_digest == "ni:///sha-256;" + digest.lower()
    binding_id = "fact-proof-" + observation.event_id
    expected = observation.metadata.get("producer_digest")
    if expected is None:
        binding = store.get_record(binding_id)
        if binding:
            expected = binding.metadata["producer_digest"]
    if expected:
        if expected != proof:
            raise ValueError("source event id reused with conflicting evidence")
    elif not same_envelope:
        raise ValueError("source event id reused with conflicting evidence")
    elif proof:
        # An original envelope can bind a pre-upgrade receipt without rewriting its history.
        store.append(UrtEventRecord(
            event_id=binding_id, kind="log", source="reflex-check-proof", urt=observation.urt,
            uri=observation.uri, inputs=observation.inputs, repository=observation.repository,
            actor=observation.actor, owner_principal=observation.owner_principal,
            causation_id=observation.event_id, metadata={"producer_digest": proof},
        ))


def observe_check(store, event, *, principal, post_json=_post_loopback_json, defer_advice=False):
    """A producer must name the same check, target and cause on a verified recovery."""
    if event.get("event_type") != "check.fact":
        return None
    result, _ = _record_check(store, event, principal, None if defer_advice else post_json)
    return result


def _valid_repo_slug(repo: object) -> bool:
    if not isinstance(repo, str):
        return False
    parts = repo.split("/")
    return len(parts) == 2 and all(TOKEN.fullmatch(p) for p in parts)


def _validate_check_identity(event: dict) -> tuple[str, str, str, str]:
    check, code = event.get("operation"), event.get("failure_code")
    repo, target = event.get("repository"), event.get("task_id") or "repository"
    if (
        not all(isinstance(v, str) and TOKEN.fullmatch(v) for v in (code, target, check))
        or not check.startswith(("dev.", "ops."))
        or not _valid_repo_slug(repo)
    ):
        raise ValueError("incomplete check.fact evidence, check identity or outcome")
    return check, code, repo, target


def _validate_check_evidence(event: dict) -> tuple[str, str, str, int]:
    source_id, digest = event.get("source_event_id"), event.get("evidence_digest")
    outcome, at = event.get("outcome"), event.get("occurred_at")
    if (
        not isinstance(source_id, str)
        or not 0 < len(source_id) <= 256
        or not isinstance(digest, str)
        or not re.fullmatch("[0-9a-fA-F]{64}", digest)
        or outcome not in ("failure", "success")
        or not isinstance(at, str)
        or not at
    ):
        raise ValueError("incomplete check.fact evidence, check identity or outcome")
    status = "failed" if outcome == "failure" else "succeeded"
    return source_id, digest, status, parse_utc_us(at)


def _compute_check_transition_and_episode(
    latest, status: str, at_us: int, eid: str
) -> tuple[str, str | None, bool]:
    if latest and latest.urt.at_us == at_us and latest.status != status:
        raise ValueError("conflicting check outcomes at the same timestamp")
    late = latest is not None and at_us < latest.urt.at_us
    active = latest is not None and latest.status == "failed"
    transition = _transition(status, active, late)
    episode = latest.metadata["episode"] if active and not late else None
    if transition == "opened":
        episode = eid
    return transition, episode, late


def _build_check_observation(
    eid, scope, repo, check, code, target, status, at_us,
    principal, digest, source_id, proof, reflex, transition, episode, event,
) -> UrtEventRecord:
    metadata = {
        "transition": transition, "check": check, "code": code, "target": target,
        "episode": episode, "source_event_id": source_id, "reflex_event_id": reflex.event_id,
        "producer_digest": proof,
    }
    category = event.get("failure_category")
    if transition == "opened" and isinstance(category, str) and re.fullmatch(r"[a-z][a-z0-9-]{0,63}", category):
        metadata["failure_category"] = category
    return UrtEventRecord(
        event_id=eid, kind="log", source=SOURCE, urt=UrtTime(at_us=at_us),
        uri=OperationUri.parse(f"check://reflex/{check}/{code}"), repository=repo,
        actor="subactor/reflex", owner_principal=principal, run_id=scope, status=status,
        causation_id=episode if episode != eid else None, summary=transition,
        inputs=(DataRef(urn=f"urn:uritime:evidence:{_id(source_id)}", role="evidence",
                        digest="ni:///sha-256;" + digest.lower()), *reflex.outputs),
        outputs=(DataRef(urn=f"urn:uritime:check:{eid}", role="observation"),),
        metadata=metadata,
    )


def _persist_check_observation(
    store, scope, eid, repo, check, code, target, status,
    at_us, principal, digest, source_id, proof, reflex, event,
) -> tuple[dict, bool, bool]:
    inserted = False
    with _locked(store, scope):
        latest = _latest(store, scope)
        existing = store.get_record(eid)
        if existing:
            _verify_replay(store, existing, status, at_us, digest, proof)
            observation = existing
        else:
            transition, episode, late = _compute_check_transition_and_episode(latest, status, at_us, eid)
            inserted = store.append(reflex)
            observation = _build_check_observation(
                eid, scope, repo, check, code, target, status, at_us,
                principal, digest, source_id, proof, reflex, transition, episode, event,
            )
            store.append(observation)
            if not late:
                latest = observation
        result = {
            "event_id": eid,
            "transition": observation.metadata["transition"],
            "episode": observation.metadata["episode"],
            "replay": bool(existing),
        }
        active = bool(latest and latest.status == "failed" and result["episode"] == latest.metadata["episode"])
    return result, inserted, active


def _attach_active_check_advice(store, scope, result, post_json) -> None:
    if post_json is None:
        advice = store.get_record("fact-advice-" + result["episode"])
        if advice is None:
            result["advice"] = "queued"
        else:
            result.update(advice="recorded", receipt=advice.event_id, choice=advice.metadata["choice"])
        return
    result.update(_advise_active(store, scope, result["episode"], post_json))


def _record_check(store, event, principal, post_json):
    """Return the fact receipt and whether its native Reflex record was inserted."""
    check, code, repo, target = _validate_check_identity(event)
    source_id, digest, status, at_us = _validate_check_evidence(event)
    scope = _id(principal, repo, check, target, code)
    eid = "fact-" + _id(scope, source_id)
    proof = _producer_digest(event)
    reflex = adapt_reflex_analysis({"events": [event]})[0]
    result, inserted, active = _persist_check_observation(
        store, scope, eid, repo, check, code, target, status,
        at_us, principal, digest, source_id, proof, reflex, event,
    )
    if active:
        _attach_active_check_advice(store, scope, result, post_json)
    return result, inserted


def _advise_active(store, scope, episode, post_json):
    # Inference may take seconds. Keep it off the lock used to record observations.
    with _locked(store, scope, purpose="fact-advice"):
        latest = _latest(store, scope)
        if latest and latest.status == "failed" and latest.metadata["episode"] == episode:
            return _advise(store, store.get_record(episode), post_json)
        return {}


def ingest_analysis_facts(store, analysis, *, principal):
    """Ingest a mixed Reflex analysis and advise on valid facts in event-time order."""
    now_us = time.time_ns() // 1000
    inserted = 0
    results = []
    timed = []
    for index, event in enumerate(analysis.get("events") or ()):
        if not isinstance(event, dict):
            continue
        if event.get("event_type") == "check.fact":
            try:
                at_us = parse_utc_us(str(event.get("occurred_at") or ""))
            except (ValueError, OverflowError):
                results.append({"error": "invalid occurred_at", "event_index": index})
                continue
            timed.append((at_us, index, event))
        else:
            try:
                native = adapt_reflex_analysis({"events": [event]}, fallback_ts_us=now_us)
            except ValueError as exc:
                results.append({"error": str(exc), "event_index": index})
                continue
            inserted += store.append_many(native)

    proposals = adapt_reflex_analysis({"proposals": analysis.get("proposals")}, fallback_ts_us=now_us)
    inserted += store.append_many(proposals)
    for _, index, event in sorted(timed, key=lambda entry: entry[0]):
        try:
            receipt, added = _record_check(store, event, principal, _post_loopback_json)
        except ValueError as exc:
            results.append({"error": str(exc), "event_index": index})
            continue
        inserted += added
        results.append(receipt)
    return inserted, results


def retry_facts(store, *, principal, limit=20, post_json=_post_loopback_json):
    """Retry current pending failures, including a crash after persisting the observation."""
    if limit <= 0:
        return []
    rows = store.conn.execute(
        """SELECT e.event_id, e.run_id FROM events e
           WHERE e.source=? AND e.owner_principal=? AND e.summary='opened'
             AND NOT EXISTS (SELECT 1 FROM events a WHERE a.event_id='fact-advice-' || e.event_id)
             AND NOT EXISTS (SELECT 1 FROM events r WHERE r.causation_id=e.event_id AND r.summary='recovered'
                             AND r.source=e.source)
             AND NOT EXISTS (SELECT 1 FROM events t WHERE t.run_id=e.event_id
                             AND t.source='oqllm-fact-attempt' AND t.status='started' AND t.at_us>?)
           ORDER BY COALESCE((SELECT MAX(t.at_us) FROM events t
                              WHERE t.run_id=e.event_id AND t.source='oqllm-fact-attempt' AND t.status='started'), 0), e.seq""",
        (SOURCE, principal, time.time_ns() // 1000 - ADVICE_BACKOFF_US),
    ).fetchall()
    results = []
    for eid, scope in rows:
        advice = _advise_active(store, scope, eid, post_json)
        if not advice or advice.get("reason") == "retry_backoff":
            continue
        # A previously reported terminal refusal must not consume the batch limit.
        if advice.get("advice") == "blocked" and "attempt_id" not in advice:
            continue
        results.append({"episode": eid, **advice})
        if len(results) >= limit:
            break
    return results


def stream_facts(store, stream: TextIO, output: TextIO, *, principal, defer_advice=False):
    """Consume one Reflex observation per line and flush its receipt immediately."""
    failed = False
    for line in stream:
        if not line.strip():
            continue
        try:
            event = json.loads(line)
            if not isinstance(event, dict) or event.get("schema") != "reflex.observation/v1":
                raise ValueError("expected reflex.observation/v1")
            result = observe_check(store, event, principal=principal, defer_advice=defer_advice)
            if result is None:
                continue
        except ValueError as exc:
            result = {"error": str(exc)}
        print(json.dumps(result), file=output, flush=True)
        failed |= "error" in result or result.get("advice") in {"pending", "blocked"}
    return int(failed)
