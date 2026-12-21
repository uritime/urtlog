"""UriBus ticket preprocessing and Liquid D1 (d1:2b) drift advisor."""
from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Callable, Mapping, Sequence

from .security import AccessContext
from .uribus_conformal_cascade import (
    build_conformal_set,
    escalate_drift_to_deepseek,
    split_conformal_quantile,
)
from .uribus_continuous_audit import (
    CONTINUOUS_AUDIT_SCHEMA,
    audit_traffic_fluctuations,
    scope_summary,
)
from .uribus_scope_standards import (
    TICKET_BRIEF_SCHEMA,
    _canonical_sha256,
    propose_scope_standard_adaptation,
    recalibrate_scope_conformal_policy,
    record_conformal_calibration_sample,
    resolve_effective_scope_standards,
    upcast_ticket_envelope,
    upsert_scope_standards,
)

SCOPE_STANDARDS_SET = "proc://uribus/scope/standards/set"
SCOPE_STANDARDS_GET = "proc://uribus/scope/standards/get"
SCOPE_STANDARDS_PROPOSE = "proc://uribus/scope/standards/propose"
SCOPE_SUMMARY = "proc://uribus/scope/summary"
TICKET_PREPROCESS = "proc://uribus/ticket/preprocess"
TICKET_BRIEF_GET = "proc://uribus/ticket/brief/get"
AUDIT_FLUCTUATIONS = "proc://uribus/audit/fluctuations"
TRIZ_BRIDGE = "proc://uribus/triz/bridge"
DECISION_CASCADE = "proc://uribus/decision/cascade"
CONFORMAL_RECALIBRATE = "proc://uribus/conformal/recalibrate"

SCOPE_PREPROCESS_URIBUS_HANDLERS: tuple[str, ...] = (
    SCOPE_STANDARDS_SET,
    SCOPE_STANDARDS_GET,
    SCOPE_STANDARDS_PROPOSE,
    SCOPE_SUMMARY,
    TICKET_PREPROCESS,
    TICKET_BRIEF_GET,
    AUDIT_FLUCTUATIONS,
    TRIZ_BRIDGE,
    DECISION_CASCADE,
    CONFORMAL_RECALIBRATE,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS ticket_briefs (
    ticket_urn TEXT PRIMARY KEY,
    scope_uri TEXT NOT NULL,
    repository TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'unknown',
    anomaly_class TEXT NOT NULL DEFAULT 'none',
    quarantined INTEGER NOT NULL DEFAULT 0,
    brief_json TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    updated_at_us INTEGER NOT NULL,
    last_event_id TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_ticket_briefs_scope_updated
    ON ticket_briefs(scope_uri, updated_at_us);

CREATE TABLE IF NOT EXISTS schema_quarantine (
    quarantine_id TEXT PRIMARY KEY,
    scope_uri TEXT NOT NULL,
    repository TEXT NOT NULL DEFAULT '',
    schema_family TEXT NOT NULL DEFAULT 'unknown',
    reason_code TEXT NOT NULL,
    drift_json TEXT NOT NULL,
    d1_advice_json TEXT,
    created_at_us INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_schema_quarantine_scope_created
    ON schema_quarantine(scope_uri, created_at_us);
"""

_DRIFT_ACTION_OPTIONS: dict[str, str] = {
    "upcast_with_preserved_ext": "Accept upcasted canonical fields and retain extra payload in preserved_extensions.",
    "propose_scope_alias_update": "Propose updating scope field_aliases or state_aliases for recurring foreign fields.",
    "quarantine_and_draft_rule": "Quarantine ambiguous payload and draft a strict schema rule before dispatch.",
    "halt_environment_defect": "Halt execution immediately (fail-closed) due to environment or tool unevaluability.",
    "CLARIFY": "Critical ownership or schema context is missing; ask or inspect before acting.",
    "NO_MATCH": "None of the drift actions fit the current observation.",
}


_ENV_UNEVALUABLE_TOKENS: tuple[str, ...] = (
    "enospc",
    "no space left",
    "docker daemon",
    "sqlite locked",
    "http 503",
    "module not found",
    "unevaluable",
)
_SCHEMA_DRIFT_CODES: frozenset[str] = frozenset(
    {"UNKNOWN_STATE", "MISSING_FAILURE_CLASS", "AMBIGUOUS_EXECUTOR_QUEUE", "MISSING_TICKET_ID"}
)
_ANOMALY_KEYWORD_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("complexity_smuggling", ("smuggl", "bypass complexity")),
    ("scope_creep_drift", ("scope creep", "out-of-scope")),
    ("lint_or_style_regression", ("ruff", "lint", "formatting")),
    ("missing_test_or_unreproduced", ("unreproduced", "missing test")),
    ("duplicate_or_coupling_bloat", ("duplicat", "coupling", "monolith")),
    ("complexity_hotspot", ("complexity", "cyclomatic", "cc >")),
    ("behavioral_test_regression", ("regression", "failing test", "assertionerror", "failed")),
)


def _str_field(mapping: Mapping[str, Any], key: str) -> str:
    """Read a mapping field as string, treating falsy values as empty text."""
    return str(mapping.get(key) or "")


def _extract_anomaly_inputs(envelope: Mapping[str, Any]) -> tuple[str, set[str]]:
    """Normalize lowercased ticket text and drift signal code set from an envelope."""
    canonical = envelope.get("canonical") or {}
    labels = " ".join(str(x) for x in (canonical.get("labels") or ()))
    text = " ".join(
        [
            _str_field(canonical, "title"),
            _str_field(canonical, "description_summary"),
            _str_field(canonical, "reason_code"),
            labels,
        ]
    ).lower()
    drift = list(envelope.get("drift_signals") or ())
    drift_codes = {_str_field(d, "code") for d in drift if isinstance(d, Mapping)}
    return text, drift_codes


def _match_keyword_anomaly(text: str) -> str | None:
    """Match the highest-precedence keyword rule against lowercased ticket text."""
    for anomaly_class, tokens in _ANOMALY_KEYWORD_RULES:
        if any(tok in text for tok in tokens):
            return anomaly_class
    return None


def _resolve_anomaly_class(text: str, drift_codes: set[str]) -> str:
    """Classify ticket anomaly across environment, schema drift, keyword rules, and fallback."""
    if any(tok in text for tok in _ENV_UNEVALUABLE_TOKENS):
        return "environment_or_tool_unevaluable"
    if (drift_codes & _SCHEMA_DRIFT_CODES) or "schema" in text or "strict_v1" in text:
        return "contract_or_schema_drift"
    matched = _match_keyword_anomaly(text)
    if matched is not None:
        return matched
    return "contract_or_schema_drift" if drift_codes else "none"


def _resolve_triz_routing(anomaly_class: str, drift_codes: set[str]) -> tuple[str, str]:
    """Map anomaly class and drift signals to `(triz_mode, recommended_paradigm)`."""
    if anomaly_class == "environment_or_tool_unevaluable":
        return "halt_and_remediate_env", "halt_and_remediate_env"
    if anomaly_class == "lint_or_style_regression":
        return "fast_path", "baseline_direct"
    if anomaly_class != "none" or drift_codes:
        return "triz_lean", "concept_twin_triz"
    return "facts_only", "baseline_direct"


def classify_ticket_anomaly(envelope: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministic $0 9-class anomaly classifier aligned with wellmanifest/uribench."""
    text, drift_codes = _extract_anomaly_inputs(envelope)
    anomaly_class = _resolve_anomaly_class(text, drift_codes)
    triz_mode, paradigm = _resolve_triz_routing(anomaly_class, drift_codes)
    return {
        "anomaly_class": anomaly_class,
        "fail_closed_halt": anomaly_class == "environment_or_tool_unevaluable",
        "triz_mode": triz_mode,
        "recommended_paradigm": paradigm,
    }


def _d1_fallback(drift_signals: list[dict[str, Any]], validation_mode: str, anomaly_class: str) -> str:
    if anomaly_class == "environment_or_tool_unevaluable":
        return "halt_environment_defect"
    codes = {str(d.get("code") or "") for d in drift_signals}
    if validation_mode == "strict_quarantine" and codes & {"UNKNOWN_STATE", "AMBIGUOUS_EXECUTOR_QUEUE", "MISSING_TICKET_ID"}:
        return "quarantine_and_draft_rule"
    if codes & {"UNKNOWN_STATE", "UNMAPPED_FIELDS"}:
        return "propose_scope_alias_update"
    return "upcast_with_preserved_ext"


def _record_drift_teacher_sample(
    conn: Any,
    *,
    scope_uri: str,
    probabilities: Mapping[str, float],
    d1_selected: str,
    llm_escalation: Mapping[str, Any],
    auto_record: bool,
) -> dict[str, Any] | None:
    if conn is None or not auto_record or llm_escalation.get("status") != "escalated":
        return None
    teacher_opt = str(llm_escalation.get("selected_option") or "").strip()
    if teacher_opt not in probabilities:
        return None
    nonconf = max(0.0, min(1.0, 1.0 - float(probabilities[teacher_opt])))
    return record_conformal_calibration_sample(
        conn,
        scope_uri=scope_uri,
        nonconformity=nonconf,
        d1_selected=d1_selected,
        resolved_option=teacher_opt,
        escalated=True,
        source="deepseek_teacher",
    )


def _derive_fit_score(res: Mapping[str, Any]) -> Any:
    explicit = (res.get("answers") or {}).get("confidence_tier")
    if explicit is not None:
        return explicit
    conf = res.get("confidence")
    if isinstance(conf, (int, float)) and not isinstance(conf, bool):
        return str(max(1, min(5, int(round(1.0 + 4.0 * float(conf))))))
    return None


def _conformal_advice(
    res: Mapping[str, Any],
    *,
    scope_uri: str,
    drift_signals: Sequence[Mapping[str, Any]],
    calibration_scores: Sequence[float] | None,
    alpha: float,
    escalate_to_llm: bool,
    conn: Any = None,
    d1_selected: str = "",
    auto_record_teacher_sample: bool = True,
) -> dict[str, Any]:
    """Attach a calibrated conformal set (and optional LLM escalation) to a D1 reply."""
    probabilities = (res.get("probabilities") or {}).get("drift_action")
    if not isinstance(probabilities, Mapping) or not probabilities:
        return {}
    q_hat = split_conformal_quantile(calibration_scores, alpha)
    conformal = build_conformal_set(probabilities, q_hat)
    extra: dict[str, Any] = {"conformal": conformal}
    if escalate_to_llm and conformal.get("escalate"):
        candidates = list(conformal.get("prediction_set") or ()) or list(_DRIFT_ACTION_OPTIONS.keys())
        escalation = escalate_drift_to_deepseek(
            scope_uri=scope_uri,
            drift_signals=drift_signals,
            candidate_options=candidates,
        )
        extra["llm_escalation"] = escalation
        sample = _record_drift_teacher_sample(
            conn,
            scope_uri=scope_uri,
            probabilities=probabilities,
            d1_selected=d1_selected,
            llm_escalation=escalation,
            auto_record=auto_record_teacher_sample,
        )
        if sample is not None:
            extra["calibration_sample"] = sample
    return extra


def advise_drift_with_d1(
    facade: Any,
    ctx: AccessContext,
    *,
    scope_uri: str,
    drift_signals: list[dict[str, Any]],
    context_summary: Mapping[str, Any],
    effective_profile: Mapping[str, Any],
    escalate_to_llm: bool = False,
    calibration_scores: Sequence[float] | None = None,
    alpha: float = 0.10,
    include_confidence_tier: bool = False,
    auto_record_teacher_sample: bool = True,
) -> dict[str, Any]:
    """Ask local Liquid AI D1 (d1:2b) for fast drift handling guidance; fail open on unavailability."""
    from .decision import UrtDecisionAdvisor

    d1_cfg = dict(effective_profile.get("d1_drift_advisor") or {})
    model = str(d1_cfg.get("model") or getattr(facade, "decision_model", "d1:2b"))
    timeout = float(d1_cfg.get("timeout_seconds") or 12.0)
    anomaly_class = str(context_summary.get("anomaly_class") or "none")
    validation_mode = str(effective_profile.get("validation_mode") or "tolerant_upcast")
    fallback_opt = _d1_fallback(drift_signals, validation_mode, anomaly_class)

    if not d1_cfg.get("enabled", True):
        return {
            "status": "disabled",
            "model": model,
            "selected_option": fallback_opt,
            "confidence": None,
            "advisory_only": True,
            "grants_authority": False,
        }

    compact_state = {
        "scope_uri": scope_uri[:160],
        "validation_mode": validation_mode,
        "anomaly_class": anomaly_class,
        "drift_codes": [str(d.get("code") or "") for d in drift_signals[:6]],
        "raw_state": str(context_summary.get("raw_state") or "")[:64],
    }
    questions = [
        {
            "id": "drift_action",
            "type": "choice",
            "question": "How should UriBus handle this ticket schema drift or anomaly without losing data?",
            "options": dict(_DRIFT_ACTION_OPTIONS),
        }
    ]
    if include_confidence_tier:
        questions.append(
            {
                "id": "confidence_tier",
                "type": "score",
                "question": "Rate decision confidence from 1 (low) to 5 (high).",
                "options": ["1", "2", "3", "4", "5"],
            }
        )
    advisor = UrtDecisionAdvisor(
        facade.store,
        facade.registry,
        catalog=facade.catalog,
        allowed_effects=facade.advisory_effects,
        include_mutating_proposals=False,
        model=model,
        transport=getattr(facade, "decision_transport", "oqllm"),
        base_url=getattr(facade, "decision_url", None),
    )
    try:
        res = advisor.decide_choice_questions(
            ctx,
            {
                "model": model,
                "timeout": timeout,
                "offline": True,
                "repository": str(context_summary.get("repository") or "") or None,
                "state": compact_state,
                "questions": questions,
            },
        )
    except Exception as exc:  # noqa: BLE001 - fail-open advisory fallback
        return {
            "status": "fallback",
            "model": model,
            "selected_option": fallback_opt,
            "confidence": None,
            "reason": f"d1_exception:{type(exc).__name__}",
            "advisory_only": True,
            "grants_authority": False,
        }

    conn = getattr(facade.store, "conn", None)
    conformal_extra = _conformal_advice(
        res,
        scope_uri=scope_uri,
        drift_signals=drift_signals,
        calibration_scores=calibration_scores,
        alpha=alpha,
        escalate_to_llm=escalate_to_llm,
        conn=conn,
        d1_selected=str(res.get("selected_option") or ""),
        auto_record_teacher_sample=auto_record_teacher_sample,
    )
    if res.get("status") in {"proposed", "no_match", "clarify", "plan_required"} and res.get("selected_option"):
        advice = {
            "status": "d1_advised",
            "model": res.get("model", model),
            "selected_option": res["selected_option"],
            "confidence": res.get("confidence"),
            "fit_score": _derive_fit_score(res),
            "decision_event_id": res.get("decision_event_id"),
            "elapsed_ms": res.get("elapsed_ms"),
            "advisory_only": True,
            "grants_authority": False,
        }
        advice.update(conformal_extra)
        return advice
    fallback = {
        "status": "fallback",
        "model": res.get("model", model),
        "selected_option": fallback_opt,
        "confidence": None,
        "reason": res.get("reason") or "d1_unavailable",
        "advisory_only": True,
        "grants_authority": False,
    }
    fallback.update(conformal_extra)
    return fallback


def _ticket_urn(canonical: Mapping[str, Any]) -> str:
    explicit = str(canonical.get("ticket_urn") or "").strip()
    if explicit.startswith("urn:ticket:"):
        return explicit
    repo = str(canonical.get("repository") or "").strip()
    tid = str(canonical.get("ticket_id") or "unidentified").strip()
    if repo and "/" in repo:
        owner, name = repo.split("/", 1)
        return f"urn:ticket:{owner}.{name}:{tid}"
    scope_slug = str(canonical.get("scope_uri") or "default").replace("scope://", "").replace("/", ".")
    return f"urn:ticket:{scope_slug}:{tid}"


def preprocess_ticket_context(facade: Any, ctx: AccessContext, args: Mapping[str, Any]) -> dict[str, Any]:
    """Ingest raw ticket payload, apply scope standards, classify anomaly, consult D1 on drift, and store brief."""
    raw_ticket = args.get("ticket") if isinstance(args.get("ticket"), Mapping) else args
    scope_hint = str(args.get("scope_uri") or raw_ticket.get("scope_uri") or "").strip()
    if not scope_hint:
        repo = str(raw_ticket.get("repository") or raw_ticket.get("repo") or "").strip()
        if "/" in repo:
            owner, name = repo.split("/", 1)
            scope_hint = f"scope://github/{owner.lower()}/{name.lower()}"
        else:
            scope_hint = "default"

    profile = resolve_effective_scope_standards(facade.store.conn, scope_hint)
    envelope = upcast_ticket_envelope(raw_ticket, profile, vault=getattr(facade, "vault", None))
    canonical = envelope["canonical"]
    scope_uri = canonical["scope_uri"]
    if scope_uri != scope_hint and scope_hint == "default":
        profile = resolve_effective_scope_standards(facade.store.conn, scope_uri)

    anomaly = classify_ticket_anomaly(envelope)
    drift_signals = envelope["drift_signals"]
    consult_d1 = bool(args.get("consult_d1", True))
    d1_advice: dict[str, Any] | None = None
    if drift_signals and consult_d1:
        d1_advice = advise_drift_with_d1(
            facade,
            ctx,
            scope_uri=scope_uri,
            drift_signals=drift_signals,
            context_summary={
                "anomaly_class": anomaly["anomaly_class"],
                "raw_state": canonical.get("raw_state"),
                "repository": canonical.get("repository"),
            },
            effective_profile=profile,
            escalate_to_llm=bool(args.get("escalate_to_llm", False)),
            auto_record_teacher_sample=bool(args.get("auto_record_teacher_sample", True)),
        )

    ticket_urn = _ticket_urn(canonical)
    now_us = int(time.time() * 1_000_000)
    brief = {
        "schema": TICKET_BRIEF_SCHEMA,
        "ticket_urn": ticket_urn,
        "scope_uri": scope_uri,
        "applied_standard_layers": profile.get("applied_layers", ["default"]),
        "validation_mode": envelope["validation_mode"],
        "quarantined": envelope["quarantined"],
        "canonical": canonical,
        "anomaly": anomaly,
        "drift_signals": drift_signals,
        "d1_advice": d1_advice,
        "preserved_extensions": envelope["preserved_extensions"],
        "envelope_sha256": envelope["content_sha256"],
        "updated_at_us": now_us,
        "advisory_only": True,
        "grants_authority": False,
    }
    brief_sha = _canonical_sha256(brief)
    brief["content_sha256"] = brief_sha
    brief_json = json.dumps(brief, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    with facade.store.conn:
        facade.store.conn.execute(
            """
            INSERT INTO ticket_briefs
                (ticket_urn, scope_uri, repository, state, anomaly_class, quarantined, brief_json, content_sha256, updated_at_us, last_event_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(ticket_urn) DO UPDATE SET
                scope_uri = excluded.scope_uri,
                repository = excluded.repository,
                state = excluded.state,
                anomaly_class = excluded.anomaly_class,
                quarantined = excluded.quarantined,
                brief_json = excluded.brief_json,
                content_sha256 = excluded.content_sha256,
                updated_at_us = excluded.updated_at_us
            """,
            (
                ticket_urn,
                scope_uri,
                canonical["repository"],
                canonical["state"],
                anomaly["anomaly_class"],
                1 if envelope["quarantined"] else 0,
                brief_json,
                brief_sha,
                now_us,
                str(args.get("event_id") or ""),
            ),
        )
        if drift_signals:
            qid = f"q-{hashlib.sha256(f'{ticket_urn}|{brief_sha}'.encode('utf-8')).hexdigest()[:16]}"
            reason_code = str(drift_signals[0].get("code") or "SCHEMA_DRIFT")
            facade.store.conn.execute(
                """
                INSERT OR REPLACE INTO schema_quarantine
                    (quarantine_id, scope_uri, repository, schema_family, reason_code, drift_json, d1_advice_json, created_at_us)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    qid,
                    scope_uri,
                    canonical["repository"],
                    envelope["source_schema"],
                    reason_code,
                    json.dumps(drift_signals, ensure_ascii=False),
                    json.dumps(d1_advice, ensure_ascii=False) if d1_advice else None,
                    now_us,
                ),
            )
    return brief


def _get_ticket_brief(facade: Any, args: Mapping[str, Any]) -> dict[str, Any]:
    ticket_urn = str(args.get("ticket_urn") or "").strip()
    if not ticket_urn:
        raise ValueError("ticket_urn is required")
    row = facade.store.conn.execute(
        "SELECT brief_json FROM ticket_briefs WHERE ticket_urn = ?",
        (ticket_urn,),
    ).fetchone()
    if row is None:
        return {"schema": TICKET_BRIEF_SCHEMA, "found": False, "ticket_urn": ticket_urn, "advisory_only": True, "grants_authority": False}
    doc = json.loads(row[0])
    doc["found"] = True
    return doc


def register_scope_preprocessing_handlers(facade: Any, ctx_resolver: Callable[[Any], AccessContext]) -> None:
    """Register scope standards, ticket preprocessing, and continuous fluctuation audit routes on UriBus."""
    from .uribus_triz_bridge import decision_cascade_advise, triz_bridge_advise

    bus = facade.uribus
    ops_roles = ("ops", "admin", "system")
    read_roles = ("ops", "admin", "system", "assistant")
    discover_roles = ("ops", "admin", "system", "assistant", "node")
    specs: tuple[tuple[str, tuple[str, ...], Any], ...] = (
        (SCOPE_STANDARDS_SET, ops_roles, lambda a, e: upsert_scope_standards(facade.store.conn, dict(a))),
        (SCOPE_STANDARDS_GET, discover_roles, lambda a, e: resolve_effective_scope_standards(facade.store.conn, str(a.get("scope_uri") or "default"))),
        (SCOPE_STANDARDS_PROPOSE, read_roles, lambda a, e: propose_scope_standard_adaptation(facade.store.conn, dict(a))),
        (SCOPE_SUMMARY, discover_roles, lambda a, e: scope_summary(facade, ctx_resolver(e), dict(a))),
        (TICKET_PREPROCESS, read_roles, lambda a, e: preprocess_ticket_context(facade, ctx_resolver(e), dict(a))),
        (TICKET_BRIEF_GET, discover_roles, lambda a, e: _get_ticket_brief(facade, dict(a))),
        (AUDIT_FLUCTUATIONS, discover_roles, lambda a, e: audit_traffic_fluctuations(facade, ctx_resolver(e), dict(a))),
        (TRIZ_BRIDGE, read_roles, lambda a, e: triz_bridge_advise(facade, ctx_resolver(e), dict(a))),
        (DECISION_CASCADE, read_roles, lambda a, e: decision_cascade_advise(facade, ctx_resolver(e), dict(a))),
        (CONFORMAL_RECALIBRATE, read_roles, lambda a, e: recalibrate_scope_conformal_policy(facade.store.conn, dict(a))),
    )
    for uri, roles, handler in specs:
        bus.register_handler(uri, handler, allowed_roles=roles, sensitivity="internal", store_result_in_vault=False)


__all__ = [
    "AUDIT_FLUCTUATIONS",
    "CONFORMAL_RECALIBRATE",
    "CONTINUOUS_AUDIT_SCHEMA",
    "DECISION_CASCADE",
    "SCHEMA",
    "SCOPE_PREPROCESS_URIBUS_HANDLERS",
    "SCOPE_STANDARDS_GET",
    "SCOPE_STANDARDS_PROPOSE",
    "SCOPE_STANDARDS_SET",
    "SCOPE_SUMMARY",
    "TICKET_BRIEF_GET",
    "TICKET_PREPROCESS",
    "TRIZ_BRIDGE",
    "advise_drift_with_d1",
    "audit_traffic_fluctuations",
    "classify_ticket_anomaly",
    "preprocess_ticket_context",
    "register_scope_preprocessing_handlers",
    "scope_summary",
]
