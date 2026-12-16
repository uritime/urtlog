"""UriBus TRIZ failure-bridge and conformal D1 -> DeepSeek decision cascade handlers."""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from .security import AccessContext
from .uribus_conformal_cascade import (
    build_conformal_set,
    escalate_drift_to_deepseek,
    split_conformal_quantile,
)
from .uribus_scope_standards import (
    record_conformal_calibration_sample,
    resolve_conformal_calibration,
    resolve_effective_scope_standards,
)

TRIZ_BRIDGE_SCHEMA = "uritime.uribus.triz-bridge/v1"
DECISION_CASCADE_SCHEMA = "uritime.uribus.decision-cascade/v1"

_TRIZ_SIGNAL_MATRIX: dict[str, dict[str, Any]] = {
    "QUALIFICATION_DRIFT": {
        "recommended_paradigm": "concept_twin_triz",
        "principles": [
            {"id": 10, "name": "Prior Action", "application": "Pre-normalize and classify foreign schemas before dispatch."},
            {"id": 24, "name": "Intermediary", "application": "Route heterogeneous envelopes through UriBus Matryoshka upcaster."},
            {"id": 15, "name": "Dynamics", "application": "Adapt hierarchical scope aliases without modifying immutable safety_floor."},
        ],
    },
    "SCHEMA_DRIFT": {
        "recommended_paradigm": "concept_twin_triz",
        "principles": [
            {"id": 24, "name": "Intermediary", "application": "Losslessly map foreign fields and retain originals in preserved_extensions."},
            {"id": 1, "name": "Segmentation", "application": "Quarantine ambiguous envelopes per scope_uri before queue dispatch."},
            {"id": 10, "name": "Prior Action", "application": "Pre-declare scope aliases and validation mode on UriBus."},
        ],
    },
    "UNKNOWN_STATE": {
        "recommended_paradigm": "concept_twin_triz",
        "principles": [
            {"id": 24, "name": "Intermediary", "application": "Resolve via scope state_aliases and D1 conformal triage."},
            {"id": 35, "name": "Parameter Changes", "application": "Map foreign lifecycle strings to canonical UriBus ticket_state."},
        ],
    },
    "UNMAPPED_FIELDS": {
        "recommended_paradigm": "concept_twin_triz",
        "principles": [
            {"id": 24, "name": "Intermediary", "application": "Preserve unmapped keys in Matryoshka preserved_extensions."},
            {"id": 28, "name": "Mechanics Substitution", "application": "Propose scope field_aliases after recurring occurrences."},
        ],
    },
    "AMBIGUOUS_EXECUTOR_QUEUE": {
        "recommended_paradigm": "pain_5why_rootcause",
        "principles": [
            {"id": 1, "name": "Segmentation", "application": "Separate executor.handler from execution.assigned_to conflicts."},
            {"id": 23, "name": "Feedback", "application": "Emit reconciliation diagnostic instead of guessing an owner."},
        ],
    },
    "MISSING_TICKET_ID": {
        "recommended_paradigm": "pain_5why_rootcause",
        "principles": [
            {"id": 10, "name": "Prior Action", "application": "Enforce fail-closed ticket_id identification at ingest."},
            {"id": 1, "name": "Segmentation", "application": "Quarantine unidentified records before delivery mutation."},
        ],
    },
    "MISSING_FAILURE_CLASS": {
        "recommended_paradigm": "pain_5why_rootcause",
        "principles": [
            {"id": 23, "name": "Feedback", "application": "Classify failed outcomes with deterministic failure taxonomy."},
            {"id": 10, "name": "Prior Action", "application": "Attach failure_class in preflight before retry scheduling."},
        ],
    },
    "TRAFFIC_STORM_SURGE": {
        "recommended_paradigm": "twinstudio_antifixation",
        "principles": [
            {"id": 19, "name": "Periodic Action", "application": "Batch repetitive URI storms behind bounded window thresholds."},
            {"id": 11, "name": "Beforehand Cushioning", "application": "Enforce concurrency caps and per-URI cooldowns."},
        ],
    },
    "PERSISTENT_LONG_TERM_DEGRADATION": {
        "recommended_paradigm": "pain_5why_rootcause",
        "principles": [
            {"id": 23, "name": "Feedback", "application": "Compare 60m vs 24h error windows and recalibrate drift advisor."},
            {"id": 9, "name": "Preliminary Anti-Action", "application": "Defer low-confidence automation to reasoning escalation."},
        ],
    },
    "ENVIRONMENT_UNEVALUABLE": {
        "recommended_paradigm": "halt_and_remediate_env",
        "principles": [
            {"id": 22, "name": "Blessing in Disguise", "application": "Fail-closed halt prevents false regressions during env outage."},
            {"id": 10, "name": "Prior Action", "application": "Remediate missing runtime/ENOSPC/503 dependency before retry."},
        ],
    },
    "COMPLEXITY_SMUGGLING": {
        "recommended_paradigm": "twinstudio_antifixation",
        "principles": [
            {"id": 1, "name": "Segmentation", "application": "Split cohesive responsibilities cleanly instead of helper indirection."},
            {"id": 13, "name": "The Other Way Round", "application": "Measure module-wide complexity instead of single-function CC."},
        ],
    },
    "SCOPE_CREEP_DRIFT": {
        "recommended_paradigm": "concept_twin_facts",
        "principles": [
            {"id": 2, "name": "Taking Out", "application": "Isolate changes strictly to declared allowedPaths."},
            {"id": 1, "name": "Segmentation", "application": "Split unrelated improvements into separate governed tickets."},
        ],
    },
    "PERSISTENT_URI_FAILURE_CLUSTER": {
        "recommended_paradigm": "pain_5why_rootcause",
        "principles": [
            {"id": 1, "name": "Segmentation", "application": "Isolate high-volume failing URI handler from noisy healthy peers."},
            {"id": 23, "name": "Feedback", "application": "Inspect per-URI failure fingerprints and error summaries directly."},
            {"id": 11, "name": "Beforehand Cushioning", "application": "Backoff or quarantine chronic retry loops per actor/reason."},
        ],
    },
    "ELEVATED_URI_CONCENTRATION": {
        "recommended_paradigm": "twinstudio_antifixation",
        "principles": [
            {"id": 19, "name": "Periodic Action", "application": "Batch repetitive control-plane registrations instead of per-cycle bursts."},
            {"id": 2, "name": "Taking Out", "application": "Split high-frequency chatty URIs into dedicated rollup summaries."},
        ],
    },
}

_DEFAULT_TRIZ_PRINCIPLES: list[dict[str, Any]] = [
    {"id": 1, "name": "Segmentation", "application": "Isolate failing component and bound blast radius."},
    {"id": 10, "name": "Prior Action", "application": "Validate preconditions and schema contracts before mutation."},
    {"id": 24, "name": "Intermediary", "application": "Insert an advisory normalization layer on UriBus."},
]


def _resolve_triz_signal(code: str) -> tuple[str, list[dict[str, Any]], str]:
    normalized = code.strip().upper()
    entry = _TRIZ_SIGNAL_MATRIX.get(normalized)
    if entry is not None:
        return "builtin_matrix", [dict(p) for p in entry["principles"]], str(entry["recommended_paradigm"])
    try:
        from uripot_triz import standard as triz_std

        bridged = triz_std.bridge_signal(normalized)
        principles = [
            {
                "id": p.get("id"),
                "name": p.get("name_en") or p.get("name_pl") or str(p.get("id")),
                "application": p.get("software_pattern") or p.get("summary_pl") or "",
            }
            for p in (bridged.get("principles") or ())
            if isinstance(p, Mapping)
        ]
        if principles:
            return "uripot_triz", principles, str(bridged.get("recommended_paradigm") or "concept_twin_triz")
    except Exception:  # noqa: BLE001 - optional enrichment; fail open to built-in matrix
        pass
    return "fallback_matrix", [dict(p) for p in _DEFAULT_TRIZ_PRINCIPLES], "concept_twin_triz"


def _parse_optional_alpha(raw_alpha: Any) -> float | None:
    if raw_alpha is None:
        return None
    if isinstance(raw_alpha, bool):
        raise ValueError("alpha must be a float strictly between 0.0 and 1.0")
    try:
        val = float(raw_alpha)
    except (TypeError, ValueError):
        raise ValueError("alpha must be a float strictly between 0.0 and 1.0") from None
    if not (0.0 < val < 1.0):
        raise ValueError("alpha must be strictly between 0.0 and 1.0")
    return val


def _apply_explicit_alpha(
    calibration: dict[str, Any],
    explicit_alpha: float | None,
    scores: Sequence[float] | None,
) -> dict[str, Any]:
    if explicit_alpha is None or abs(explicit_alpha - float(calibration["alpha"])) < 1e-12:
        return calibration
    updated = dict(calibration)
    updated["alpha"] = explicit_alpha
    if scores:
        updated["q_hat"] = split_conformal_quantile(scores, alpha=explicit_alpha)
    return updated


def _consult_triz_d1_advisor(
    facade: Any,
    ctx: AccessContext,
    *,
    code: str,
    scope_uri: str,
    recommended_paradigm: str,
    principles: Sequence[Mapping[str, Any]],
    q_hat: float,
    timeout_seconds: float,
) -> tuple[dict[str, Any], dict[str, float] | None, dict[str, Any] | None]:
    """Run fail-open advisory D1 choice selection across TRIZ inventive principles."""
    from .decision import UrtDecisionAdvisor

    options = {str(p["id"]): f"{p['name']}: {p['application']}" for p in principles if p.get("id") is not None}
    options["CLARIFY"] = "Signal requires additional context before choosing a TRIZ principle."
    options["NO_MATCH"] = "None of the listed TRIZ principles apply."
    model_name = getattr(facade, "decision_model", "d1:2b")
    advisor = UrtDecisionAdvisor(
        facade.store,
        facade.registry,
        catalog=facade.catalog,
        allowed_effects=facade.advisory_effects,
        include_mutating_proposals=False,
        model=model_name,
        transport=getattr(facade, "decision_transport", "oqllm"),
        base_url=getattr(facade, "decision_url", None),
    )
    try:
        res = advisor.decide_choice_questions(
            ctx,
            {
                "model": model_name,
                "timeout": timeout_seconds,
                "offline": True,
                "state": {"code": code, "scope_uri": scope_uri[:160], "recommended_paradigm": recommended_paradigm},
                "questions": [
                    {
                        "id": "triz_principle",
                        "type": "choice",
                        "question": f"Select the best TRIZ inventive principle for {code}.",
                        "options": options,
                    }
                ],
            },
        )
    except Exception as exc:  # noqa: BLE001 - fail-open advisory fallback
        return {"status": "fallback", "reason": f"d1_exception:{type(exc).__name__}"}, None, None

    probs_raw = (res.get("probabilities") or {}).get("triz_principle")
    advice = {
        "status": "d1_advised" if res.get("selected_option") else "fallback",
        "selected_option": res.get("selected_option"),
        "confidence": res.get("confidence"),
    }
    if isinstance(probs_raw, Mapping) and probs_raw:
        probabilities = {str(k): float(v) for k, v in probs_raw.items()}
        return advice, probabilities, build_conformal_set(probabilities, q_hat)
    return advice, None, None


def triz_bridge_advise(facade: Any, ctx: AccessContext, args: Mapping[str, Any]) -> dict[str, Any]:
    """Resolve TRIZ inventive principles and optional conformal D1->DeepSeek advice for a drift/signal code."""
    from .approval_receipts import assert_secret_free

    if not isinstance(args, Mapping):
        raise ValueError("arguments must be a mapping")
    assert_secret_free(dict(args), "triz_bridge")

    code = str(args.get("code") or "").strip()
    if not code:
        raise ValueError("code must be a non-empty string")
    scope_uri = str(args.get("scope_uri") or "default").strip() or "default"
    high_stakes = bool(args.get("high_stakes", False))
    explicit_alpha = _parse_optional_alpha(args.get("alpha"))

    source, principles, recommended_paradigm = _resolve_triz_signal(code)
    calibration = resolve_conformal_calibration(facade.store.conn, scope_uri, high_stakes=high_stakes)
    stored_scores: Sequence[float] | None = None
    if explicit_alpha is not None and not calibration["cold_start"] and calibration.get("source_scope_uri"):
        stored_scores = [
            float(r[0])
            for r in facade.store.conn.execute(
                "SELECT nonconformity FROM conformal_calibration_samples WHERE scope_uri = ? ORDER BY created_at_us DESC LIMIT 500",
                (calibration["source_scope_uri"],),
            ).fetchall()
        ]
    calibration = _apply_explicit_alpha(calibration, explicit_alpha, stored_scores)
    q_hat = float(calibration["q_hat"])

    conformal: dict[str, Any] | None = None
    d1_advice: dict[str, Any] | None = None
    llm_escalation: dict[str, Any] | None = None
    probabilities: dict[str, float] | None = None

    raw_probs = args.get("probabilities")
    if isinstance(raw_probs, Mapping) and raw_probs:
        probabilities = {str(k): float(v) for k, v in raw_probs.items()}
        conformal = build_conformal_set(probabilities, q_hat)
    elif bool(args.get("consult_d1", False)):
        d1_advice, probabilities, conformal = _consult_triz_d1_advisor(
            facade,
            ctx,
            code=code,
            scope_uri=scope_uri,
            recommended_paradigm=recommended_paradigm,
            principles=principles,
            q_hat=q_hat,
            timeout_seconds=float(args.get("timeout_seconds") or 8.0),
        )

    if conformal is not None and conformal.get("escalate") and bool(args.get("escalate_to_llm", False)):
        candidates = list(conformal.get("prediction_set") or ()) or [str(p["id"]) for p in principles] + ["CLARIFY"]
        llm_escalation = escalate_drift_to_deepseek(
            scope_uri=scope_uri,
            drift_signals=[{"code": code}],
            candidate_options=candidates,
        )

    calibration_sample = _maybe_record_cascade_sample(
        facade.store.conn,
        scope_uri=scope_uri,
        args=args,
        probabilities=probabilities,
        advice=d1_advice or {},
        conformal=conformal,
        llm_escalation=llm_escalation,
    )

    return {
        "schema": TRIZ_BRIDGE_SCHEMA,
        "code": code,
        "source": source,
        "scope_uri": scope_uri,
        "recommended_paradigm": recommended_paradigm,
        "principles": principles,
        "calibration": calibration,
        "conformal": conformal,
        "d1_advice": d1_advice,
        "llm_escalation": llm_escalation,
        "calibration_sample": calibration_sample,
        "authority": "ADVISORY",
        "advisory_only": True,
        "grants_authority": False,
        "grants_merge_authority": False,
        "grants_lease_authority": False,
    }


def _maybe_record_cascade_sample(
    conn: Any,
    *,
    scope_uri: str,
    args: Mapping[str, Any],
    probabilities: Mapping[str, float] | None,
    advice: Mapping[str, Any],
    conformal: Mapping[str, Any] | None,
    llm_escalation: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if not probabilities:
        return None
    outcome = args.get("record_calibration_outcome")
    if isinstance(outcome, Mapping):
        resolved_opt = str(outcome.get("resolved_option") or "").strip()
        if resolved_opt in probabilities:
            nonconf = max(0.0, min(1.0, 1.0 - float(probabilities[resolved_opt])))
            return record_conformal_calibration_sample(
                conn,
                scope_uri=scope_uri,
                nonconformity=nonconf,
                d1_selected=str(advice.get("selected_option") or ""),
                resolved_option=resolved_opt,
                escalated=bool(conformal and conformal.get("escalate")),
                source="decision_cascade",
            )
    if (
        bool(args.get("auto_record_teacher_sample", True))
        and isinstance(llm_escalation, Mapping)
        and llm_escalation.get("status") == "escalated"
    ):
        teacher_opt = str(llm_escalation.get("selected_option") or "").strip()
        if teacher_opt in probabilities:
            nonconf = max(0.0, min(1.0, 1.0 - float(probabilities[teacher_opt])))
            return record_conformal_calibration_sample(
                conn,
                scope_uri=scope_uri,
                nonconformity=nonconf,
                d1_selected=str(advice.get("selected_option") or ""),
                resolved_option=teacher_opt,
                escalated=True,
                source="deepseek_teacher",
            )
    return None


def decision_cascade_advise(facade: Any, ctx: AccessContext, args: Mapping[str, Any]) -> dict[str, Any]:
    """Run calibrated D1 singleton-accept vs DeepSeek-1017 escalation cascade and optional sample recording."""
    from .approval_receipts import assert_secret_free
    from .uribus_ticket_preprocess import advise_drift_with_d1

    if not isinstance(args, Mapping):
        raise ValueError("arguments must be a mapping")
    assert_secret_free(dict(args), "decision_cascade")

    scope_uri = str(args.get("scope_uri") or "default").strip() or "default"
    high_stakes = bool(args.get("high_stakes", False))
    explicit_alpha = _parse_optional_alpha(args.get("alpha"))
    escalate_to_llm = bool(args.get("escalate_to_llm", True))

    profile = resolve_effective_scope_standards(facade.store.conn, scope_uri)
    calibration = resolve_conformal_calibration(facade.store.conn, scope_uri, high_stakes=high_stakes)
    stored_scores: Sequence[float] | None = None
    if not calibration["cold_start"] and calibration.get("source_scope_uri"):
        stored_scores = [
            float(r[0])
            for r in facade.store.conn.execute(
                "SELECT nonconformity FROM conformal_calibration_samples WHERE scope_uri = ? ORDER BY created_at_us DESC LIMIT 500",
                (calibration["source_scope_uri"],),
            ).fetchall()
        ]
    calibration = _apply_explicit_alpha(calibration, explicit_alpha, stored_scores)
    q_hat = float(calibration["q_hat"])
    effective_alpha = float(calibration["alpha"])

    raw_signals = args.get("drift_signals")
    drift_signals = [dict(s) for s in raw_signals if isinstance(s, Mapping)] if isinstance(raw_signals, (list, tuple)) else []
    context_summary = dict(args.get("context_summary") or {}) if isinstance(args.get("context_summary"), Mapping) else {}

    conformal: dict[str, Any] | None = None
    llm_escalation: dict[str, Any] | None = None
    advice: dict[str, Any]
    probabilities: dict[str, float] | None = None

    raw_probs = args.get("probabilities")
    if isinstance(raw_probs, Mapping) and raw_probs:
        probabilities = {str(k): float(v) for k, v in raw_probs.items()}
        conformal = build_conformal_set(probabilities, q_hat)
        d1_selected = conformal["prediction_set"][0] if conformal["prediction_set"] else "CLARIFY"
        advice = {
            "status": "d1_advised",
            "model": str(args.get("model") or "d1:2b"),
            "selected_option": d1_selected,
            "conformal": conformal,
            "advisory_only": True,
            "grants_authority": False,
        }
        if escalate_to_llm and conformal["escalate"]:
            candidates = list(conformal["prediction_set"]) or list(probabilities.keys())
            llm_escalation = escalate_drift_to_deepseek(
                scope_uri=scope_uri,
                drift_signals=drift_signals,
                candidate_options=candidates,
            )
            advice["llm_escalation"] = llm_escalation
    else:
        scores_for_d1 = list(stored_scores) if stored_scores else [q_hat]
        advice = advise_drift_with_d1(
            facade,
            ctx,
            scope_uri=scope_uri,
            drift_signals=drift_signals,
            context_summary=context_summary,
            effective_profile=profile,
            escalate_to_llm=escalate_to_llm,
            calibration_scores=scores_for_d1,
            alpha=effective_alpha,
        )
        conformal = advice.get("conformal") if isinstance(advice.get("conformal"), dict) else None
        llm_escalation = advice.get("llm_escalation") if isinstance(advice.get("llm_escalation"), dict) else None

    recorded_sample = _maybe_record_cascade_sample(
        facade.store.conn,
        scope_uri=scope_uri,
        args=args,
        probabilities=probabilities,
        advice=advice,
        conformal=conformal,
        llm_escalation=llm_escalation,
    )

    return {
        "schema": DECISION_CASCADE_SCHEMA,
        "scope_uri": scope_uri,
        "calibration": calibration,
        "conformal": conformal,
        "advice": advice,
        "llm_escalation": llm_escalation,
        "recorded_sample": recorded_sample,
        "authority": "ADVISORY",
        "advisory_only": True,
        "grants_authority": False,
        "grants_merge_authority": False,
        "grants_lease_authority": False,
    }


__all__ = [
    "DECISION_CASCADE_SCHEMA",
    "TRIZ_BRIDGE_SCHEMA",
    "decision_cascade_advise",
    "triz_bridge_advise",
]
