"""Hierarchical wellmanifest/scope standards registry and Matryoshka ticket upcaster."""
from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import sqlite3
import time
from collections.abc import Sequence
from typing import Any, Mapping

from .uribus_conformal_cascade import build_conformal_set, split_conformal_quantile
from .uribus_vocabulary import _classify as _vocab_classify

SCOPE_STANDARDS_SCHEMA = "uritime.uribus.scope-standards/v1"
SCOPE_STANDARDS_PROPOSAL_SCHEMA = "uritime.uribus.scope-standard-proposal/v1"
CONFORMAL_RECALIBRATION_SCHEMA = "uritime.uribus.conformal-recalibration/v1"
TICKET_ENVELOPE_SCHEMA = "uritime.uribus.ticket-envelope/v1"
TICKET_BRIEF_SCHEMA = "uritime.uribus.ticket-brief/v1"

SCOPE_URI_RE = re.compile(
    r"^scope://[a-z0-9][a-z0-9.-]{0,62}/[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9-]{0,62}(?:/[a-z0-9][a-z0-9-]{0,62}){0,2}$"
)
_LAYER_SCOPE_RE = re.compile(
    r"^scope://[a-z0-9][a-z0-9.-]{0,62}(?:/[a-z0-9][a-z0-9-]{0,62}){0,4}$"
)
VALIDATION_MODES = frozenset({"observe_only", "tolerant_upcast", "strict_quarantine"})
MAX_INLINE_ATTACHMENT_BYTES = 4096
_DEFAULT_PREPROCESS_STEPS = ("upcast", "attachment_pin", "anomaly_classify", "triz_brief")
_DEFAULT_STATE_ALIASES: dict[str, str] = {
    "cancelled": "canceled",
    "completed": "done",
    "closed": "done",
    "active": "in_progress",
    "pending": "open",
}
_DEFAULT_THRESHOLDS: dict[str, Any] = {
    "short_window_minutes": 60,
    "long_window_hours": 24,
    "baseline_ratio_alert": 2.0,
    "storm_share_alert": 0.5,
    "quarantine_rate_alert": 0.05,
    "min_samples": 5,
    "uri_failure_cluster_alert": 25,
    "uri_concentration_alert": 0.30,
}
_DEFAULT_D1_ADVISOR: dict[str, Any] = {
    "enabled": True,
    "model": "d1:2b",
    "min_confidence": 0.55,
    "timeout_seconds": 8.0,
}
_DEFAULT_CONFORMAL_POLICY: dict[str, Any] = {
    "default_alpha": 0.10,
    "contract_alpha": 0.05,
    "min_calibration_samples": 30,
    "cold_start_q_hat": 0.35,
    "inherit_org_calibration": True,
}
_AUTO_APPLY_TIERS = frozenset({"workspace", "user"})
_AUTO_APPLY_MIN_OCCURRENCES = 5
_PATCH_KEYS = (
    "validation_mode",
    "field_aliases",
    "state_aliases",
    "preprocessing_steps",
    "anomaly_thresholds",
    "d1_drift_advisor",
    "conformal_policy",
    "custom_rules",
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS scope_standards_profiles (
    scope_uri TEXT PRIMARY KEY,
    profile_json TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    updated_at_us INTEGER NOT NULL,
    last_event_id TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_scope_standards_updated
    ON scope_standards_profiles(updated_at_us);

CREATE TABLE IF NOT EXISTS scope_standard_proposals (
    proposal_id TEXT PRIMARY KEY,
    scope_uri TEXT NOT NULL,
    tier TEXT NOT NULL,
    status TEXT NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 1,
    d1_singleton INTEGER NOT NULL DEFAULT 0,
    patch_json TEXT NOT NULL,
    rationale TEXT NOT NULL DEFAULT '',
    applied_sha256 TEXT NOT NULL DEFAULT '',
    created_at_us INTEGER NOT NULL,
    updated_at_us INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scope_standard_proposals_scope_status
    ON scope_standard_proposals(scope_uri, status, updated_at_us);

CREATE TABLE IF NOT EXISTS conformal_calibration_samples (
    sample_id TEXT PRIMARY KEY,
    scope_uri TEXT NOT NULL,
    nonconformity REAL NOT NULL,
    d1_selected TEXT NOT NULL DEFAULT '',
    resolved_option TEXT NOT NULL DEFAULT '',
    escalated INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT 'cascade',
    created_at_us INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_conformal_calibration_scope_created
    ON conformal_calibration_samples(scope_uri, created_at_us);
"""


def _canonical_sha256(obj: Any) -> str:
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _immutable_safety_floor() -> dict[str, Any]:
    from .contracts import IMMUTABLE_FORBIDDEN_URI_PATTERNS

    return {
        "bus_grants_authority": False,
        "grants_merge_authority": False,
        "grants_lease_authority": False,
        "forbidden_uri_patterns": list(IMMUTABLE_FORBIDDEN_URI_PATTERNS),
    }


def scope_ancestry(scope_uri: str) -> list[str]:
    """Validate a scope:// or default layer URI and return ordered inheritance layers."""
    clean = str(scope_uri or "").strip()
    if clean == "default":
        return ["default"]
    if not _LAYER_SCOPE_RE.fullmatch(clean):
        raise ValueError(f"invalid scope_uri {scope_uri!r}; expected scope://<domain>/<org>/<project>[/<ws>[/<user>]]")
    parts = clean[len("scope://") :].split("/")
    layers = ["default"]
    acc = "scope://"
    for idx, seg in enumerate(parts):
        acc = f"{acc}{seg}" if idx == 0 else f"{acc}/{seg}"
        layers.append(acc)
    return layers


def scope_tier(scope_uri: str) -> str:
    """Return the governance tier of a scope URI."""
    depth = len(scope_ancestry(scope_uri))
    tiers = ("default", "domain", "org", "project", "workspace", "user")
    return tiers[min(depth - 1, len(tiers) - 1)]


def default_scope_standards(scope_uri: str = "default") -> dict[str, Any]:
    """Return baseline configurable standards profile with immutable safety floor."""
    layers = scope_ancestry(scope_uri)
    return {
        "schema": SCOPE_STANDARDS_SCHEMA,
        "scope_uri": layers[-1],
        "validation_mode": "tolerant_upcast",
        "field_aliases": {},
        "state_aliases": dict(_DEFAULT_STATE_ALIASES),
        "preprocessing_steps": list(_DEFAULT_PREPROCESS_STEPS),
        "anomaly_thresholds": dict(_DEFAULT_THRESHOLDS),
        "d1_drift_advisor": dict(_DEFAULT_D1_ADVISOR),
        "conformal_policy": dict(_DEFAULT_CONFORMAL_POLICY),
        "custom_rules": [],
        "applied_layers": ["default"],
        "safety_floor": _immutable_safety_floor(),
    }


def _validate_dict_str_str(raw: Any, label: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ValueError(f"{label} must be a mapping")
    out: dict[str, str] = {}
    for k, v in raw.items():
        ks = str(k).strip()
        vs = str(v).strip()
        if not ks or not vs or len(ks) > 120 or len(vs) > 120:
            raise ValueError(f"{label} entries must be bounded non-empty strings")
        out[ks] = vs
    return out


def _validate_safety_floor_mapping(raw_floor: Any, immutable_patterns: Any) -> None:
    """Ensure safety_floor does not re-enable authority or drop immutable forbidden URI patterns."""
    if not isinstance(raw_floor, Mapping):
        raise ValueError("safety_floor must be a mapping")
    for flag in ("bus_grants_authority", "grants_merge_authority", "grants_lease_authority"):
        if flag in raw_floor and raw_floor[flag] is not False:
            raise ValueError(f"immutable safety_floor.{flag} must remain False")
    if "forbidden_uri_patterns" in raw_floor:
        supplied = {str(p) for p in (raw_floor.get("forbidden_uri_patterns") or ())}
        if not set(immutable_patterns).issubset(supplied):
            raise ValueError("cannot remove immutable forbidden_uri_patterns from safety_floor")


def _validate_safety_floor(raw: Mapping[str, Any], immutable_patterns: Any) -> None:
    """Validate that a scope standards profile cannot grant authority or weaken safety_floor."""
    if any(raw.get(flag) is True for flag in ("bus_grants_authority", "grants_merge_authority", "grants_lease_authority")):
        raise ValueError("scope standards cannot grant bus, merge, or lease authority")
    if raw.get("safety_floor") is not None:
        _validate_safety_floor_mapping(raw["safety_floor"], immutable_patterns)


def _validate_validation_mode(raw_mode: Any) -> str:
    mode = str(raw_mode).strip()
    if mode not in VALIDATION_MODES:
        raise ValueError(f"validation_mode must be one of {sorted(VALIDATION_MODES)}")
    return mode


def _validate_preprocessing_steps(steps: Any) -> list[str]:
    if not isinstance(steps, (list, tuple)) or not steps:
        raise ValueError("preprocessing_steps must be a non-empty list")
    return [str(s).strip() for s in steps if str(s).strip()][:16]


def _validate_anomaly_thresholds(thr: Any) -> dict[str, Any]:
    if not isinstance(thr, Mapping):
        raise ValueError("anomaly_thresholds must be a mapping")
    cleaned_thr: dict[str, Any] = {}
    for k, v in thr.items():
        if k not in _DEFAULT_THRESHOLDS:
            raise ValueError(f"unsupported anomaly threshold {k!r}")
        if isinstance(v, bool) or not isinstance(v, (int, float)) or float(v) <= 0:
            raise ValueError(f"anomaly_thresholds.{k} must be > 0")
        cleaned_thr[k] = int(v) if isinstance(_DEFAULT_THRESHOLDS[k], int) else float(v)
    return cleaned_thr


def _validate_d1_bounds(d1: Mapping[str, Any], d1_out: dict[str, Any]) -> None:
    if "min_confidence" in d1:
        conf = float(d1["min_confidence"])
        if not 0.0 <= conf <= 1.0:
            raise ValueError("d1_drift_advisor.min_confidence must be in [0.0, 1.0]")
        d1_out["min_confidence"] = conf
    if "timeout_seconds" in d1:
        tout = float(d1["timeout_seconds"])
        if not 0.5 <= tout <= 30.0:
            raise ValueError("d1_drift_advisor.timeout_seconds must be in [0.5, 30.0]")
        d1_out["timeout_seconds"] = tout


def _validate_d1_drift_advisor(d1: Any, decision_models: Any) -> dict[str, Any]:
    if not isinstance(d1, Mapping):
        raise ValueError("d1_drift_advisor must be a mapping")
    d1_out: dict[str, Any] = {}
    if "enabled" in d1:
        if not isinstance(d1["enabled"], bool):
            raise ValueError("d1_drift_advisor.enabled must be boolean")
        d1_out["enabled"] = d1["enabled"]
    if "model" in d1:
        model = str(d1["model"] or "").strip()
        if model not in decision_models:
            raise ValueError(f"d1_drift_advisor.model must be one of {sorted(decision_models)}")
        d1_out["model"] = model
    _validate_d1_bounds(d1, d1_out)
    return d1_out


def _validate_conformal_alpha(cp: Mapping[str, Any], cp_out: dict[str, Any]) -> None:
    for alpha_key in ("default_alpha", "contract_alpha"):
        if alpha_key not in cp:
            continue
        if isinstance(cp[alpha_key], bool):
            raise ValueError(f"conformal_policy.{alpha_key} must be a float")
        alpha_val = float(cp[alpha_key])
        if not 0.0 < alpha_val <= 0.5:
            raise ValueError(f"conformal_policy.{alpha_key} must be in (0.0, 0.5]")
        cp_out[alpha_key] = alpha_val


def _validate_conformal_scalars(cp: Mapping[str, Any], cp_out: dict[str, Any]) -> None:
    if "min_calibration_samples" in cp:
        mcs = cp["min_calibration_samples"]
        if isinstance(mcs, bool) or not isinstance(mcs, int) or mcs < 1:
            raise ValueError("conformal_policy.min_calibration_samples must be an int >= 1")
        cp_out["min_calibration_samples"] = mcs
    if "cold_start_q_hat" in cp:
        if isinstance(cp["cold_start_q_hat"], bool):
            raise ValueError("conformal_policy.cold_start_q_hat must be a float")
        q_val = float(cp["cold_start_q_hat"])
        if not 0.0 <= q_val <= 1.0:
            raise ValueError("conformal_policy.cold_start_q_hat must be in [0.0, 1.0]")
        cp_out["cold_start_q_hat"] = q_val


def _validate_conformal_policy(cp: Any) -> dict[str, Any]:
    if not isinstance(cp, Mapping):
        raise ValueError("conformal_policy must be a mapping")
    cp_out: dict[str, Any] = {}
    _validate_conformal_alpha(cp, cp_out)
    _validate_conformal_scalars(cp, cp_out)
    if "inherit_org_calibration" in cp:
        if not isinstance(cp["inherit_org_calibration"], bool):
            raise ValueError("conformal_policy.inherit_org_calibration must be boolean")
        cp_out["inherit_org_calibration"] = cp["inherit_org_calibration"]
    for extra_k in cp:
        if extra_k not in _DEFAULT_CONFORMAL_POLICY:
            raise ValueError(f"unsupported conformal_policy key {extra_k!r}")
    return cp_out


def _validate_custom_rules(rules: Any) -> list[dict[str, Any]]:
    if not isinstance(rules, (list, tuple)) or len(rules) > 64:
        raise ValueError("custom_rules must be a list of at most 64 rules")
    return [copy.deepcopy(dict(r) if isinstance(r, Mapping) else {"rule": str(r)}) for r in rules]


def validate_scope_standards_profile(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalize a scope standards configuration fail-closed."""
    from .approval_receipts import assert_secret_free
    from .contracts import IMMUTABLE_FORBIDDEN_URI_PATTERNS
    from .decision import DECISION_MODELS

    if not isinstance(raw, Mapping):
        raise ValueError("scope standards profile must be a mapping")
    assert_secret_free(dict(raw), "scope_standards")

    scope_uri = str(raw.get("scope_uri") or "").strip()
    scope_ancestry(scope_uri)

    schema_val = str(raw.get("schema") or SCOPE_STANDARDS_SCHEMA).strip()
    if schema_val != SCOPE_STANDARDS_SCHEMA:
        raise ValueError(f"schema must be {SCOPE_STANDARDS_SCHEMA!r}")

    _validate_safety_floor(raw, IMMUTABLE_FORBIDDEN_URI_PATTERNS)

    out: dict[str, Any] = {"schema": SCOPE_STANDARDS_SCHEMA, "scope_uri": scope_uri}
    for key in ("field_aliases", "state_aliases"):
        if key in raw:
            out[key] = _validate_dict_str_str(raw[key], key)

    non_none_validators = (
        ("validation_mode", _validate_validation_mode),
        ("preprocessing_steps", _validate_preprocessing_steps),
        ("anomaly_thresholds", _validate_anomaly_thresholds),
        ("d1_drift_advisor", lambda v: _validate_d1_drift_advisor(v, DECISION_MODELS)),
        ("conformal_policy", _validate_conformal_policy),
        ("custom_rules", _validate_custom_rules),
    )
    for key, validator in non_none_validators:
        if key in raw and raw[key] is not None:
            out[key] = validator(raw[key])

    out["safety_floor"] = _immutable_safety_floor()
    return out


def upsert_scope_standards(
    conn: sqlite3.Connection,
    raw: Mapping[str, Any],
    *,
    last_event_id: str = "",
) -> dict[str, Any]:
    """Validate and persist a scope standards layer into SQLite."""
    normalized = validate_scope_standards_profile(raw)
    digest = _canonical_sha256(normalized)
    now_us = int(time.time() * 1_000_000)
    payload = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    with conn:
        conn.execute(
            """
            INSERT INTO scope_standards_profiles (scope_uri, profile_json, content_sha256, updated_at_us, last_event_id)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(scope_uri) DO UPDATE SET
                profile_json = excluded.profile_json,
                content_sha256 = excluded.content_sha256,
                updated_at_us = excluded.updated_at_us,
                last_event_id = excluded.last_event_id
            """,
            (normalized["scope_uri"], payload, digest, now_us, last_event_id),
        )
    return resolve_effective_scope_standards(conn, normalized["scope_uri"])


def resolve_effective_scope_standards(conn: sqlite3.Connection, scope_uri: str) -> dict[str, Any]:
    """Merge hierarchical standards from default -> domain -> org -> project -> workspace -> user."""
    layers = scope_ancestry(scope_uri)
    effective = default_scope_standards(scope_uri)
    placeholders = ",".join("?" for _ in layers)
    rows = {
        row[0]: json.loads(row[1])
        for row in conn.execute(
            f"SELECT scope_uri, profile_json FROM scope_standards_profiles WHERE scope_uri IN ({placeholders})",
            layers,
        ).fetchall()
    }
    applied: list[str] = ["default"]
    for layer in layers:
        patch = rows.get(layer)
        if not patch:
            continue
        if layer not in applied:
            applied.append(layer)
        for dict_key in ("field_aliases", "state_aliases", "anomaly_thresholds", "d1_drift_advisor", "conformal_policy"):
            if isinstance(patch.get(dict_key), Mapping):
                effective[dict_key].update(patch[dict_key])
        for scalar_key in ("validation_mode", "preprocessing_steps"):
            if patch.get(scalar_key) is not None:
                effective[scalar_key] = copy.deepcopy(patch[scalar_key])
        if isinstance(patch.get("custom_rules"), list):
            effective["custom_rules"].extend(copy.deepcopy(patch["custom_rules"]))
    effective["scope_uri"] = layers[-1]
    effective["applied_layers"] = applied
    effective["safety_floor"] = _immutable_safety_floor()
    effective["content_sha256"] = _canonical_sha256(effective)
    return effective


def resolve_conformal_calibration(
    conn: sqlite3.Connection,
    scope_uri: str,
    *,
    calibration_scores_by_scope: Mapping[str, Sequence[float]] | None = None,
    high_stakes: bool = False,
) -> dict[str, Any]:
    """Resolve conformal quantile for a scope with org-level cold-start inheritance."""
    layers = scope_ancestry(scope_uri)
    effective = resolve_effective_scope_standards(conn, scope_uri)
    policy = dict(effective.get("conformal_policy") or _DEFAULT_CONFORMAL_POLICY)
    alpha = float(policy["contract_alpha"] if high_stakes else policy["default_alpha"])
    min_samples = int(policy["min_calibration_samples"])
    cold_start_q_hat = float(policy["cold_start_q_hat"])
    inherit_org = bool(policy["inherit_org_calibration"])

    scores_map: Mapping[str, Sequence[float]] | None = calibration_scores_by_scope
    target_scope = layers[-1]
    candidate_layers = [target_scope]
    if inherit_org and len(layers) > 3:
        # Walk project -> org ancestors (indices 3, 2) without leaking across orgs or default
        candidate_layers.extend(reversed(layers[2:-1]))

    def _layer_scores(layer_uri: str) -> list[float]:
        if scores_map is not None:
            return [float(s) for s in (scores_map.get(layer_uri) or ())]
        rows = conn.execute(
            "SELECT nonconformity FROM conformal_calibration_samples WHERE scope_uri = ? ORDER BY created_at_us DESC LIMIT 500",
            (layer_uri,),
        ).fetchall()
        return [float(r[0]) for r in rows]

    local_scores = _layer_scores(target_scope)
    for candidate in candidate_layers:
        cand_scores = local_scores if candidate == target_scope else _layer_scores(candidate)
        if len(cand_scores) >= min_samples:
            q_hat = split_conformal_quantile(cand_scores, alpha=alpha)
            return {
                "scope_uri": target_scope,
                "source_scope_uri": candidate,
                "inherited_from_org": candidate != target_scope and scope_tier(candidate) == "org",
                "cold_start": False,
                "alpha": alpha,
                "sample_count": len(cand_scores),
                "q_hat": q_hat,
            }

    return {
        "scope_uri": target_scope,
        "source_scope_uri": None,
        "inherited_from_org": False,
        "cold_start": True,
        "alpha": alpha,
        "sample_count": len(local_scores),
        "q_hat": cold_start_q_hat,
    }


def record_conformal_calibration_sample(
    conn: sqlite3.Connection,
    *,
    scope_uri: str,
    nonconformity: float,
    d1_selected: str = "",
    resolved_option: str = "",
    escalated: bool = False,
    source: str = "cascade",
    sample_id: str | None = None,
) -> dict[str, Any]:
    """Persist one observed nonconformity sample for closed-loop split-conformal calibration."""
    from .approval_receipts import assert_secret_free

    layers = scope_ancestry(scope_uri)
    canonical_scope = layers[-1]
    if isinstance(nonconformity, bool) or not isinstance(nonconformity, (int, float)):
        raise ValueError("nonconformity must be a finite float in [0.0, 1.0]")
    score = float(nonconformity)
    if not math.isfinite(score) or not 0.0 <= score <= 1.0:
        raise ValueError("nonconformity must be in [0.0, 1.0]")

    d1_str = str(d1_selected or "").strip()[:120]
    res_str = str(resolved_option or "").strip()[:120]
    src_str = str(source or "cascade").strip()[:64] or "cascade"
    assert_secret_free(
        {"scope_uri": canonical_scope, "d1_selected": d1_str, "resolved_option": res_str, "source": src_str},
        "conformal_sample",
    )
    now_us = int(time.time() * 1_000_000)
    sid = str(sample_id or "").strip() or (
        f"cs-{_canonical_sha256({'scope': canonical_scope, 'score': round(score, 6), 'd1': d1_str, 'res': res_str, 't': now_us})[:24]}"
    )
    with conn:
        conn.execute(
            """
            INSERT INTO conformal_calibration_samples (
                sample_id, scope_uri, nonconformity, d1_selected, resolved_option, escalated, source, created_at_us
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(sample_id) DO UPDATE SET
                nonconformity = excluded.nonconformity,
                d1_selected = excluded.d1_selected,
                resolved_option = excluded.resolved_option,
                escalated = excluded.escalated,
                source = excluded.source,
                created_at_us = excluded.created_at_us
            """,
            (sid, canonical_scope, score, d1_str, res_str, 1 if escalated else 0, src_str, now_us),
        )
    return {
        "sample_id": sid,
        "scope_uri": canonical_scope,
        "nonconformity": score,
        "d1_selected": d1_str,
        "resolved_option": res_str,
        "escalated": bool(escalated),
        "source": src_str,
    }


def _evaluate_replay_escalation_reduction(
    replay_probabilities: Sequence[Mapping[str, float]],
    *,
    baseline_q_hat: float,
    calibrated_q_hat: float,
) -> dict[str, Any]:
    total = len(replay_probabilities)
    base_esc = sum(1 for probs in replay_probabilities if build_conformal_set(probs, baseline_q_hat)["escalate"])
    cal_esc = sum(1 for probs in replay_probabilities if build_conformal_set(probs, calibrated_q_hat)["escalate"])
    base_rate = (base_esc / total) if total else 0.0
    cal_rate = (cal_esc / total) if total else 0.0
    reduction = ((base_esc - cal_esc) / base_esc) if base_esc > 0 else 0.0
    return {
        "total": total,
        "baseline_escalations": base_esc,
        "calibrated_escalations": cal_esc,
        "baseline_escalation_rate": round(base_rate, 4),
        "calibrated_escalation_rate": round(cal_rate, 4),
        "escalation_reduction_ratio": round(reduction, 4),
    }


def recalibrate_scope_conformal_policy(
    conn: sqlite3.Connection,
    raw: Mapping[str, Any],
) -> dict[str, Any]:
    """Ingest calibration samples, recompute q_hat, evaluate replay impact, and apply/propose safely."""
    from .approval_receipts import assert_secret_free

    if not isinstance(raw, Mapping):
        raise ValueError("recalibration payload must be a mapping")
    assert_secret_free(dict(raw), "conformal_recalibration")

    scope_uri = str(raw.get("scope_uri") or "default").strip() or "default"
    canonical_scope = scope_ancestry(scope_uri)[-1]
    tier = scope_tier(canonical_scope)
    high_stakes = bool(raw.get("high_stakes", False))

    ingested_count = 0
    raw_samples = raw.get("samples")
    if raw_samples is not None:
        if not isinstance(raw_samples, (list, tuple)):
            raise ValueError("samples must be a sequence")
        for idx, item in enumerate(raw_samples[:500]):
            if isinstance(item, Mapping):
                record_conformal_calibration_sample(
                    conn,
                    scope_uri=canonical_scope,
                    nonconformity=item.get("nonconformity"),  # type: ignore[arg-type]
                    d1_selected=str(item.get("d1_selected") or ""),
                    resolved_option=str(item.get("resolved_option") or ""),
                    escalated=bool(item.get("escalated", False)),
                    source=str(item.get("source") or "recalibrate"),
                    sample_id=str(item.get("sample_id") or "") or f"recal-{_canonical_sha256({'s': canonical_scope, 'i': idx, 't': time.time_ns()})[:20]}",
                )
            else:
                record_conformal_calibration_sample(
                    conn,
                    scope_uri=canonical_scope,
                    nonconformity=item,  # type: ignore[arg-type]
                    source="recalibrate",
                    sample_id=f"recal-{_canonical_sha256({'s': canonical_scope, 'i': idx, 't': time.time_ns()})[:20]}",
                )
            ingested_count += 1

    eff_before = resolve_effective_scope_standards(conn, canonical_scope)
    baseline_q_hat = float((eff_before.get("conformal_policy") or _DEFAULT_CONFORMAL_POLICY)["cold_start_q_hat"])
    calibration = resolve_conformal_calibration(conn, canonical_scope, high_stakes=high_stakes)
    calibrated_q_hat = float(calibration["q_hat"])

    replay_summary: dict[str, Any] | None = None
    raw_replay = raw.get("replay_probabilities")
    if raw_replay is not None:
        if not isinstance(raw_replay, (list, tuple)):
            raise ValueError("replay_probabilities must be a sequence of mappings")
        replay_summary = _evaluate_replay_escalation_reduction(
            raw_replay,
            baseline_q_hat=baseline_q_hat,
            calibrated_q_hat=calibrated_q_hat,
        )

    proposal: dict[str, Any] | None = None
    applied_sha256 = ""
    want_apply = bool(raw.get("apply", False))
    if calibration["cold_start"]:
        status = "cold_start_insufficient_samples"
    elif want_apply:
        if tier in _AUTO_APPLY_TIERS:
            row = conn.execute(
                "SELECT profile_json FROM scope_standards_profiles WHERE scope_uri = ?",
                (canonical_scope,),
            ).fetchone()
            existing_layer = json.loads(row[0]) if row is not None else None
            merged = _merge_scope_patch(existing_layer, {"conformal_policy": {"cold_start_q_hat": calibrated_q_hat}}, canonical_scope)
            eff_after = upsert_scope_standards(conn, merged)
            applied_sha256 = str(eff_after.get("content_sha256") or "")
            status = "recalibrated_applied"
        else:
            proposal = propose_scope_standard_adaptation(
                conn,
                {
                    "scope_uri": canonical_scope,
                    "patch": {"conformal_policy": {"cold_start_q_hat": calibrated_q_hat}},
                    "rationale": f"Closed-loop conformal recalibration (n={calibration['sample_count']}, q_hat={calibrated_q_hat:.4f}).",
                    "d1_singleton": True,
                },
            )
            status = "pending_ratification"
    else:
        status = "recalibrated_advisory"

    return {
        "schema": CONFORMAL_RECALIBRATION_SCHEMA,
        "scope_uri": canonical_scope,
        "tier": tier,
        "status": status,
        "ingested_samples": ingested_count,
        "baseline_q_hat": baseline_q_hat,
        "calibrated_q_hat": calibrated_q_hat,
        "calibration": calibration,
        "replay_summary": replay_summary,
        "applied_sha256": applied_sha256,
        "proposal": proposal,
        "authority": "ADVISORY",
        "advisory_only": True,
        "grants_authority": False,
        "grants_merge_authority": False,
        "grants_lease_authority": False,
    }


def _merge_scope_patch(existing: Mapping[str, Any] | None, patch: Mapping[str, Any], scope_uri: str) -> dict[str, Any]:
    merged: dict[str, Any] = copy.deepcopy(dict(existing or {}))
    merged["schema"] = SCOPE_STANDARDS_SCHEMA
    merged["scope_uri"] = scope_uri
    for dict_key in ("field_aliases", "state_aliases", "anomaly_thresholds", "d1_drift_advisor", "conformal_policy"):
        if isinstance(patch.get(dict_key), Mapping):
            cur = dict(merged.get(dict_key) or {})
            cur.update(patch[dict_key])
            merged[dict_key] = cur
    for scalar_key in ("validation_mode", "preprocessing_steps"):
        if patch.get(scalar_key) is not None:
            merged[scalar_key] = copy.deepcopy(patch[scalar_key])
    if isinstance(patch.get("custom_rules"), list):
        rules = list(merged.get("custom_rules") or [])
        rules.extend(copy.deepcopy(patch["custom_rules"]))
        merged["custom_rules"] = rules
    return merged


_FORBIDDEN_PROPOSAL_AUTHORITY_FLAGS = (
    "bus_grants_authority",
    "grants_merge_authority",
    "grants_lease_authority",
)


def _validate_proposal_authority_and_floor(raw: Mapping[str, Any], scope_uri: str) -> None:
    """Reject authority-granting flags and validate optional `safety_floor` updates."""
    if any(raw.get(flag) is True for flag in _FORBIDDEN_PROPOSAL_AUTHORITY_FLAGS):
        raise ValueError("scope standard proposals cannot grant bus, merge, or lease authority")
    if "safety_floor" in raw and raw["safety_floor"] is not None:
        validate_scope_standards_profile(
            {"schema": SCOPE_STANDARDS_SCHEMA, "scope_uri": scope_uri, "safety_floor": raw["safety_floor"]}
        )


def _extract_raw_proposal_patch(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Extract a non-empty standards patch dict from `raw['patch']` or top-level `_PATCH_KEYS`."""
    raw_patch = raw.get("patch")
    if raw_patch is not None:
        if not isinstance(raw_patch, Mapping):
            raise ValueError("proposal patch must be a mapping")
        candidate_patch = dict(raw_patch)
    else:
        candidate_patch = {k: raw[k] for k in _PATCH_KEYS if k in raw and raw[k] is not None}
    if not candidate_patch:
        raise ValueError("proposal must contain a non-empty standards patch")
    return candidate_patch


def _normalize_proposal_patch(raw: Mapping[str, Any], scope_uri: str) -> dict[str, Any]:
    """Extract, validate, and normalize supported standards keys for `scope_uri`."""
    candidate_patch = _extract_raw_proposal_patch(raw)
    normalized_profile = validate_scope_standards_profile(
        {**candidate_patch, "schema": SCOPE_STANDARDS_SCHEMA, "scope_uri": scope_uri}
    )
    normalized_patch = {
        k: normalized_profile[k]
        for k in _PATCH_KEYS
        if k in normalized_profile and normalized_profile[k] is not None
    }
    if not normalized_patch:
        raise ValueError("proposal patch contains no supported standards keys")
    return normalized_patch


def _resolve_proposal_d1_singleton(raw: Mapping[str, Any]) -> bool:
    """Resolve whether a proposal is backed by a non-escalating singleton D1 conformal set."""
    conformal_set = raw.get("conformal_set")
    if isinstance(conformal_set, Mapping):
        return int(conformal_set.get("set_size") or 0) == 1 and not bool(conformal_set.get("escalate", True))
    return bool(raw.get("d1_singleton", False))


def _parse_supplied_occurrences(raw: Mapping[str, Any]) -> int | None:
    """Validate optional caller-supplied positive integer `occurrences` floor."""
    if "occurrences" not in raw or raw["occurrences"] is None:
        return None
    raw_occ = raw["occurrences"]
    if isinstance(raw_occ, bool) or not isinstance(raw_occ, int) or raw_occ < 1:
        raise ValueError("occurrences must be a positive integer")
    return raw_occ


def _resolve_proposal_counters(
    conn: sqlite3.Connection, proposal_id: str, supplied_occ: int | None, now_us: int
) -> tuple[int, int]:
    """Compute `(occurrences, created_at_us)` from existing DB state and optional `supplied_occ`."""
    existing_row = conn.execute(
        "SELECT occurrences, created_at_us FROM scope_standard_proposals WHERE proposal_id = ?",
        (proposal_id,),
    ).fetchone()
    prev_occurrences = int(existing_row[0]) if existing_row is not None else 0
    created_at_us = int(existing_row[1]) if existing_row is not None else now_us
    occurrences = max(prev_occurrences + 1, supplied_occ) if supplied_occ is not None else (prev_occurrences + 1)
    return occurrences, created_at_us


def _maybe_auto_apply_proposal(
    conn: sqlite3.Connection,
    *,
    tier: str,
    occurrences: int,
    d1_singleton: bool,
    scope_uri: str,
    normalized_patch: dict[str, Any],
) -> tuple[bool, str, str]:
    """Auto-apply eligible workspace/user singleton proposals and return `(auto_applied, status, applied_sha256)`."""
    auto_applied = tier in _AUTO_APPLY_TIERS and occurrences >= _AUTO_APPLY_MIN_OCCURRENCES and d1_singleton
    if not auto_applied:
        return False, "pending_ratification", ""
    stored_layer_row = conn.execute(
        "SELECT profile_json FROM scope_standards_profiles WHERE scope_uri = ?",
        (scope_uri,),
    ).fetchone()
    existing_layer = json.loads(stored_layer_row[0]) if stored_layer_row is not None else None
    merged_layer = _merge_scope_patch(existing_layer, normalized_patch, scope_uri)
    effective_after = upsert_scope_standards(conn, merged_layer)
    return True, "auto_applied", str(effective_after.get("content_sha256") or "")


def _persist_scope_proposal(
    conn: sqlite3.Connection,
    *,
    proposal_id: str,
    scope_uri: str,
    tier: str,
    status: str,
    occurrences: int,
    d1_singleton: bool,
    normalized_patch: dict[str, Any],
    rationale: str,
    applied_sha256: str,
    created_at_us: int,
    now_us: int,
) -> None:
    """Upsert a scope standard adaptation proposal record into `scope_standard_proposals`."""
    patch_json = json.dumps(normalized_patch, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    with conn:
        conn.execute(
            """
            INSERT INTO scope_standard_proposals (
                proposal_id, scope_uri, tier, status, occurrences, d1_singleton,
                patch_json, rationale, applied_sha256, created_at_us, updated_at_us
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(proposal_id) DO UPDATE SET
                status = excluded.status,
                occurrences = excluded.occurrences,
                d1_singleton = excluded.d1_singleton,
                rationale = CASE WHEN excluded.rationale != '' THEN excluded.rationale ELSE scope_standard_proposals.rationale END,
                applied_sha256 = excluded.applied_sha256,
                updated_at_us = excluded.updated_at_us
            """,
            (
                proposal_id,
                scope_uri,
                tier,
                status,
                occurrences,
                1 if d1_singleton else 0,
                patch_json,
                rationale,
                applied_sha256,
                created_at_us,
                now_us,
            ),
        )


def propose_scope_standard_adaptation(
    conn: sqlite3.Connection,
    raw: Mapping[str, Any],
) -> dict[str, Any]:
    """Record a scope adaptation proposal; auto-apply only on workspace/user with >=5 hits & D1 singleton."""
    from .approval_receipts import assert_secret_free

    if not isinstance(raw, Mapping):
        raise ValueError("scope standard proposal must be a mapping")
    assert_secret_free(dict(raw), "scope_standard_proposal")

    scope_uri = str(raw.get("scope_uri") or "").strip()
    tier = scope_tier(scope_uri)
    _validate_proposal_authority_and_floor(raw, scope_uri)
    normalized_patch = _normalize_proposal_patch(raw, scope_uri)
    d1_singleton = _resolve_proposal_d1_singleton(raw)
    supplied_occ = _parse_supplied_occurrences(raw)

    rationale = str(raw.get("rationale") or "").strip()[:500]
    proposal_id = f"prop-{_canonical_sha256({'scope_uri': scope_uri, 'patch': normalized_patch})[:24]}"
    now_us = int(time.time() * 1_000_000)

    occurrences, created_at_us = _resolve_proposal_counters(conn, proposal_id, supplied_occ, now_us)
    auto_applied, status, applied_sha256 = _maybe_auto_apply_proposal(
        conn,
        tier=tier,
        occurrences=occurrences,
        d1_singleton=d1_singleton,
        scope_uri=scope_uri,
        normalized_patch=normalized_patch,
    )
    _persist_scope_proposal(
        conn,
        proposal_id=proposal_id,
        scope_uri=scope_uri,
        tier=tier,
        status=status,
        occurrences=occurrences,
        d1_singleton=d1_singleton,
        normalized_patch=normalized_patch,
        rationale=rationale,
        applied_sha256=applied_sha256,
        created_at_us=created_at_us,
        now_us=now_us,
    )

    return {
        "schema": SCOPE_STANDARDS_PROPOSAL_SCHEMA,
        "proposal_id": proposal_id,
        "scope_uri": scope_uri,
        "tier": tier,
        "status": status,
        "auto_applied": auto_applied,
        "occurrences": occurrences,
        "d1_singleton": d1_singleton,
        "patch": normalized_patch,
        "applied_sha256": applied_sha256,
        "rationale": rationale,
        "advisory_only": True,
        "grants_authority": False,
        "grants_merge_authority": False,
        "grants_lease_authority": False,
    }


def _derive_scope_from_repo(repository: str) -> str:
    if "/" in repository:
        owner, name = repository.split("/", 1)
        clean_owner = re.sub(r"[^a-z0-9-]", "-", owner.lower()).strip("-") or "unknown"
        clean_name = re.sub(r"[^a-z0-9-]", "-", name.lower()).strip("-") or "unknown"
        return f"scope://github/{clean_owner}/{clean_name}"
    return "scope://github/unknown/unscoped"


def _normalize_attachments(
    raw_attachments: Any,
    *,
    ticket_id: str,
    vault: Any | None,
    drift_signals: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    if not raw_attachments:
        return []
    items = raw_attachments if isinstance(raw_attachments, (list, tuple)) else [raw_attachments]
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(items[:24]):
        if isinstance(item, Mapping):
            name = str(item.get("name") or item.get("filename") or f"attachment-{idx}").strip()[:120]
            content = item.get("content") if item.get("content") is not None else item.get("body")
            urn = str(item.get("urn") or "").strip()
            raw_bytes = (
                content.encode("utf-8", errors="replace")
                if isinstance(content, str)
                else json.dumps(item, sort_keys=True, ensure_ascii=False).encode("utf-8")
            )
        else:
            name = f"attachment-{idx}"
            content = str(item)
            urn = ""
            raw_bytes = content.encode("utf-8", errors="replace")

        digest = hashlib.sha256(raw_bytes).hexdigest()
        size_bytes = len(raw_bytes)
        if not urn:
            urn = f"urn:uribus:attachment:{ticket_id or 'unknown'}:{digest[:16]}"
        summary = (
            str(content)[:300]
            if isinstance(content, str)
            else json.dumps(item, ensure_ascii=False)[:300]
        )
        pinned_to_vault = size_bytes > MAX_INLINE_ATTACHMENT_BYTES
        if pinned_to_vault:
            if vault is not None and hasattr(vault, "put"):
                try:
                    vault.put(urn, raw_bytes, sensitivity="internal")
                except Exception:
                    pass
            drift_signals.append({"code": "ATTACHMENT_PINNED_TO_VAULT", "urn": urn, "size_bytes": size_bytes})
        out.append(
            {
                "name": name,
                "urn": urn,
                "digest": f"ni:///sha-256;{digest}",
                "sha256": digest,
                "size_bytes": size_bytes,
                "pinned_to_vault": pinned_to_vault,
                "summary": summary,
            }
        )
    return out


_CANONICAL_TICKET_KEYS = frozenset({
    "schema", "schema_version", "ticket_id", "id", "ticket", "key", "repository", "repo",
    "scope_uri", "state", "status", "execution_state", "queue", "executor", "execution",
    "assignee", "title", "name", "summary", "description", "task", "body", "detail",
    "labels", "attachments", "failure_class", "reason_code", "outcome", "api_body",
})


def _first_text(mapping: Mapping[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        val = mapping.get(key)
        if isinstance(val, str):
            text = val.strip()
            if text:
                return text
        elif val is not None and str(val).strip():
            return str(val).strip()
    return ""


def _unwrap_and_alias_ticket_fields(
    raw: Mapping[str, Any],
    effective_profile: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], str, dict[str, str]]:
    working: dict[str, Any] = dict(raw)
    source_schema = _first_text(working, ("schema", "schema_version")) or "foreign.unstandardized/v0"
    api_body = working.get("api_body")
    if isinstance(api_body, Mapping):
        for k, v in api_body.items():
            working.setdefault(str(k), v)

    field_aliases = dict(effective_profile.get("field_aliases") or {})
    mapped: dict[str, Any] = {}
    for src_key, val in working.items():
        canon_key = field_aliases.get(src_key, src_key)
        if canon_key not in mapped or mapped[canon_key] in (None, "", []):
            mapped[canon_key] = val
    return working, mapped, source_schema, field_aliases


def _extract_repo_from_labels(labels: list[str]) -> str:
    for lbl in labels:
        if lbl.startswith(("repository:", "github-repository:")):
            return lbl.split(":", 1)[1].strip()
    return ""


def _normalize_label_list(raw_labels: Any) -> list[str]:
    result: list[str] = []
    for item in raw_labels or ():
        text = str(item).strip()
        if text:
            result.append(text)
    return result


def _resolve_ticket_scope_uri(
    mapped: Mapping[str, Any],
    effective_profile: Mapping[str, Any],
    repository: str,
) -> str:
    scope_uri = _first_text(mapped, ("scope_uri",)) or str(effective_profile.get("scope_uri") or "").strip()
    if not scope_uri or scope_uri == "default":
        return _derive_scope_from_repo(repository)
    return scope_uri


def _extract_ticket_identity(
    mapped: Mapping[str, Any],
    effective_profile: Mapping[str, Any],
    drift_signals: list[dict[str, Any]],
) -> tuple[str, str, str, list[str]]:
    ticket_id = _first_text(mapped, ("ticket_id", "id", "ticket", "key"))
    if not ticket_id:
        drift_signals.append({"code": "MISSING_TICKET_ID"})

    labels = _normalize_label_list(mapped.get("labels"))
    repository = _first_text(mapped, ("repository", "repo")) or _extract_repo_from_labels(labels)
    if not repository:
        drift_signals.append({"code": "MISSING_REPOSITORY"})

    scope_uri = _resolve_ticket_scope_uri(mapped, effective_profile, repository)
    return ticket_id, repository, scope_uri, labels


def _extract_executor_parts(mapped: Mapping[str, Any]) -> tuple[str, str, str, str]:
    raw_executor = mapped.get("executor")
    executor_obj = raw_executor if isinstance(raw_executor, Mapping) else {}
    execution_obj = mapped.get("execution") if isinstance(mapped.get("execution"), Mapping) else {}
    handler = _first_text(executor_obj, ("handler",))
    assigned_to = _first_text(execution_obj, ("assigned_to",))
    str_executor = raw_executor.strip() if isinstance(raw_executor, str) else ""
    queue = _first_text(execution_obj, ("queue",)) or _first_text(mapped, ("queue",))
    return handler, assigned_to, str_executor, queue


def _extract_ticket_executor_and_queue(
    mapped: Mapping[str, Any],
    drift_signals: list[dict[str, Any]],
) -> tuple[str, str]:
    handler, assigned_to, str_executor, queue = _extract_executor_parts(mapped)
    executor = handler or assigned_to or str_executor or _first_text(mapped, ("assignee",))
    if handler and assigned_to and handler != assigned_to:
        drift_signals.append(
            {"code": "AMBIGUOUS_EXECUTOR_QUEUE", "handler": handler, "assigned_to": assigned_to}
        )
    return executor, queue


def _resolve_ticket_state(
    mapped: Mapping[str, Any],
    effective_profile: Mapping[str, Any],
    drift_signals: list[dict[str, Any]],
) -> tuple[str, str]:
    raw_state = _first_text(mapped, ("state", "status", "execution_state"))
    state_aliases = {
        str(k).casefold(): str(v)
        for k, v in (effective_profile.get("state_aliases") or {}).items()
    }
    if not raw_state:
        drift_signals.append({"code": "MISSING_STATE"})
        return "unknown", raw_state
    if raw_state.casefold() in state_aliases:
        return state_aliases[raw_state.casefold()], raw_state
    state, matched_by = _vocab_classify("ticket_state", raw_state)
    if state == "unknown" or matched_by == "unknown":
        drift_signals.append({"code": "UNKNOWN_STATE", "raw_state": raw_state})
    return state, raw_state


def _extract_ticket_text_and_failure(
    mapped: Mapping[str, Any],
    ticket_id: str,
    drift_signals: list[dict[str, Any]],
) -> tuple[str, str, str | None, str | None]:
    raw_fc = mapped.get("failure_class")
    if mapped.get("outcome") == "failed" and (not raw_fc or raw_fc == "none"):
        drift_signals.append({"code": "MISSING_FAILURE_CLASS"})
    title = (_first_text(mapped, ("title", "name", "summary")) or ticket_id or "untitled")[:200]
    desc = _first_text(mapped, ("description", "task", "body", "detail"))
    reason_code = str(mapped["reason_code"]) if mapped.get("reason_code") else None
    failure_class = str(raw_fc) if raw_fc else None
    return title, desc, failure_class, reason_code


def _collect_preserved_extensions(
    working: Mapping[str, Any],
    field_aliases: Mapping[str, str],
    drift_signals: list[dict[str, Any]],
) -> dict[str, Any]:
    preserved = {
        k: copy.deepcopy(v)
        for k, v in working.items()
        if k not in _CANONICAL_TICKET_KEYS and field_aliases.get(k, k) not in _CANONICAL_TICKET_KEYS
    }
    if preserved:
        drift_signals.append({"code": "UNMAPPED_FIELDS", "fields": sorted(preserved)[:20]})
    return preserved


def upcast_ticket_envelope(
    raw: Mapping[str, Any],
    effective_profile: Mapping[str, Any],
    *,
    vault: Any | None = None,
) -> dict[str, Any]:
    """Losslessly upcast heterogeneous ticket schemas into Matryoshka uribus.ticket-envelope/v1."""
    from .approval_receipts import assert_secret_free

    if not isinstance(raw, Mapping):
        raise ValueError("raw ticket payload must be a mapping")
    assert_secret_free(dict(raw), "ticket_payload")

    working, mapped, source_schema, field_aliases = _unwrap_and_alias_ticket_fields(raw, effective_profile)
    drift_signals: list[dict[str, Any]] = []
    ticket_id, repository, scope_uri, labels = _extract_ticket_identity(mapped, effective_profile, drift_signals)
    executor, queue = _extract_ticket_executor_and_queue(mapped, drift_signals)
    state, raw_state = _resolve_ticket_state(mapped, effective_profile, drift_signals)
    title, desc, failure_class, reason_code = _extract_ticket_text_and_failure(mapped, ticket_id, drift_signals)
    attachments = _normalize_attachments(mapped.get("attachments"), ticket_id=ticket_id, vault=vault, drift_signals=drift_signals)
    preserved_extensions = _collect_preserved_extensions(working, field_aliases, drift_signals)

    validation_mode = str(effective_profile.get("validation_mode") or "tolerant_upcast")
    fatal_drift = any(
        d["code"] in {"MISSING_TICKET_ID", "UNKNOWN_STATE", "AMBIGUOUS_EXECUTOR_QUEUE"}
        for d in drift_signals
    )
    envelope = {
        "schema": TICKET_ENVELOPE_SCHEMA,
        "source_schema": source_schema,
        "validation_mode": validation_mode,
        "quarantined": validation_mode == "strict_quarantine" and fatal_drift,
        "canonical": {
            "ticket_id": ticket_id or "unidentified",
            "scope_uri": scope_uri,
            "repository": repository,
            "state": state,
            "raw_state": raw_state,
            "queue": queue,
            "executor": executor,
            "title": title,
            "description_summary": desc[:600],
            "labels": labels,
            "failure_class": failure_class,
            "reason_code": reason_code,
            "attachments": attachments,
        },
        "drift_signals": drift_signals,
        "preserved_extensions": preserved_extensions,
        "advisory_only": True,
        "grants_authority": False,
    }
    envelope["content_sha256"] = _canonical_sha256(envelope)
    return envelope
