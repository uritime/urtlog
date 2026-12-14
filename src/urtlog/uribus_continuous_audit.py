"""Continuous short- vs long-term traffic fluctuation audit and materialized scope summary on UriBus."""
from __future__ import annotations

import json
import sqlite3
import time
from collections import Counter
from typing import Any, Mapping

from .security import AccessContext
from .uribus_scope_standards import resolve_effective_scope_standards

CONTINUOUS_AUDIT_SCHEMA = "uritime.uribus.continuous-audit/v1"

_AUDIT_ACTION_OPTIONS: dict[str, str] = {
    "tune_scope_standard": "Update wellmanifest/scope field_aliases, state_aliases, or thresholds based on observed drift.",
    "add_compat_upcaster": "Add an expand-and-contract compatibility upcaster for a recurring foreign schema.",
    "throttle_storm_source": "Deduplicate or window-bucket the high-volume URI storm source.",
    "open_remediation_ticket": "Open a bounded Planfile remediation ticket for persistent degradation.",
    "CLARIFY": "Fluctuation evidence is insufficient or ambiguous; collect another window.",
}


def _window_stats(
    conn: sqlite3.Connection,
    *,
    since_us: int,
    repository: str | None,
    event_type: str | None,
    source: str | None,
) -> dict[str, Any]:
    clauses = ["at_us >= ?"]
    params: list[Any] = [since_us]
    if repository:
        clauses.append("repository = ?")
        params.append(repository)
    if event_type:
        clauses.append("(log_type = ? OR kind = ?)")
        params.extend([event_type, event_type])
    if source:
        clauses.append("source = ?")
        params.append(source)
    where = " AND ".join(clauses)
    rows = conn.execute(
        f"SELECT status, uri_raw, summary FROM events WHERE {where}",
        params,
    ).fetchall()
    total = len(rows)
    failed = 0
    http_503 = 0
    uri_counts: Counter[str] = Counter()
    fail_uris: Counter[str] = Counter()
    for status, uri_raw, summary in rows:
        u = str(uri_raw or "unknown")
        uri_counts[u] += 1
        if str(status or "") in {"failed", "canceled", "unknown", "blocked"}:
            failed += 1
            fail_uris[u] += 1
        if "503" in str(summary or ""):
            http_503 += 1
    top_uri, top_uri_count = uri_counts.most_common(1)[0] if uri_counts else ("", 0)
    return {
        "total": total,
        "failed": failed,
        "error_rate": round(failed / total, 4) if total else 0.0,
        "http_503_count": http_503,
        "top_uri": top_uri,
        "top_uri_share": round(top_uri_count / total, 4) if total else 0.0,
        "top_failing_uris": [{"uri": u, "count": c} for u, c in fail_uris.most_common(5)],
    }


def _collect_drift_adaptations(
    conn: sqlite3.Connection,
    *,
    scope_uri: str,
    since_us: int,
) -> tuple[int, list[dict[str, Any]]]:
    rows = conn.execute(
        "SELECT reason_code, drift_json FROM schema_quarantine WHERE scope_uri LIKE ? AND created_at_us >= ?",
        (f"{scope_uri}%" if scope_uri != "default" else "%", since_us),
    ).fetchall()
    unknown_states: Counter[str] = Counter()
    unmapped_fields: Counter[str] = Counter()
    for _reason, raw_drift in rows:
        try:
            items = json.loads(raw_drift)
        except json.JSONDecodeError:
            continue
        for item in items:
            if not isinstance(item, Mapping):
                continue
            if item.get("code") == "UNKNOWN_STATE" and item.get("raw_state"):
                unknown_states[str(item["raw_state"])] += 1
            elif item.get("code") == "UNMAPPED_FIELDS":
                for f in item.get("fields") or ():
                    unmapped_fields[str(f)] += 1
    suggestions: list[dict[str, Any]] = []
    for raw_st, cnt in unknown_states.most_common(5):
        if cnt >= 2:
            suggestions.append(
                {
                    "kind": "state_alias_candidate",
                    "raw_state": raw_st,
                    "occurrences": cnt,
                    "suggested_patch": {"scope_uri": scope_uri, "state_aliases": {raw_st: "review_or_open"}},
                }
            )
    for fld, cnt in unmapped_fields.most_common(5):
        if cnt >= 2:
            suggestions.append(
                {
                    "kind": "field_alias_candidate",
                    "field": fld,
                    "occurrences": cnt,
                    "suggested_patch": {"scope_uri": scope_uri, "field_aliases": {fld: "canonical_field_tbd"}},
                }
            )
    return len(rows), suggestions


def _append_failure_cluster_anomalies(
    anomalies: list[dict[str, Any]],
    short_stats: Mapping[str, Any],
    long_stats: Mapping[str, Any],
    thresholds: Mapping[str, Any],
) -> None:
    cluster_min = max(1, int(thresholds.get("uri_failure_cluster_alert", 25)))
    long_fail_by_uri = {
        str(item["uri"]): int(item["count"])
        for item in (long_stats.get("top_failing_uris") or ())
        if isinstance(item, Mapping) and item.get("uri")
    }
    for item in list(short_stats.get("top_failing_uris") or ())[:3]:
        short_cnt = int(item.get("count") or 0)
        if short_cnt >= cluster_min:
            uri = str(item.get("uri") or "unknown")
            anomalies.append(
                {
                    "code": "PERSISTENT_URI_FAILURE_CLUSTER",
                    "uri": uri,
                    "short_count": short_cnt,
                    "long_count": long_fail_by_uri.get(uri, 0),
                }
            )


def _detect_traffic_anomalies(
    short_stats: Mapping[str, Any],
    long_stats: Mapping[str, Any],
    thresholds: Mapping[str, Any],
    drift_count: int,
    adaptations: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    min_samples = int(thresholds["min_samples"])
    ratio_alert = float(thresholds["baseline_ratio_alert"])
    storm_alert = float(thresholds["storm_share_alert"])
    conc_alert = float(thresholds.get("uri_concentration_alert", 0.30))
    anomalies: list[dict[str, Any]] = []
    if short_stats["failed"] >= min_samples and short_stats["error_rate"] > max(0.05, long_stats["error_rate"] * ratio_alert):
        anomalies.append(
            {
                "code": "ERROR_RATE_SPIKE",
                "short_error_rate": short_stats["error_rate"],
                "long_error_rate": long_stats["long_error_rate"] if "long_error_rate" in long_stats else long_stats["error_rate"],
            }
        )
    storm_fired = short_stats["total"] >= min_samples * 2 and short_stats["top_uri_share"] >= storm_alert
    if storm_fired:
        anomalies.append(
            {
                "code": "TRAFFIC_STORM_SURGE",
                "uri": short_stats["top_uri"],
                "share": short_stats["top_uri_share"],
            }
        )
    elif short_stats["total"] >= max(500, min_samples * 10) and short_stats["top_uri_share"] >= conc_alert:
        anomalies.append(
            {
                "code": "ELEVATED_URI_CONCENTRATION",
                "uri": short_stats["top_uri"],
                "share": short_stats["top_uri_share"],
                "total": short_stats["total"],
            }
        )
    if adaptations:
        anomalies.append({"code": "SCHEMA_DRIFT_CLUSTERING", "drift_events": drift_count, "adaptations_count": len(adaptations)})
    if long_stats["total"] >= min_samples * 2 and long_stats["error_rate"] > 0.10:
        anomalies.append({"code": "PERSISTENT_LONG_TERM_DEGRADATION", "long_error_rate": long_stats["error_rate"]})
    _append_failure_cluster_anomalies(anomalies, short_stats, long_stats, thresholds)
    return anomalies


def audit_traffic_fluctuations(facade: Any, ctx: AccessContext, args: Mapping[str, Any]) -> dict[str, Any]:
    """Continuous short-term vs long-term traffic, error, and schema-drift audit over UriBus."""
    scope_uri = str(args.get("scope_uri") or "default").strip()
    profile = resolve_effective_scope_standards(facade.store.conn, scope_uri)
    thresholds = profile["anomaly_thresholds"]
    short_min = max(5, int(args.get("short_minutes") or thresholds["short_window_minutes"]))
    long_hrs = max(1, int(args.get("long_hours") or thresholds["long_window_hours"]))
    repository = str(args.get("repository") or "").strip() or None
    if not repository and scope_uri.startswith("scope://github/"):
        parts = scope_uri[len("scope://github/") :].split("/")
        if len(parts) >= 2:
            repository = f"{parts[0]}/{parts[1]}"
    event_type = str(args.get("event_type") or "").strip() or None
    source = str(args.get("source") or "").strip() or None

    now_us = int(args.get("now_us") or int(time.time() * 1_000_000))
    short_stats = _window_stats(
        facade.store.conn,
        since_us=now_us - short_min * 60 * 1_000_000,
        repository=repository,
        event_type=event_type,
        source=source,
    )
    long_stats = _window_stats(
        facade.store.conn,
        since_us=now_us - long_hrs * 3600 * 1_000_000,
        repository=repository,
        event_type=event_type,
        source=source,
    )
    drift_count, adaptations = _collect_drift_adaptations(
        facade.store.conn,
        scope_uri=scope_uri,
        since_us=now_us - long_hrs * 3600 * 1_000_000,
    )

    anomalies = _detect_traffic_anomalies(short_stats, long_stats, thresholds, drift_count, adaptations)

    d1_advice: dict[str, Any] | None = None
    if anomalies and bool(args.get("consult_d1", False)):
        from .decision import UrtDecisionAdvisor

        advisor = UrtDecisionAdvisor(
            facade.store,
            facade.registry,
            catalog=facade.catalog,
            allowed_effects=facade.advisory_effects,
            include_mutating_proposals=False,
            model=str(profile["d1_drift_advisor"]["model"]),
            transport=getattr(facade, "decision_transport", "oqllm"),
            base_url=getattr(facade, "decision_url", None),
        )
        try:
            d1_res = advisor.decide_choice_questions(
                ctx,
                {
                    "model": str(profile["d1_drift_advisor"]["model"]),
                    "timeout": float(profile["d1_drift_advisor"]["timeout_seconds"]),
                    "offline": True,
                    "repository": repository,
                    "state": {"scope_uri": scope_uri, "anomalies": [a["code"] for a in anomalies[:6]], "drift_count": drift_count},
                    "questions": [{"id": "audit_action", "type": "choice", "question": "Select best continuous improvement action:", "options": dict(_AUDIT_ACTION_OPTIONS)}],
                },
            )
            if d1_res.get("status") in {"proposed", "no_match", "clarify", "plan_required"} and d1_res.get("selected_option"):
                d1_advice = d1_res
            else:
                d1_advice = {
                    "status": "fallback",
                    "selected_option": "tune_scope_standard" if adaptations else "open_remediation_ticket",
                    "reason": d1_res.get("reason") or "d1_unavailable",
                    "advisory_only": True,
                    "grants_authority": False,
                }
        except Exception as exc:  # noqa: BLE001 - fail-open
            d1_advice = {
                "status": "fallback",
                "selected_option": "tune_scope_standard" if adaptations else "open_remediation_ticket",
                "reason": type(exc).__name__,
                "advisory_only": True,
                "grants_authority": False,
            }

    return {
        "schema": CONTINUOUS_AUDIT_SCHEMA,
        "scope_uri": scope_uri,
        "repository": repository,
        "event_type": event_type,
        "short_window_minutes": short_min,
        "long_window_hours": long_hrs,
        "short_window": short_stats,
        "long_window": long_stats,
        "drift_events": drift_count,
        "anomalies": anomalies,
        "suggested_scope_adaptations": adaptations,
        "d1_advice": d1_advice,
        "advisory_only": True,
        "grants_authority": False,
    }


def scope_summary(facade: Any, ctx: AccessContext, args: Mapping[str, Any]) -> dict[str, Any]:
    """Return materialized read-only scope summary (<2ms) with standards, briefs, and fluctuation signals."""
    scope_uri = str(args.get("scope_uri") or "default").strip()
    profile = resolve_effective_scope_standards(facade.store.conn, scope_uri)
    limit = max(1, min(50, int(args.get("limit") or 20)))
    like_pat = f"{scope_uri}%" if scope_uri != "default" else "%"
    counts = dict(
        facade.store.conn.execute(
            "SELECT state, COUNT(*) FROM ticket_briefs WHERE scope_uri LIKE ? GROUP BY state",
            (like_pat,),
        ).fetchall()
    )
    anomaly_counts = dict(
        facade.store.conn.execute(
            "SELECT anomaly_class, COUNT(*) FROM ticket_briefs WHERE scope_uri LIKE ? GROUP BY anomaly_class",
            (like_pat,),
        ).fetchall()
    )
    recent_rows = facade.store.conn.execute(
        "SELECT ticket_urn, scope_uri, repository, state, anomaly_class, quarantined, updated_at_us FROM ticket_briefs WHERE scope_uri LIKE ? ORDER BY updated_at_us DESC LIMIT ?",
        (like_pat, limit),
    ).fetchall()
    audit = audit_traffic_fluctuations(facade, ctx, {"scope_uri": scope_uri, "consult_d1": False})
    return {
        "schema": "uritime.uribus.scope-summary/v1",
        "scope_uri": scope_uri,
        "effective_standards": profile,
        "ticket_counts_by_state": counts,
        "ticket_counts_by_anomaly": anomaly_counts,
        "recent_tickets": [
            {
                "ticket_urn": r[0],
                "scope_uri": r[1],
                "repository": r[2],
                "state": r[3],
                "anomaly_class": r[4],
                "quarantined": bool(r[5]),
                "updated_at_us": r[6],
            }
            for r in recent_rows
        ],
        "fluctuation_audit": audit,
        "advisory_only": True,
        "grants_authority": False,
    }
