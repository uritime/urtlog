"""Fail-closed adapters projecting SHS incidents/watchdogs and TwinPilot receipts into UrtEventRecord."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .dsl import Custody, DataRef, OperationUri, UrtEventRecord, UrtTime, parse_utc_us

_SAFE_SEG_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}$")
_TP_EVENT_ID_RE = re.compile(r"^tp-(?:(?:egress|recorder)-)?[a-f0-9]{16,32}$")
_TP_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_TP_PARENT_RE = re.compile(r"^shs-tp-[0-9a-f]{32}$")
_TP_SOURCE_RE = re.compile(r"^proc://twinpilot/[a-z-]+/[a-z-]+$")
_PROC_URI_RE = re.compile(r"^proc://[^\s,()]+$")
_VALID_URN_RE = re.compile(r"^(?:urn:[a-z0-9][a-z0-9-]{0,31}:[^\s,()]+|ni://[^\s,()]+)$")

_INCIDENT_STATUS_MAP = {
    "resolved": "succeeded",
    "fixed": "succeeded",
    "deferred": "failed",
    "failed": "failed",
    "escalated": "failed",
    "reverted": "failed",
    "open": "started",
    "investigating": "started",
    "repairing": "started",
}

_ATTEMPT_STATUS_MAP = {
    "fixed": "succeeded",
    "succeeded": "succeeded",
    "verified": "succeeded",
    "ok": "succeeded",
    "failed": "failed",
    "reverted": "failed",
    "rejected": "failed",
    "error": "failed",
    "running": "started",
    "started": "started",
}

_TP_STATUS_MAP = {
    "succeeded": "succeeded",
    "ok": "succeeded",
    "failed": "failed",
    "error": "failed",
    "denied": "failed",
    "planned": "planned",
    "started": "started",
    "running": "started",
    "canceled": "canceled",
}


def _slug(value: Any, fallback: str = "unknown") -> str:
    cleaned = _SAFE_SEG_RE.sub("-", str(value or "").strip()).strip("-.")
    return cleaned[:96] or fallback


def _parse_timestamp_us(value: Any, *, field_name: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"invalid {field_name}: boolean timestamp is forbidden")
    if isinstance(value, (int, float)):
        if value <= 0 or value >= 10_000_000_000_000:
            raise ValueError(f"invalid {field_name}: timestamp out of range")
        return int(float(value) * 1_000_000)
    if isinstance(value, str) and value.strip():
        return parse_utc_us(value)
    raise ValueError(f"invalid {field_name}: expected positive epoch seconds or RFC3339 timestamp")


def _canonical_digest(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


def _redact_target(target: str) -> str:
    parts = urlsplit(target)
    if parts.scheme in ("http", "https"):
        host = parts.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        if parts.port:
            host = f"{host}:{parts.port}"
        return urlunsplit((parts.scheme, host, parts.path, "", ""))
    return target.partition("?")[0].partition("#")[0]


def _require_non_empty_str(mapping: dict[str, Any], key: str, message: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(message)
    return value


def _build_incident_urt(opened_us: int, closed_us: int | None) -> UrtTime:
    if closed_us is not None and closed_us > opened_us:
        return UrtTime(at_us=closed_us, start_us=opened_us, end_us=closed_us)
    return UrtTime(at_us=opened_us)


def _parse_shs_incident_header(
    inc: dict[str, Any],
) -> tuple[str, str, int, int | None, UrtTime, list[Any]]:
    inc_id = _require_non_empty_str(inc, "id", "SHS incident requires non-empty string id")
    target = _require_non_empty_str(inc, "target", "SHS incident requires non-empty string target")
    opened_us = _parse_timestamp_us(inc.get("opened"), field_name="incident.opened")
    closed_raw = inc.get("closed")
    closed_us = _parse_timestamp_us(closed_raw, field_name="incident.closed") if closed_raw is not None else None
    urt = _build_incident_urt(opened_us, closed_us)
    attempts = inc.get("attempts")
    if attempts is None:
        attempts = []
    if not isinstance(attempts, list):
        raise ValueError("SHS incident attempts must be a list")
    return inc_id, target, opened_us, closed_us, urt, attempts


def _build_shs_incident_parent(
    inc: dict[str, Any],
    *,
    inc_id: str,
    target: str,
    urt: UrtTime,
    attempt_count: int,
    principal: str,
    sensitivity: str,
) -> tuple[UrtEventRecord, str, str, str, str, Any]:
    inc_slug = _slug(inc_id)
    target_slug = _slug(target)
    sig_raw = inc.get("signature") or inc.get("symptom") or "incident"
    sig_slug = _slug(sig_raw, "incident")
    raw_status = str(inc.get("status") or "unknown").strip().lower()
    status = _INCIDENT_STATUS_MAP.get(raw_status, "unknown")
    reporter_slug = _slug(inc.get("reporter") or "watchdog", "watchdog")
    owner_slug = _slug(inc.get("owner") or "router", "router")

    parent_id = f"shs-inc-{inc_slug}"
    parent_uri = OperationUri.parse(f"proc://shs/incident/{target_slug}/{sig_slug}")
    inc_urn = f"urn:uritime:shs:incident:{inc_slug}"
    parent_rec = UrtEventRecord(
        event_id=parent_id,
        kind="log",
        source="shs",
        urt=urt,
        uri=parent_uri,
        inputs=(DataRef(urn=f"urn:uritime:shs:sandbox:{target_slug}", role="target", sensitivity=sensitivity),),
        outputs=(DataRef(urn=inc_urn, role="incident", sensitivity=sensitivity),),
        status=status,
        repository="heyasa/self-healing-sandboxes",
        actor="shs:router",
        sensitivity=sensitivity,
        owner_principal=principal,
        run_id=parent_id,
        call_path=f"/{parent_id}/incident",
        stage="started" if status == "started" else "completed",
        log_type="error" if status == "failed" else "lifecycle",
        summary=f"{target}: {sig_raw} ({raw_status}, attempts={attempt_count})",
        metadata={
            "incident_id": inc_id,
            "target": target,
            "reporter": inc.get("reporter"),
            "symptom": inc.get("symptom"),
            "signature": inc.get("signature"),
            "fixed_by_tier": inc.get("fixed_by_tier"),
            "start_tier": inc.get("start_tier"),
            "attempt_count": attempt_count,
            "order_id": inc.get("order_id"),
            "last_event": inc.get("last_event"),
        },
        custody=Custody(
            commissioned_by=f"shs:{reporter_slug}",
            executed_by=f"shs:{owner_slug}",
            recipients=("group:ops", "agent:heyasa"),
        ),
    )
    return parent_rec, parent_id, inc_slug, inc_urn, reporter_slug, sig_raw


def _resolve_shs_attempt_refs(
    attempt: dict[str, Any],
    *,
    idx: int,
    inc_slug: str,
    svc_slug: str,
    tier_str: str,
) -> tuple[OperationUri, str, str | None]:
    raw_source = str(attempt.get("source") or "").strip()
    if _PROC_URI_RE.fullmatch(raw_source):
        att_uri = OperationUri.parse(raw_source)
    else:
        att_uri = OperationUri.parse(f"proc://shs/repairs/{svc_slug}/tier-{_slug(tier_str, '0')}")
    release = str(attempt.get("release") or "").strip()
    out_urn = release if _VALID_URN_RE.fullmatch(release) else f"urn:uritime:shs:repair:{inc_slug}:a{idx}"
    applied = attempt.get("applied_version")
    digest = f"ni:///sha-256;{applied}" if isinstance(applied, str) and _SHA256_HEX_RE.fullmatch(applied) else None
    return att_uri, out_urn, digest


def _build_shs_attempt_record(
    attempt: Any,
    *,
    idx: int,
    parent_id: str,
    inc_slug: str,
    inc_urn: str,
    reporter_slug: str,
    sig_raw: Any,
    base_attempt_us: int,
    principal: str,
    sensitivity: str,
) -> UrtEventRecord:
    if not isinstance(attempt, dict):
        raise ValueError("SHS repair attempt must be a dict")
    tier = attempt.get("tier")
    tier_str = str(tier) if isinstance(tier, int) and not isinstance(tier, bool) else "0"
    service = str(attempt.get("service") or "executor")
    svc_slug = _slug(service, "executor")
    att_uri, out_urn, digest = _resolve_shs_attempt_refs(
        attempt, idx=idx, inc_slug=inc_slug, svc_slug=svc_slug, tier_str=tier_str
    )
    raw_outcome = str(attempt.get("outcome") or "unknown").strip().lower()
    att_status = _ATTEMPT_STATUS_MAP.get(raw_outcome, "unknown")
    diagnosis = str(attempt.get("diagnosis") or sig_raw)
    return UrtEventRecord(
        event_id=f"{parent_id}-a{idx}",
        kind="log",
        source="shs",
        urt=UrtTime(at_us=base_attempt_us + idx),
        uri=att_uri,
        inputs=(DataRef(urn=inc_urn, role="incident", sensitivity=sensitivity),),
        outputs=(DataRef(urn=out_urn, role="repair", digest=digest, sensitivity=sensitivity),),
        status=att_status,
        repository="heyasa/self-healing-sandboxes",
        actor=f"shs:{svc_slug}",
        sensitivity=sensitivity,
        owner_principal=principal,
        causation_id=parent_id,
        run_id=parent_id,
        parent_run_id=parent_id,
        call_path=f"/{parent_id}/tier-{_slug(tier_str, '0')}/a{idx}",
        stage="started" if att_status == "started" else "completed",
        log_type="error" if att_status == "failed" else "lifecycle",
        summary=f"tier-{tier_str} {service}: {diagnosis} ({raw_outcome})",
        metadata={
            "tier": tier,
            "service": service,
            "outcome": raw_outcome,
            "elapsed_ms": attempt.get("elapsed_ms"),
            "cost_units": attempt.get("cost_units"),
            "diagnosis": diagnosis,
        },
        custody=Custody(
            commissioned_by="shs:router",
            delegation_chain=(f"shs:{reporter_slug}", "shs:router"),
            executed_by=f"shs:{svc_slug}",
            recipients=("group:ops", "agent:heyasa"),
        ),
    )


def _normalize_shs_incident(
    inc: dict[str, Any],
    *,
    principal: str,
    sensitivity: str,
) -> list[UrtEventRecord]:
    inc_id, target, opened_us, closed_us, urt, attempts = _parse_shs_incident_header(inc)
    parent_rec, parent_id, inc_slug, inc_urn, reporter_slug, sig_raw = _build_shs_incident_parent(
        inc, inc_id=inc_id, target=target, urt=urt, attempt_count=len(attempts),
        principal=principal, sensitivity=sensitivity,
    )
    records = [parent_rec]
    base_attempt_us = closed_us or opened_us
    for idx, attempt in enumerate(attempts):
        records.append(
            _build_shs_attempt_record(
                attempt, idx=idx, parent_id=parent_id, inc_slug=inc_slug, inc_urn=inc_urn,
                reporter_slug=reporter_slug, sig_raw=sig_raw, base_attempt_us=base_attempt_us,
                principal=principal, sensitivity=sensitivity,
            )
        )
    return records


def _parse_watchdog_unresolved(payload: dict[str, Any]) -> tuple[bool, list[str]]:
    healthy = payload.get("healthy")
    unresolved = payload.get("unresolved")
    if type(healthy) is not bool or not isinstance(unresolved, list):
        raise ValueError("SHS watchdog report requires bool healthy and list unresolved")
    for item in unresolved:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("SHS watchdog unresolved entries must be non-empty strings")
    return healthy, unresolved


def _parse_watchdog_blocked(payload: dict[str, Any]) -> dict[str, int]:
    blocked_raw = payload.get("blocked")
    if blocked_raw is None:
        return {}
    if not isinstance(blocked_raw, dict):
        raise ValueError("SHS watchdog blocked must be an object")
    active_blocked: dict[str, int] = {}
    for key, count in sorted(blocked_raw.items()):
        if not isinstance(key, str) or not key.strip() or type(count) is not int or count < 0:
            raise ValueError(f"invalid SHS watchdog blocked entry: {key!r}={count!r}")
        if count > 0:
            active_blocked[key.strip()] = count
    return active_blocked


def _parse_watchdog_delivery(payload: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    delivery_raw = payload.get("delivery")
    if delivery_raw is not None and not isinstance(delivery_raw, dict):
        raise ValueError("SHS watchdog delivery must be an object")
    delivery_status = str((delivery_raw or {}).get("status") or "").strip().lower()
    return delivery_raw, delivery_status


def _resolve_watchdog_run_id(payload: dict[str, Any]) -> str:
    raw_run = payload.get("run_id")
    if isinstance(raw_run, str) and raw_run.strip():
        return f"shs-watch-{_slug(raw_run)}"
    return "shs-watch-" + _canonical_digest(payload)[:16]


def _format_watchdog_summary(healthy: bool, unresolved_count: int, blocked_total: int, delivery_status: str) -> str:
    summary = f"SHS watchdog cycle: healthy={healthy}, unresolved={unresolved_count}"
    if blocked_total:
        return summary + f", blocked={blocked_total}"
    if delivery_status in ("blocked", "stalled"):
        return summary + f", delivery={delivery_status}"
    return summary


def _build_watchdog_summary_meta(
    healthy: bool,
    unresolved_count: int,
    process_healthy: bool | None,
    active_blocked: dict[str, int],
    jobs: dict[str, Any],
    delivery_raw: dict[str, Any] | None,
    delivery_status: str,
) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "healthy": healthy,
        "process_healthy": bool(healthy and unresolved_count == 0) if process_healthy is None else process_healthy,
        "unresolved_count": unresolved_count,
        "blocked": dict(active_blocked),
        "blocked_count": sum(active_blocked.values()),
        "jobs": dict(jobs),
    }
    if isinstance(delivery_raw, dict):
        meta["delivery_status"] = delivery_status
        meta["making_progress"] = delivery_raw.get("making_progress")
    return meta


def _build_watchdog_summary_record(
    payload: dict[str, Any],
    *,
    run_id: str,
    checked_us: int,
    healthy: bool,
    unresolved: list[str],
    process_healthy: bool | None,
    active_blocked: dict[str, int],
    delivery_raw: dict[str, Any] | None,
    delivery_status: str,
    principal: str,
    sensitivity: str,
) -> UrtEventRecord:
    delivery_failed = bool(active_blocked) or delivery_status in ("blocked", "stalled")
    status = "succeeded" if healthy and not unresolved and not delivery_failed else "failed"
    jobs = payload.get("jobs") if isinstance(payload.get("jobs"), dict) else {}
    summary = _format_watchdog_summary(healthy, len(unresolved), sum(active_blocked.values()), delivery_status)
    meta = _build_watchdog_summary_meta(
        healthy, len(unresolved), process_healthy, active_blocked, jobs, delivery_raw, delivery_status
    )
    return UrtEventRecord(
        event_id=run_id,
        kind="log",
        source="shs",
        urt=UrtTime(at_us=checked_us),
        uri=OperationUri.parse("proc://shs/watchdog/cycle/v1"),
        inputs=(DataRef(urn="urn:uritime:shs:host:watchdog", role="watchdog", sensitivity=sensitivity),),
        outputs=(DataRef(urn=f"urn:uritime:shs:watchdog:{run_id}", role="snapshot", sensitivity=sensitivity),),
        status=status,
        repository="heyasa/self-healing-sandboxes",
        actor="shs:watchdog",
        sensitivity=sensitivity,
        owner_principal=principal,
        run_id=run_id,
        call_path=f"/{run_id}/cycle",
        stage="completed",
        log_type="error" if status == "failed" else "lifecycle",
        summary=summary,
        metadata=meta,
        custody=Custody(
            commissioned_by="shs:watchdog",
            executed_by="shs:watchdog",
            recipients=("group:ops", "agent:heyasa"),
        ),
    )


def _watchdog_finding_record(
    *,
    event_id: str,
    at_us: int,
    uri: str,
    run_id: str,
    out_urn: str,
    call_path: str,
    summary: str,
    metadata: dict[str, Any],
    principal: str,
    sensitivity: str,
) -> UrtEventRecord:
    return UrtEventRecord(
        event_id=event_id,
        kind="log",
        source="shs",
        urt=UrtTime(at_us=at_us),
        uri=OperationUri.parse(uri),
        inputs=(DataRef(urn=f"urn:uritime:shs:watchdog:{run_id}", role="snapshot", sensitivity=sensitivity),),
        outputs=(DataRef(urn=out_urn, role="finding", sensitivity=sensitivity),),
        status="failed",
        repository="heyasa/self-healing-sandboxes",
        actor="shs:watchdog",
        sensitivity=sensitivity,
        owner_principal=principal,
        causation_id=run_id,
        run_id=run_id,
        parent_run_id=run_id,
        call_path=call_path,
        stage="completed",
        log_type="error",
        summary=summary,
        metadata=metadata,
        custody=Custody(
            commissioned_by="shs:watchdog",
            executed_by="shs:watchdog",
            recipients=("group:ops", "agent:heyasa"),
        ),
    )


def _build_watchdog_finding_records(
    run_id: str,
    checked_us: int,
    unresolved: list[str],
    active_blocked: dict[str, int],
    delivery_status: str,
    *,
    principal: str,
    sensitivity: str,
) -> list[UrtEventRecord]:
    records: list[UrtEventRecord] = []
    for idx, issue in enumerate(unresolved):
        issue_slug = _slug(issue)
        records.append(_watchdog_finding_record(
            event_id=f"{run_id}-u{idx}",
            at_us=checked_us + idx,
            uri=f"proc://shs/watchdog/issue/{issue_slug}",
            run_id=run_id,
            out_urn=f"urn:uritime:shs:issue:{issue_slug}",
            call_path=f"/{run_id}/unresolved/{issue_slug}",
            summary=f"SHS watchdog unresolved: {issue}",
            metadata={"issue": issue},
            principal=principal,
            sensitivity=sensitivity,
        ))
    for b_idx, (blocker_key, count) in enumerate(active_blocked.items()):
        blocker_slug = _slug(blocker_key)
        records.append(_watchdog_finding_record(
            event_id=f"{run_id}-b{b_idx}",
            at_us=checked_us + len(unresolved) + b_idx,
            uri=f"proc://shs/watchdog/blocker/{blocker_slug}",
            run_id=run_id,
            out_urn=f"urn:uritime:shs:blocker:{blocker_slug}",
            call_path=f"/{run_id}/blocked/{blocker_slug}",
            summary=f"SHS watchdog backlog blocker: {blocker_key} (count={count})",
            metadata={"blocker": blocker_key, "count": count, "reason_code": f"shs_blocked:{blocker_slug}"},
            principal=principal,
            sensitivity=sensitivity,
        ))
    if not active_blocked and delivery_status in ("blocked", "stalled"):
        d_slug = _slug(delivery_status)
        records.append(_watchdog_finding_record(
            event_id=f"{run_id}-d0",
            at_us=checked_us + len(unresolved),
            uri=f"proc://shs/watchdog/blocker/delivery-{d_slug}",
            run_id=run_id,
            out_urn=f"urn:uritime:shs:blocker:delivery-{d_slug}",
            call_path=f"/{run_id}/blocked/delivery-{d_slug}",
            summary=f"SHS watchdog delivery {delivery_status}",
            metadata={"delivery_status": delivery_status, "reason_code": f"shs_delivery:{d_slug}"},
            principal=principal,
            sensitivity=sensitivity,
        ))
    return records


def _normalize_shs_watchdog(
    payload: dict[str, Any],
    *,
    principal: str,
    sensitivity: str,
) -> list[UrtEventRecord]:
    checked_us = _parse_timestamp_us(payload.get("checked_at"), field_name="checked_at")
    healthy, unresolved = _parse_watchdog_unresolved(payload)
    process_healthy = payload.get("process_healthy")
    if process_healthy is not None and type(process_healthy) is not bool:
        raise ValueError("SHS watchdog process_healthy must be a bool")
    active_blocked = _parse_watchdog_blocked(payload)
    delivery_raw, delivery_status = _parse_watchdog_delivery(payload)
    run_id = _resolve_watchdog_run_id(payload)
    summary_rec = _build_watchdog_summary_record(
        payload,
        run_id=run_id,
        checked_us=checked_us,
        healthy=healthy,
        unresolved=unresolved,
        process_healthy=process_healthy,
        active_blocked=active_blocked,
        delivery_raw=delivery_raw,
        delivery_status=delivery_status,
        principal=principal,
        sensitivity=sensitivity,
    )
    findings = _build_watchdog_finding_records(
        run_id, checked_us, unresolved, active_blocked, delivery_status,
        principal=principal, sensitivity=sensitivity,
    )
    return [summary_rec, *findings]


def adapt_shs_incidents(
    payload: dict[str, Any],
    *,
    principal: str = "shs",
    sensitivity: str = "internal",
) -> list[UrtEventRecord]:
    """Convert SHS `/incidents` feed or watchdog `last.json` snapshot into UrtEventRecords (fail-closed)."""
    if not isinstance(payload, dict):
        raise ValueError("SHS payload must be a JSON object")
    if isinstance(payload.get("incidents"), list):
        records: list[UrtEventRecord] = []
        for inc in payload["incidents"]:
            if not isinstance(inc, dict):
                raise ValueError("SHS incident entry must be an object")
            records.extend(_normalize_shs_incident(inc, principal=principal, sensitivity=sensitivity))
        return records
    if "healthy" in payload and "unresolved" in payload and "checked_at" in payload:
        return _normalize_shs_watchdog(payload, principal=principal, sensitivity=sensitivity)
    raise ValueError("unrecognized SHS payload format; expected 'incidents' list or watchdog snapshot")

