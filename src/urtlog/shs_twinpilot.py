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


def _normalize_shs_incident(
    inc: dict[str, Any],
    *,
    principal: str,
    sensitivity: str,
) -> list[UrtEventRecord]:
    inc_id = inc.get("id")
    target = inc.get("target")
    if not isinstance(inc_id, str) or not inc_id.strip():
        raise ValueError("SHS incident requires non-empty string id")
    if not isinstance(target, str) or not target.strip():
        raise ValueError("SHS incident requires non-empty string target")
    opened_us = _parse_timestamp_us(inc.get("opened"), field_name="incident.opened")
    closed_raw = inc.get("closed")
    closed_us = _parse_timestamp_us(closed_raw, field_name="incident.closed") if closed_raw is not None else None
    if closed_us is not None and closed_us > opened_us:
        urt = UrtTime(at_us=closed_us, start_us=opened_us, end_us=closed_us)
    else:
        urt = UrtTime(at_us=opened_us)

    attempts = inc.get("attempts")
    if attempts is None:
        attempts = []
    if not isinstance(attempts, list):
        raise ValueError("SHS incident attempts must be a list")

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
        summary=f"{target}: {sig_raw} ({raw_status}, attempts={len(attempts)})",
        metadata={
            "incident_id": inc_id,
            "target": target,
            "reporter": inc.get("reporter"),
            "symptom": inc.get("symptom"),
            "signature": inc.get("signature"),
            "fixed_by_tier": inc.get("fixed_by_tier"),
            "start_tier": inc.get("start_tier"),
            "attempt_count": len(attempts),
            "order_id": inc.get("order_id"),
            "last_event": inc.get("last_event"),
        },
        custody=Custody(
            commissioned_by=f"shs:{reporter_slug}",
            executed_by=f"shs:{owner_slug}",
            recipients=("group:ops", "agent:heyasa"),
        ),
    )

    records = [parent_rec]
    base_attempt_us = closed_us or opened_us
    for idx, attempt in enumerate(attempts):
        if not isinstance(attempt, dict):
            raise ValueError("SHS repair attempt must be a dict")
        tier = attempt.get("tier")
        tier_str = str(tier) if isinstance(tier, int) and not isinstance(tier, bool) else "0"
        service = str(attempt.get("service") or "executor")
        svc_slug = _slug(service, "executor")
        raw_source = str(attempt.get("source") or "").strip()
        if _PROC_URI_RE.fullmatch(raw_source):
            att_uri = OperationUri.parse(raw_source)
        else:
            att_uri = OperationUri.parse(f"proc://shs/repairs/{svc_slug}/tier-{_slug(tier_str, '0')}")
        raw_outcome = str(attempt.get("outcome") or "unknown").strip().lower()
        att_status = _ATTEMPT_STATUS_MAP.get(raw_outcome, "unknown")
        release = str(attempt.get("release") or "").strip()
        out_urn = release if _VALID_URN_RE.fullmatch(release) else f"urn:uritime:shs:repair:{inc_slug}:a{idx}"
        applied = attempt.get("applied_version")
        digest = f"ni:///sha-256;{applied}" if isinstance(applied, str) and _SHA256_HEX_RE.fullmatch(applied) else None
        diagnosis = str(attempt.get("diagnosis") or sig_raw)
        records.append(
            UrtEventRecord(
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
        )
    return records


def _normalize_shs_watchdog(
    payload: dict[str, Any],
    *,
    principal: str,
    sensitivity: str,
) -> list[UrtEventRecord]:
    healthy = payload.get("healthy")
    unresolved = payload.get("unresolved")
    checked_us = _parse_timestamp_us(payload.get("checked_at"), field_name="checked_at")
    if type(healthy) is not bool or not isinstance(unresolved, list):
        raise ValueError("SHS watchdog report requires bool healthy and list unresolved")
    for item in unresolved:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("SHS watchdog unresolved entries must be non-empty strings")

    process_healthy = payload.get("process_healthy")
    if process_healthy is not None and type(process_healthy) is not bool:
        raise ValueError("SHS watchdog process_healthy must be a bool")

    blocked_raw = payload.get("blocked")
    if blocked_raw is None:
        blocked_raw = {}
    elif not isinstance(blocked_raw, dict):
        raise ValueError("SHS watchdog blocked must be an object")
    active_blocked: dict[str, int] = {}
    for key, count in sorted(blocked_raw.items()):
        if not isinstance(key, str) or not key.strip() or type(count) is not int or count < 0:
            raise ValueError(f"invalid SHS watchdog blocked entry: {key!r}={count!r}")
        if count > 0:
            active_blocked[key.strip()] = count

    delivery_raw = payload.get("delivery")
    if delivery_raw is not None and not isinstance(delivery_raw, dict):
        raise ValueError("SHS watchdog delivery must be an object")
    delivery_status = str((delivery_raw or {}).get("status") or "").strip().lower()
    delivery_failed = bool(active_blocked) or delivery_status in ("blocked", "stalled")

    raw_run = payload.get("run_id")
    run_id = f"shs-watch-{_slug(raw_run)}" if isinstance(raw_run, str) and raw_run.strip() else "shs-watch-" + _canonical_digest(payload)[:16]
    jobs = payload.get("jobs") if isinstance(payload.get("jobs"), dict) else {}
    status = "succeeded" if healthy and not unresolved and not delivery_failed else "failed"

    blocked_total = sum(active_blocked.values())
    summary = f"SHS watchdog cycle: healthy={healthy}, unresolved={len(unresolved)}"
    if blocked_total:
        summary += f", blocked={blocked_total}"
    elif delivery_status in ("blocked", "stalled"):
        summary += f", delivery={delivery_status}"

    meta: dict[str, Any] = {
        "healthy": healthy,
        "process_healthy": bool(healthy and not unresolved) if process_healthy is None else process_healthy,
        "unresolved_count": len(unresolved),
        "blocked": dict(active_blocked),
        "blocked_count": blocked_total,
        "jobs": dict(jobs),
    }
    if isinstance(delivery_raw, dict):
        meta["delivery_status"] = delivery_status
        meta["making_progress"] = delivery_raw.get("making_progress")

    summary_rec = UrtEventRecord(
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

    records = [summary_rec]
    for idx, issue in enumerate(unresolved):
        issue_slug = _slug(issue)
        records.append(
            UrtEventRecord(
                event_id=f"{run_id}-u{idx}",
                kind="log",
                source="shs",
                urt=UrtTime(at_us=checked_us + idx),
                uri=OperationUri.parse(f"proc://shs/watchdog/issue/{issue_slug}"),
                inputs=(DataRef(urn=f"urn:uritime:shs:watchdog:{run_id}", role="snapshot", sensitivity=sensitivity),),
                outputs=(DataRef(urn=f"urn:uritime:shs:issue:{issue_slug}", role="finding", sensitivity=sensitivity),),
                status="failed",
                repository="heyasa/self-healing-sandboxes",
                actor="shs:watchdog",
                sensitivity=sensitivity,
                owner_principal=principal,
                causation_id=run_id,
                run_id=run_id,
                parent_run_id=run_id,
                call_path=f"/{run_id}/unresolved/{issue_slug}",
                stage="completed",
                log_type="error",
                summary=f"SHS watchdog unresolved: {issue}",
                metadata={"issue": issue},
                custody=Custody(
                    commissioned_by="shs:watchdog",
                    executed_by="shs:watchdog",
                    recipients=("group:ops", "agent:heyasa"),
                ),
            )
        )
    for b_idx, (blocker_key, count) in enumerate(active_blocked.items()):
        blocker_slug = _slug(blocker_key)
        records.append(
            UrtEventRecord(
                event_id=f"{run_id}-b{b_idx}",
                kind="log",
                source="shs",
                urt=UrtTime(at_us=checked_us + len(unresolved) + b_idx),
                uri=OperationUri.parse(f"proc://shs/watchdog/blocker/{blocker_slug}"),
                inputs=(DataRef(urn=f"urn:uritime:shs:watchdog:{run_id}", role="snapshot", sensitivity=sensitivity),),
                outputs=(DataRef(urn=f"urn:uritime:shs:blocker:{blocker_slug}", role="finding", sensitivity=sensitivity),),
                status="failed",
                repository="heyasa/self-healing-sandboxes",
                actor="shs:watchdog",
                sensitivity=sensitivity,
                owner_principal=principal,
                causation_id=run_id,
                run_id=run_id,
                parent_run_id=run_id,
                call_path=f"/{run_id}/blocked/{blocker_slug}",
                stage="completed",
                log_type="error",
                summary=f"SHS watchdog backlog blocker: {blocker_key} (count={count})",
                metadata={"blocker": blocker_key, "count": count, "reason_code": f"shs_blocked:{blocker_slug}"},
                custody=Custody(
                    commissioned_by="shs:watchdog",
                    executed_by="shs:watchdog",
                    recipients=("group:ops", "agent:heyasa"),
                ),
            )
        )
    if not active_blocked and delivery_status in ("blocked", "stalled"):
        d_slug = _slug(delivery_status)
        records.append(
            UrtEventRecord(
                event_id=f"{run_id}-d0",
                kind="log",
                source="shs",
                urt=UrtTime(at_us=checked_us + len(unresolved)),
                uri=OperationUri.parse(f"proc://shs/watchdog/blocker/delivery-{d_slug}"),
                inputs=(DataRef(urn=f"urn:uritime:shs:watchdog:{run_id}", role="snapshot", sensitivity=sensitivity),),
                outputs=(DataRef(urn=f"urn:uritime:shs:blocker:delivery-{d_slug}", role="finding", sensitivity=sensitivity),),
                status="failed",
                repository="heyasa/self-healing-sandboxes",
                actor="shs:watchdog",
                sensitivity=sensitivity,
                owner_principal=principal,
                causation_id=run_id,
                run_id=run_id,
                parent_run_id=run_id,
                call_path=f"/{run_id}/blocked/delivery-{d_slug}",
                stage="completed",
                log_type="error",
                summary=f"SHS watchdog delivery {delivery_status}",
                metadata={"delivery_status": delivery_status, "reason_code": f"shs_delivery:{d_slug}"},
                custody=Custody(
                    commissioned_by="shs:watchdog",
                    executed_by="shs:watchdog",
                    recipients=("group:ops", "agent:heyasa"),
                ),
            )
        )
    return records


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


def _convert_tp_refs(raw_refs: Any, *, default_role: str, sensitivity: str) -> list[DataRef]:
    if not isinstance(raw_refs, list):
        raise ValueError("TwinPilot input/output refs must be a list")
    refs: list[DataRef] = []
    for item in raw_refs:
        if not isinstance(item, dict):
            raise ValueError("TwinPilot ref entry must be an object")
        urn = item.get("urn")
        if not isinstance(urn, str) or not _VALID_URN_RE.fullmatch(urn):
            raise ValueError(f"invalid TwinPilot ref URN: {urn!r}")
        digest = item.get("digest")
        if digest is not None:
            if not isinstance(digest, str):
                raise ValueError("invalid TwinPilot ref digest type")
            if _SHA256_HEX_RE.fullmatch(digest):
                digest = f"ni:///sha-256;{digest}"
            elif not digest.startswith("ni://"):
                raise ValueError(f"invalid TwinPilot ref digest: {digest!r}")
        refs.append(DataRef(urn=urn, role=default_role, digest=digest, sensitivity=sensitivity))
    return refs


def adapt_twinpilot_observations(
    payload: dict[str, Any],
    *,
    principal: str = "twinpilot",
    sensitivity: str = "internal",
) -> list[UrtEventRecord]:
    """Convert `twinpilot.observations/v1` trace export into UrtEventRecords (fail-closed)."""
    if not isinstance(payload, dict) or payload.get("schema") != "twinpilot.observations/v1":
        raise ValueError("expected twinpilot.observations/v1 payload")
    events = payload.get("events")
    if not isinstance(events, list):
        raise ValueError("twinpilot.observations/v1 requires an 'events' list")

    records: list[UrtEventRecord] = []
    for item in events:
        if not isinstance(item, dict):
            raise ValueError("TwinPilot observation event must be an object")
        event_id = item.get("event_id")
        run = item.get("run")
        parent = item.get("parent")
        cause = item.get("cause")
        at_us = item.get("at_us")
        source = item.get("source")
        target = item.get("target")
        executor = item.get("executor")
        status_raw = item.get("status")
        sensor = item.get("sensor")
        record_sha = item.get("record_sha256")

        if not isinstance(event_id, str) or not _TP_EVENT_ID_RE.fullmatch(event_id):
            raise ValueError(f"invalid TwinPilot event_id: {event_id!r}")
        if not isinstance(run, str) or not _TP_ID_RE.fullmatch(run):
            raise ValueError(f"invalid TwinPilot run: {run!r}")
        if parent is not None and (not isinstance(parent, str) or not _TP_PARENT_RE.fullmatch(parent)):
            raise ValueError(f"invalid TwinPilot parent: {parent!r}")
        if cause is not None and (not isinstance(cause, str) or not _TP_ID_RE.fullmatch(cause)):
            raise ValueError(f"invalid TwinPilot cause: {cause!r}")
        if type(at_us) is not int or not (0 < at_us < 2**62):
            raise ValueError(f"invalid TwinPilot at_us: {at_us!r}")
        if not isinstance(source, str) or not _TP_SOURCE_RE.fullmatch(source):
            raise ValueError(f"invalid TwinPilot source URI: {source!r}")
        if not isinstance(target, str) or not target.strip() or len(target) > 8192:
            raise ValueError("invalid TwinPilot target")
        if not isinstance(executor, str) or not executor.strip() or len(executor) > 1024:
            raise ValueError("invalid TwinPilot executor")
        if not isinstance(status_raw, str) or not status_raw.strip():
            raise ValueError("invalid TwinPilot status")
        if not isinstance(sensor, dict):
            raise ValueError("invalid TwinPilot sensor metadata")
        if not isinstance(record_sha, str) or not _SHA256_HEX_RE.fullmatch(record_sha):
            raise ValueError(f"invalid TwinPilot record_sha256: {record_sha!r}")

        in_refs = _convert_tp_refs(item.get("inputs"), default_role="input", sensitivity=sensitivity)
        out_refs = _convert_tp_refs(item.get("outputs"), default_role="output", sensitivity=sensitivity)
        receipt_urn = f"urn:uritime:twinpilot:receipt:{event_id}"
        if not any(ref.urn == receipt_urn for ref in out_refs):
            out_refs.append(
                DataRef(
                    urn=receipt_urn,
                    role="receipt",
                    digest=f"ni:///sha-256;{record_sha}",
                    sensitivity=sensitivity,
                )
            )

        norm_status = _TP_STATUS_MAP.get(status_raw.strip().lower(), "unknown")
        safe_target = _redact_target(target.strip())
        safe_sensor = {
            k: sensor[k]
            for k in ("method", "status", "http_status", "duration_ms", "up", "down")
            if k in sensor and isinstance(sensor[k], (str, int, float, bool))
        }
        commissioned_by = f"shs:{parent}" if parent else "twinpilot:control"
        delegation = ("shs:router", parent) if parent else ()
        records.append(
            UrtEventRecord(
                event_id=event_id,
                kind="log",
                source="twinpilot",
                urt=UrtTime(at_us=at_us),
                uri=OperationUri.parse(source),
                inputs=tuple(in_refs),
                outputs=tuple(out_refs),
                status=norm_status,
                repository="heyasa/twinpilot",
                actor="twinpilot",
                sensitivity=sensitivity,
                owner_principal=principal,
                causation_id=cause,
                run_id=run,
                parent_run_id=parent,
                stage="started" if norm_status == "started" else "completed",
                log_type="error" if norm_status == "failed" else "lifecycle",
                summary=f"{source} -> {safe_target} ({status_raw.strip().lower()})",
                metadata={
                    "target": safe_target,
                    "record_sha256": record_sha,
                    "sensor": safe_sensor,
                },
                custody=Custody(
                    commissioned_by=commissioned_by,
                    delegation_chain=delegation,
                    executed_by=executor,
                    recipients=("group:ops", "agent:heyasa"),
                ),
            )
        )
    return records
