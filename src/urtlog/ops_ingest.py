"""Operational Koru/FixPlesk ingestion adapters, orphan chain anchoring, and health alerts with IPv6 + URN labels."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import socket
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import chain
from .dsl import (
    VALID_STAGES,
    VALID_STATUSES,
    Custody,
    DataRef,
    OperationUri,
    UrtEventRecord,
    UrtTime,
    parse_utc_us,
)
from .store import _record_from_json

_PROC_IF_INET6 = Path("/proc/net/if_inet6")
_DOC_NET = ipaddress.IPv6Network("2001:db8::/32")
_ULA_NET = ipaddress.IPv6Network("fc00::/7")
_GLOBAL_UNI_NET = ipaddress.IPv6Network("2000::/3")
_KORU_STATUS_MAP = {
    "refused": "failed",
    "failed": "failed",
    "error": "failed",
    "aborted": "canceled",
    "canceled": "canceled",
    "promoted": "succeeded",
    "completed": "succeeded",
    "verified": "succeeded",
    "succeeded": "succeeded",
    "done": "succeeded",
    "planned": "planned",
    "pending": "planned",
}
_FIXPLESK_SENSOR_STATUS_MAP = {
    "warning": "degraded",
    "warn": "degraded",
    "failed": "alert",
    "error": "alert",
    "succeeded": "ok",
    "passed": "ok",
    "healthy": "ok",
    "info": "ok",
}
_FIXPLESK_LOG_STATUS_MAP = {
    "info": "succeeded",
    "pass": "succeeded",
    "passed": "succeeded",
    "ok": "succeeded",
    "healthy": "succeeded",
    "warn": "degraded",
    "warning": "degraded",
    "fail": "failed",
    "failed": "failed",
    "error": "failed",
    "skip": "canceled",
    "skipped": "canceled",
}
_SUPERVISOR_STATUS_MAP = {
    "promoted": "deployed",
    "ok": "succeeded",
    "completed": "succeeded",
    "error": "failed",
    "warn": "unknown",
    "warning": "unknown",
}


def detect_location_label(*, location_ip6: str | None = None, proc_if_inet6: Path = _PROC_IF_INET6) -> dict[str, Any]:
    """Resolve canonical RFC 5952 IPv6 + RFC 8141 URN location identifiers without spawning subprocesses."""
    hostname = re.sub(r"[^A-Za-z0-9._-]+", "-", (socket.gethostname() or "localhost").strip().lower()).strip("-") or "localhost"
    host_urn = f"urn:uritime:host:{hostname}"
    explicit = (location_ip6 or os.environ.get("URTLOG_LOCATION_IP6", "")).strip()
    if explicit:
        ip_txt = explicit.split("/", 1)[0].strip().lstrip("[").rstrip("]")
        addr = ipaddress.IPv6Address(ip_txt)
        if addr.is_unspecified or addr.is_multicast or addr.is_link_local or addr in _DOC_NET:
            raise ValueError(f"unsupported IPv6 scope for location label: {addr.compressed}")
        ip6 = addr.compressed
        return {"ip6": ip6, "ip6_bracketed": f"[{ip6}]", "location_urn": f"urn:uritime:loc:ip6:{ip6}", "host_urn": host_urn, "source": "explicit"}

    candidates: list[tuple[int, str, str]] = []
    if proc_if_inet6.is_file():
        for line in proc_if_inet6.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) < 6 or len(parts[0]) != 32 or parts[3].lower() != "00":
                continue
            try:
                flags = int(parts[4], 16)
                addr = ipaddress.IPv6Address(bytes.fromhex(parts[0]))
            except ValueError:
                continue
            if (flags & 0x60) or addr.is_unspecified or addr.is_multicast or addr.is_link_local or addr in _DOC_NET:
                continue
            rank = 0 if addr in _ULA_NET else (1 if addr in _GLOBAL_UNI_NET else 2)
            candidates.append((rank, parts[5], addr.compressed))
    if candidates:
        candidates.sort()
        _, ifname, ip6 = candidates[0]
        return {"ip6": ip6, "ip6_bracketed": f"[{ip6}]", "location_urn": f"urn:uritime:loc:ip6:{ip6}", "host_urn": host_urn, "interface": ifname, "source": "observed-interface"}
    return {"ip6": "::1", "ip6_bracketed": "[::1]", "location_urn": "urn:uritime:loc:ip6:::1", "host_urn": host_urn, "interface": "lo", "source": "loopback"}


def anchor_store_orphans(store: Any, *, dry_run: bool = True, now_us: int | None = None) -> dict[str, Any]:
    """Run orphan-chain prefix anchoring via UrtLogStore connection/transaction helpers."""
    ts_us = int(now_us if now_us is not None else datetime.now(UTC).timestamp() * 1_000_000)
    with store._event_connection() as conn:
        if dry_run:
            return chain.anchor_orphaned_prefix(conn, now_us=ts_us, dry_run=True)
        with store._event_transaction(conn):
            report = chain.anchor_orphaned_prefix(conn, now_us=ts_us, dry_run=False)
        report["verify"] = chain.verify(conn)
        return report


_SKIP_DIR_PARTS = frozenset({".git", ".worktrees", ".venv", "venv", "node_modules", "__pycache__"})
_KORU_JSONL_PATTERNS = (
    "events.jsonl",
    "*/events.jsonl",
    "runs/*/events.jsonl",
    ".koru/runs/*/events.jsonl",
    "*/*/.koru/runs/*/events.jsonl",
)
_FIXPLESK_JSONL_PATTERNS = (
    "uribus.jsonl",
    "*.uribus.jsonl",
    "*/uribus.jsonl",
    ".subactor/recovery/*.uribus.jsonl",
    ".subactor/recovery/*/uribus.jsonl",
    "*/*/.subactor/recovery/*.uribus.jsonl",
    "*/*/.subactor/recovery/*/uribus.jsonl",
    "events.jsonl",
    "*/events.jsonl",
)


def _iter_jsonl_files(
    path: Path,
    patterns: tuple[str, ...] = ("events.jsonl", "*/events.jsonl"),
) -> list[Path]:
    target = Path(path)
    if target.is_file():
        return [target]
    if target.is_dir():
        seen: dict[Path, int] = {}
        for pattern in patterns:
            for candidate in target.glob(pattern):
                if not candidate.is_file():
                    continue
                rel_parts = candidate.relative_to(target).parts
                if any(part in _SKIP_DIR_PARTS for part in rel_parts):
                    continue
                if candidate not in seen:
                    seen[candidate] = candidate.stat().st_mtime_ns
        return [p for p, _ in sorted(seen.items(), key=lambda kv: (-kv[1], str(kv[0])))]
    raise FileNotFoundError(f"ingest path does not exist: {path}")


def adapt_koru_events_jsonl(
    path: Path, *, principal: str = "koru", location_ip6: str | None = None, limit: int = 5000,
) -> list[UrtEventRecord]:
    """Convert Koru `.koru/runs/*/events.jsonl` streams into canonical UrtEventRecord items."""
    loc = detect_location_label(location_ip6=location_ip6)
    out: list[UrtEventRecord] = []
    for jsonl_file in _iter_jsonl_files(path, _KORU_JSONL_PATTERNS):
        for idx, raw_line in enumerate(jsonl_file.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if not raw_line.strip():
                continue
            item = json.loads(raw_line)
            if not isinstance(item, dict):
                continue
            run_id = re.sub(r"[^A-Za-z0-9._-]+", "-", str(item.get("run_id") or jsonl_file.parent.name).strip()).strip("-") or "unknown"
            phase = re.sub(r"[^a-z0-9-]+", "-", str(item.get("phase") or "event").strip().lower()).strip("-") or "event"
            seq = int(item.get("seq") or idx)
            at_raw = str(item.get("at") or "").strip()
            at_us = parse_utc_us(at_raw) if at_raw else int(datetime.now(UTC).timestamp() * 1_000_000)
            status = _KORU_STATUS_MAP.get(phase, "started")
            digest = hashlib.sha256(f"{run_id}|{seq}|{phase}|{at_raw}".encode()).hexdigest()[:16]
            data = item.get("data") if isinstance(item.get("data"), dict) else {}
            code = str(data.get("code") or "").strip()
            summary = f"koru run {run_id} phase={phase}" + (f" ({code})" if code else "")
            out.append(
                UrtEventRecord(
                    event_id=f"koru-{digest}",
                    kind="log",
                    source="koru",
                    urt=UrtTime(at_us=at_us),
                    uri=OperationUri.parse(f"proc://koru/run/{phase}"),
                    inputs=(DataRef(urn=f"urn:koru:run:{run_id}"),),
                    outputs=(DataRef(urn=loc["location_urn"]),),
                    status=status,
                    actor=principal,
                    owner_principal=principal,
                    run_id=run_id,
                    summary=summary[:240],
                    metadata={
                        "run_id": run_id,
                        "seq": seq,
                        "phase": phase,
                        "manifest_hash": item.get("manifest_hash"),
                        "data": data,
                        "location_ip6": loc["ip6"],
                        "location_urn": loc["location_urn"],
                        "host_urn": loc["host_urn"],
                    },
                    custody=Custody(commissioned_by=principal, executed_by="koru"),
                )
            )
            if len(out) >= limit:
                return out
    return out


def _normalize_fixplesk_sensor_item(item: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(item)
    if normalized.get("kind") == "sensor":
        raw_status = str(normalized.get("status") or "").strip().lower()
        mapped = _FIXPLESK_SENSOR_STATUS_MAP.get(raw_status)
        if mapped is not None:
            normalized["status"] = mapped
            normalized["metadata"] = {
                **dict(normalized.get("metadata") or {}),
                "raw_status": raw_status,
            }
    return normalized


def _adapt_fixplesk_envelope_record(item: dict[str, Any], loc: dict[str, Any]) -> UrtEventRecord:
    normalized = _normalize_fixplesk_sensor_item(item)
    rec = _record_from_json(json.dumps(normalized))
    src = rec.source if str(rec.source).startswith("fixplesk") else "fixplesk"
    meta = {
        **dict(rec.metadata),
        "location_ip6": loc["ip6"],
        "location_urn": loc["location_urn"],
        "host_urn": loc["host_urn"],
    }
    outs = (
        rec.outputs
        if any(r.urn == loc["location_urn"] for r in rec.outputs)
        else (*rec.outputs, DataRef(urn=loc["location_urn"]))
    )
    return UrtEventRecord(
        event_id=rec.event_id, kind=rec.kind, source=src, urt=rec.urt, uri=rec.uri,
        inputs=rec.inputs, outputs=outs, status=rec.status, repository=rec.repository,
        actor=rec.actor, sensitivity=rec.sensitivity, owner_principal=rec.owner_principal,
        causation_id=rec.causation_id, summary=rec.summary, metadata=meta,
        run_id=rec.run_id, parent_run_id=rec.parent_run_id, call_path=rec.call_path,
        stage=rec.stage, log_type=rec.log_type, log_urn=rec.log_urn, custody=rec.custody,
    )


def _resolve_fixplesk_log_uri(item: dict[str, Any], event_type: str) -> str:
    uri_raw = str(item.get("uri") or "").strip()
    if uri_raw:
        return uri_raw
    if event_type:
        event_slug = re.sub(r"[^a-z0-9._-]+", "-", event_type.lower()).strip("-") or "probe"
        return f"proc://fixplesk/pentest/{event_slug}"
    return "proc://fixplesk/security/probe"


def _resolve_fixplesk_log_status(item: dict[str, Any]) -> tuple[str, str]:
    raw_status = str(item.get("status") or "succeeded").strip() or "succeeded"
    lower_status = raw_status.lower()
    mapped_status = _FIXPLESK_LOG_STATUS_MAP.get(lower_status, lower_status)
    status = mapped_status if mapped_status in VALID_STATUSES else "unknown"
    return raw_status, status


def _resolve_fixplesk_log_summary(
    item: dict[str, Any],
    *,
    event_type: str,
    control: str,
    target_id: str,
    uri_raw: str,
) -> str:
    summary_raw = str(item.get("summary") or "").strip()
    if summary_raw:
        return summary_raw
    return " ".join(p for p in (event_type, control, target_id) if p) or uri_raw


def _build_fixplesk_log_metadata(
    item: dict[str, Any],
    loc: dict[str, Any],
    *,
    status: str,
    raw_status: str,
    event_type: str,
    control: str,
    target_id: str,
) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "location_ip6": loc["ip6"],
        "location_urn": loc["location_urn"],
        "host_urn": loc["host_urn"],
    }
    optional = (
        ("raw_status", raw_status if status != raw_status else None),
        ("event_type", event_type or None),
        ("control", control or None),
        ("target_id", target_id or None),
        ("schema", item.get("schema") or None),
    )
    for key, val in optional:
        if val:
            meta[key] = val
    return meta


def _adapt_fixplesk_log_record(
    item: dict[str, Any],
    idx: int,
    *,
    principal: str,
    loc: dict[str, Any],
) -> UrtEventRecord:
    at_raw = str(item.get("at") or item.get("timestamp") or "").strip()
    at_us = parse_utc_us(at_raw) if at_raw else int(datetime.now(UTC).timestamp() * 1_000_000)
    event_type = str(item.get("event_type") or "").strip()
    uri_raw = _resolve_fixplesk_log_uri(item, event_type)
    raw_status, status = _resolve_fixplesk_log_status(item)
    control = str(item.get("control") or "").strip()
    target_id = str(item.get("target_id") or "").strip()
    summary_raw = _resolve_fixplesk_log_summary(
        item, event_type=event_type, control=control, target_id=target_id, uri_raw=uri_raw
    )
    digest = hashlib.sha256(f"{uri_raw}|{raw_status}|{at_raw}|{idx}".encode()).hexdigest()[:16]
    meta = _build_fixplesk_log_metadata(
        item, loc, status=status, raw_status=raw_status, event_type=event_type, control=control, target_id=target_id
    )
    return UrtEventRecord(
        event_id=f"fixplesk-{digest}", kind="log", source="fixplesk",
        urt=UrtTime(at_us=at_us), uri=OperationUri.parse(uri_raw),
        outputs=(DataRef(urn=loc["location_urn"]),), status=status, actor=principal,
        owner_principal=principal, summary=summary_raw[:240],
        metadata=meta,
        custody=Custody(commissioned_by=principal, executed_by="fixplesk"),
    )


def _adapt_fixplesk_line(
    raw_line: str,
    idx: int,
    *,
    principal: str,
    loc: dict[str, Any],
) -> UrtEventRecord | None:
    if not raw_line.strip():
        return None
    item = json.loads(raw_line)
    if not isinstance(item, dict):
        return None
    if "event_id" in item and "urt" in item and "uri" in item:
        return _adapt_fixplesk_envelope_record(item, loc)
    return _adapt_fixplesk_log_record(item, idx, principal=principal, loc=loc)


def adapt_fixplesk_uribus_jsonl(
    path: Path, *, principal: str = "fixplesk", location_ip6: str | None = None, limit: int = 5000,
) -> list[UrtEventRecord]:
    """Normalize FixPlesk UriBus JSONL records with canonical IPv6 + URN location bindings."""
    loc = detect_location_label(location_ip6=location_ip6)
    out: list[UrtEventRecord] = []
    for jsonl_file in _iter_jsonl_files(path, _FIXPLESK_JSONL_PATTERNS):
        for idx, raw_line in enumerate(jsonl_file.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            rec = _adapt_fixplesk_line(raw_line, idx, principal=principal, loc=loc)
            if rec is None:
                continue
            out.append(rec)
            if len(out) >= limit:
                return out
    return out


def _supervisor_receipt_to_record(
    item: dict[str, Any], *, principal: str, loc: dict[str, Any],
) -> UrtEventRecord:
    at_raw = str(item.get("verifiedAt") or item.get("timestamp") or "").strip()
    at_us = parse_utc_us(at_raw) if at_raw else int(datetime.now(UTC).timestamp() * 1_000_000)
    raw_status = str(item.get("status") or "unknown").strip().lower()
    mapped = _SUPERVISOR_STATUS_MAP.get(raw_status, raw_status)
    status = mapped if mapped in VALID_STATUSES else "unknown"
    unit = str(item.get("unit") or item.get("serviceId") or "subactor-supervisor.service").strip()
    unit_slug = re.sub(r"[^a-z0-9._-]+", "-", unit.lower()).strip("-") or "subactor-supervisor"
    target_sha = str(item.get("targetSha") or "").strip()
    digest = hashlib.sha256(f"{unit}|{raw_status}|{target_sha}|{at_raw}".encode()).hexdigest()[:16]
    actor = str(item.get("actor") or principal).strip() or principal
    stage = "deployed" if status == "deployed" else "completed"
    meta: dict[str, Any] = {
        "schema": item.get("schema"),
        "serviceId": item.get("serviceId"),
        "unit": unit,
        "targetSha": target_sha or None,
        "code": item.get("code"),
        "attestationKind": item.get("attestationKind"),
        "location_ip6": loc["ip6"],
        "location_urn": loc["location_urn"],
        "host_urn": loc["host_urn"],
    }
    if status != raw_status:
        meta["raw_status"] = raw_status
    summary = f"service-update {unit} {raw_status} {target_sha[:12]}".strip()[:240]
    return UrtEventRecord(
        event_id=f"sup-receipt-{digest}",
        kind="log",
        source="subactor-supervisor",
        urt=UrtTime(at_us=at_us),
        uri=OperationUri.parse(f"proc://subactor/supervisor/service-update/{status}"),
        inputs=(DataRef(urn=f"urn:subactor:service:{unit_slug}"),),
        outputs=(DataRef(urn=loc["location_urn"]), DataRef(urn=loc["host_urn"])),
        status=status,
        stage=stage,
        actor=actor,
        owner_principal=actor,
        summary=summary,
        metadata=meta,
        custody=Custody(commissioned_by=principal, executed_by=actor),
    )


def _nonempty_str(value: Any, default: str) -> str:
    """Return trimmed `value` as text or fall back to `default` when blank."""
    return str(value or default).strip() or default


def _collect_tail_jsonl_lines(path: Path, *, limit: int) -> list[str]:
    """Read non-empty JSONL lines from `path` keeping only the newest `limit` entries."""
    entries: list[str] = []
    for jsonl_file in _iter_jsonl_files(path):
        for raw_line in jsonl_file.read_text(encoding="utf-8", errors="replace").splitlines():
            if raw_line.strip():
                entries.append(raw_line)
    # Keep the newest tail entries so bounded periodic ingest never stalls on historical head records.
    if limit > 0 and len(entries) > limit:
        return entries[-limit:]
    return entries


def _parse_supervisor_at_us(item: dict[str, Any]) -> tuple[str, int]:
    """Resolve raw timestamp string and microsecond timestamp for a supervisor event."""
    at_raw = str(item.get("timestamp") or item.get("at") or "").strip()
    at_us = parse_utc_us(at_raw) if at_raw else int(datetime.now(UTC).timestamp() * 1_000_000)
    return at_raw, at_us


def _supervisor_event_id(
    item: dict[str, Any], details: dict[str, Any], action: str, at_raw: str, raw_line: str
) -> str:
    """Build a `sup-` prefixed event ID from explicit IDs or a deterministic hash."""
    raw_event_id = str(details.get("eventId") or item.get("event_id") or "").strip()
    if raw_event_id:
        clean_id = re.sub(r"[^A-Za-z0-9._:-]+", "-", raw_event_id).strip("-")
        return clean_id if clean_id.startswith("sup-") else f"sup-{clean_id}"
    digest = hashlib.sha256(f"{action}|{at_raw}|{raw_line}".encode()).hexdigest()[:16]
    return f"sup-{digest}"


def _supervisor_event_uri(item: dict[str, Any], action: str) -> str:
    """Resolve explicit operation URI or derive one under `proc://subactor/supervisor/event/`."""
    uri_raw = str(item.get("uri") or "").strip()
    if uri_raw:
        return uri_raw
    action_slug = re.sub(r"[^a-z0-9._-]+", "-", action.lower()).strip("-") or "event"
    return f"proc://subactor/supervisor/event/{action_slug}"


def _normalize_supervisor_status_stage(item: dict[str, Any]) -> tuple[str, str, str]:
    """Return `(raw_status, normalized_status, stage)` for a supervisor event record."""
    raw_status = str(item.get("status") or "succeeded").strip().lower()
    mapped = _SUPERVISOR_STATUS_MAP.get(raw_status, raw_status)
    status = mapped if mapped in VALID_STATUSES else "unknown"
    stage_raw = str(item.get("stage") or "completed").strip().lower()
    stage = stage_raw if stage_raw in VALID_STAGES else "completed"
    return raw_status, status, stage


def _supervisor_project_inputs_summary(details: dict[str, Any], action: str) -> tuple[tuple[DataRef, ...], str]:
    """Build project input URN reference and bounded summary string."""
    project = str(details.get("project") or "").strip()
    project_slug = re.sub(r"[^a-z0-9._-]+", "-", project.lower()).strip("-")
    inputs = (DataRef(urn=f"urn:subactor:project:{project_slug}"),) if project_slug else ()
    summary = (f"{action} ({project})" if project else action)[:240]
    return inputs, summary


def _supervisor_event_to_record(
    item: dict[str, Any], *, raw_line: str, principal: str, loc: dict[str, Any]
) -> UrtEventRecord:
    """Normalize a single parsed supervisor event JSON dict into `UrtEventRecord`."""
    details = item.get("details") if isinstance(item.get("details"), dict) else {}
    action = _nonempty_str(item.get("action") or details.get("type"), "supervisor.event")
    at_raw, at_us = _parse_supervisor_at_us(item)
    event_id = _supervisor_event_id(item, details, action, at_raw, raw_line)
    uri_raw = _supervisor_event_uri(item, action)
    raw_status, status, stage = _normalize_supervisor_status_stage(item)
    actor = _nonempty_str(item.get("actor"), principal)
    src = _nonempty_str(details.get("source"), "subactor-supervisor")
    inputs, summary = _supervisor_project_inputs_summary(details, action)
    meta: dict[str, Any] = {
        "schema": item.get("schema"),
        "action": action,
        "host": item.get("host"),
        "details": details,
        "location_ip6": loc["ip6"],
        "location_urn": loc["location_urn"],
        "host_urn": loc["host_urn"],
    }
    if status != raw_status:
        meta["raw_status"] = raw_status

    return UrtEventRecord(
        event_id=event_id,
        kind="log",
        source=src,
        urt=UrtTime(at_us=at_us),
        uri=OperationUri.parse(uri_raw),
        inputs=inputs,
        outputs=(DataRef(urn=loc["location_urn"]), DataRef(urn=loc["host_urn"])),
        status=status,
        stage=stage,
        actor=actor,
        owner_principal=actor,
        summary=summary,
        metadata=meta,
        custody=Custody(commissioned_by=principal, executed_by=actor),
    )


def adapt_supervisor_events_jsonl(
    path: Path, *, principal: str = "subactor:supervisor", location_ip6: str | None = None, limit: int = 5000,
) -> list[UrtEventRecord]:
    """Convert `supervisor-events.jsonl` streams into canonical UrtEventRecord items with IPv6 + URN labels."""
    loc = detect_location_label(location_ip6=location_ip6)
    entries = _collect_tail_jsonl_lines(path, limit=limit)
    out: list[UrtEventRecord] = []
    for raw_line in entries:
        item = json.loads(raw_line)
        if not isinstance(item, dict):
            continue
        if item.get("schema") == "wellmanifest.service-update-receipt/v1":
            out.append(_supervisor_receipt_to_record(item, principal=principal, loc=loc))
            continue
        out.append(_supervisor_event_to_record(item, raw_line=raw_line, principal=principal, loc=loc))
    return out


def collect_health_alerts(
    conn: sqlite3.Connection,
    *,
    max_eval_failed: int = 50,
    max_willman_failed: int = 1,
    max_heyasa_started: int = 5,
    max_unsettled_plans: int = 50,
    location_ip6: str | None = None,
) -> dict[str, Any]:
    """Compute central URTLog operational health metrics and structured IPv6/URN alerts."""
    loc = detect_location_label(location_ip6=location_ip6)
    eval_failed = conn.execute("SELECT count(*) FROM events WHERE source='operation-evaluator' AND status='failed'").fetchone()[0]
    willman_failed = conn.execute("SELECT count(*) FROM events WHERE source='willman.rest' AND status='failed'").fetchone()[0]
    heyasa_started = conn.execute("SELECT count(*) FROM events WHERE source='heyasa.willman' AND status='started'").fetchone()[0]
    uribus_planned_total = conn.execute("SELECT count(*) FROM events WHERE source='uribus' AND kind='intent' AND status='planned'").fetchone()[0]
    uribus_unsettled_plans = conn.execute(
        "SELECT count(*) FROM events p WHERE p.source='uribus' AND p.kind='intent' AND p.status='planned' "
        "AND NOT EXISTS (SELECT 1 FROM events l WHERE l.causation_id=p.event_id AND l.kind='log')"
    ).fetchone()[0]
    orphaned_chain_links = conn.execute(
        "SELECT count(*) FROM event_chain c LEFT JOIN events e ON e.event_id=c.event_id "
        "LEFT JOIN archived_event_ids a ON a.event_id=c.event_id WHERE e.event_id IS NULL AND a.event_id IS NULL"
    ).fetchone()[0]
    koru_events = conn.execute("SELECT count(*) FROM events WHERE source='koru'").fetchone()[0]
    fixplesk_events = conn.execute("SELECT count(*) FROM events WHERE source LIKE 'fixplesk%'").fetchone()[0]
    supervisor_events = conn.execute("SELECT count(*) FROM events WHERE source='subactor-supervisor'").fetchone()[0]

    checks = [
        ("URTLOG-CHAIN-ORPHANS", "critical", "urn:uritime:urtlog:chain:central", orphaned_chain_links, 0),
        ("EVAL-FAILED-BACKLOG", "warn", "urn:uritime:source:operation-evaluator", eval_failed, max_eval_failed),
        ("WILLMAN-REST-FAILED", "warn", "urn:uritime:source:willman.rest", willman_failed, max_willman_failed),
        ("HEYASA-WILLMAN-STARTED", "warn", "urn:uritime:source:heyasa.willman", heyasa_started, max_heyasa_started),
        ("URIBUS-UNSETTLED-PLANS", "warn", "urn:uritime:source:uribus", uribus_unsettled_plans, max_unsettled_plans),
    ]
    alerts = [
        {
            "code": code,
            "severity": sev,
            "resource_urn": r_urn,
            "location_urn": loc["location_urn"],
            "location_ip6": loc["ip6"],
            "observed": int(obs),
            "threshold": int(thresh),
        }
        for code, sev, r_urn, obs, thresh in checks
        if obs > thresh
    ]
    return {
        "schema": "uritime.urtlog.health-alerts/v1",
        "ok": not alerts,
        "status": "healthy" if not alerts else "alert",
        "location": loc,
        "metrics": {
            "orphaned_chain_links": int(orphaned_chain_links),
            "operation_evaluator_failed": int(eval_failed),
            "willman_rest_failed": int(willman_failed),
            "heyasa_willman_started": int(heyasa_started),
            "uribus_planned_total": int(uribus_planned_total),
            "uribus_unsettled_plans": int(uribus_unsettled_plans),
            "koru_events": int(koru_events),
            "fixplesk_events": int(fixplesk_events),
            "supervisor_events": int(supervisor_events),
        },
        "alerts": alerts,
    }


def collect_store_health_alerts(store: Any, **kwargs: Any) -> dict[str, Any]:
    """Open an isolated read-only store connection and return health alert telemetry."""
    with store._event_connection() as conn:
        return collect_health_alerts(conn, **kwargs)
