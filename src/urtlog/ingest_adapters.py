"""Adapters projecting reflex, diagit, monag, heyasa, and willman observations into UrtEventRecord."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Any

from .dsl import Custody, DataRef, OperationUri, UrtEventRecord, UrtTime, parse_utc_us

_SAFE_SEG_RE = re.compile(r"[^A-Za-z0-9_./:-]+")


def _slug(value: Any, fallback: str = "unknown") -> str:
    cleaned = _SAFE_SEG_RE.sub("-", str(value or "").strip()).strip("-/")
    return cleaned or fallback


def _ts_to_us(value: Any, *, fallback_us: int) -> int:
    if isinstance(value, (int, float)) and value > 0:
        return int(float(value) * 1_000_000)
    if isinstance(value, str) and value.strip():
        try:
            return parse_utc_us(value)
        except ValueError:
            pass
    return fallback_us


def _stable_id(prefix: str, payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"{prefix}-{hashlib.sha256(raw).hexdigest()[:16]}"


def _reflex_source_line(value: Any) -> int:
    if value is None or value == "":
        return 0
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ValueError("invalid Reflex source line")
    if isinstance(value, float) and not value.is_integer():
        raise ValueError("invalid Reflex source line")
    try:
        line = int(value)
    except ValueError:
        raise ValueError("invalid Reflex source line") from None
    if line < 0:
        raise ValueError("invalid Reflex source line")
    return line


def adapt_reflex_analysis(
    analysis: dict[str, Any],
    *,
    fallback_ts_us: int | None = None,
    sensitivity: str = "internal",
) -> list[UrtEventRecord]:
    """Convert `reflex.analysis/v1` events and proposals into canonical UrtEventRecords."""
    now_us = fallback_ts_us or int(datetime.now(timezone.utc).timestamp() * 1_000_000)
    records: list[UrtEventRecord] = []

    for evt in analysis.get("events") or ():
        if not isinstance(evt, dict):
            continue
        # A Reflex SQLite import is a read of an existing URTLog observation.
        # Re-emitting that lossy projection would give it a new ID and custody.
        if evt.get("event_type") == "urtlog.event":
            continue
        at_us = _ts_to_us(evt.get("occurred_at"), fallback_us=now_us)
        repo = evt.get("repository") or "unknown/unknown"
        op_raw = str(evt.get("operation") or "").strip()
        if "://" not in op_raw or any(ch.isspace() for ch in op_raw):
            op_raw = f"reflex://subactor/observation/{_slug(op_raw or evt.get('event_type'), 'event')}"
        op_uri = OperationUri.parse(op_raw)
        outcome = str(evt.get("outcome") or "unknown").lower()
        status = {"success": "succeeded", "ok": "succeeded", "failure": "failed", "failed": "failed"}.get(outcome, "unknown")
        fp = _slug(evt.get("fingerprint") or evt.get("key") or _stable_id("fp", evt), "fp")
        digest = evt.get("evidence_digest")
        source_id = evt.get("source_event_id")
        if isinstance(source_id, str) and source_id:
            identity = {"repo": repo, "op": op_uri.raw, "source_id": source_id}
        elif not evt.get("occurred_at") and digest:
            identity = {"repo": repo, "op": op_uri.raw, "digest": digest}
        else:
            identity = {"fp": fp, "at": at_us, "op": op_uri.raw}
        in_urn = f"urn:uritime:reflex:source:{_slug(evt.get('source'), 'unknown')}:{_reflex_source_line(evt.get('line'))}"
        out_urn = f"urn:uritime:reflex:fingerprint:{fp}"
        records.append(
            UrtEventRecord(
                event_id=_stable_id("rfx", identity),
                kind="log",
                source="reflex",
                urt=UrtTime(at_us=at_us),
                uri=op_uri,
                inputs=(DataRef(urn=in_urn, role="evidence", digest=f"ni:///sha-256;{digest}" if digest else None, sensitivity=sensitivity),),
                outputs=(DataRef(urn=out_urn, role="fingerprint", sensitivity=sensitivity),),
                status=status,
                repository=repo,
                actor=str(evt.get("actor") or "subactor/reflex"),
                sensitivity=sensitivity,
                summary=str(evt.get("summary") or f"{evt.get('event_type')} ({outcome}, occurrences={evt.get('occurrences', 1)})"),
                metadata={"occurrences": evt.get("occurrences", 1), "fingerprint": fp,
                          "source_event_id": source_id, "failure_code": evt.get("failure_code")},
            )
        )

    for prop in analysis.get("proposals") or ():
        if not isinstance(prop, dict):
            continue
        pid = prop.get("proposal_id") or _stable_id("prop", prop)
        repo = prop.get("target_repository") or "unknown/unknown"
        code = str(prop.get("proposal_code") or "proposal").lower()
        records.append(
            UrtEventRecord(
                event_id=f"rfx-plan-{pid}",
                kind="intent",
                source="reflex",
                urt=UrtTime(at_us=now_us),
                uri=OperationUri.parse(f"proc://subactor/reflex/inspect/{code}?repo={repo}"),
                inputs=(DataRef(urn=f"urn:uritime:reflex:proposal:{pid}", role="proposal", sensitivity=sensitivity, planned=True),),
                outputs=(DataRef(urn=f"urn:uritime:receipt:reflex:{pid}", role="receipt", sensitivity=sensitivity, planned=True),),
                status="planned",
                repository=repo,
                actor="subactor/reflex",
                sensitivity=sensitivity,
                summary=str(prop.get("title") or prop.get("rationale") or code),
                metadata={"frequency": prop.get("frequency", 1), "confidence": prop.get("confidence")},
            )
        )
    return records


def adapt_diagit_findings(
    report: dict[str, Any],
    *,
    fallback_ts_us: int | None = None,
    sensitivity: str = "internal",
) -> list[UrtEventRecord]:
    """Convert `semcod/diagit` findings / `heyasa.receipt-diagnosis/v1` into canonical UrtEventRecords."""
    now_us = fallback_ts_us or _ts_to_us(report.get("observed_at") or report.get("generated_at"), fallback_us=int(datetime.now(timezone.utc).timestamp() * 1_000_000))
    records: list[UrtEventRecord] = []
    items = report.get("findings") or report.get("items") or report.get("issues") or ()
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        repo = item.get("repository") or item.get("repo") or "fleet/all"
        code = str(item.get("code") or item.get("diagnostic") or "finding").lower()
        sev = str(item.get("severity") or "info").lower()
        status = "failed" if any(k in sev for k in ("crit", "err", "fail", "high")) else "succeeded"
        fid = item.get("id") or _stable_id("dgt", {"idx": idx, "repo": repo, "code": code, "at": now_us})
        records.append(
            UrtEventRecord(
                event_id=f"dgt-{fid}",
                kind="log",
                source="diagit",
                urt=UrtTime(at_us=_ts_to_us(item.get("observed_at"), fallback_us=now_us)),
                uri=OperationUri.parse(f"diagit://fleet/audit/{code}?repo={repo}"),
                inputs=(DataRef(urn=f"urn:uritime:git:repo:{repo}", role="repository", sensitivity=sensitivity),),
                outputs=(DataRef(urn=f"urn:uritime:diagit:finding:{fid}", role="finding", sensitivity=sensitivity),),
                status=status,
                repository=repo,
                actor="semcod/diagit",
                sensitivity=sensitivity,
                summary=str(item.get("message") or item.get("summary") or f"{code} ({sev})"),
                metadata={"severity": sev, "code": code},
            )
        )
    return records


def adapt_monag_snapshot(
    snapshot: dict[str, Any],
    *,
    fallback_ts_us: int | None = None,
    sensitivity: str = "internal",
) -> list[UrtEventRecord]:
    """Convert `semcod/monag` agent/process observation snapshots into canonical UrtEventRecords."""
    now_us = fallback_ts_us or _ts_to_us(snapshot.get("observed_at") or snapshot.get("timestamp"), fallback_us=int(datetime.now(timezone.utc).timestamp() * 1_000_000))
    records: list[UrtEventRecord] = []
    agents = snapshot.get("agents") or snapshot.get("processes") or ()
    for item in agents:
        if not isinstance(item, dict):
            continue
        repo = item.get("repository") or item.get("repo") or "workspace/local"
        agent_kind = str(item.get("agent") or item.get("kind") or "agent").lower()
        pid = item.get("pid") or 0
        task_ref = item.get("ticket") or item.get("task") or f"pid-{pid}"
        state = str(item.get("status") or "started").lower()
        status = {"running": "started", "done": "succeeded", "failed": "failed", "stalled": "unknown"}.get(state, "started")
        eid = _stable_id("mng", {"repo": repo, "agent": agent_kind, "pid": pid, "at": now_us})
        records.append(
            UrtEventRecord(
                event_id=eid,
                kind="log",
                source="monag",
                urt=UrtTime(at_us=now_us),
                uri=OperationUri.parse(f"monag://workspace/{agent_kind}/observe?repo={repo}"),
                inputs=(DataRef(urn=f"urn:uritime:worktree:{repo}:{task_ref}", role="worktree", sensitivity=sensitivity),),
                outputs=(DataRef(urn=f"urn:uritime:monag:observation:{eid}", role="observation", sensitivity=sensitivity),),
                status=status,
                repository=repo,
                actor=f"agent:{agent_kind}",
                sensitivity=sensitivity,
                summary=str(item.get("summary") or f"{agent_kind} pid={pid} task={task_ref} ({state})"),
                metadata={"pid": pid, "cwd": item.get("cwd")},
            )
        )
    return records


def adapt_heyasa_urievents_sqlite(
    db_path: Path | str,
    *,
    limit: int = 1000,
    sensitivity: str = "internal",
) -> list[UrtEventRecord]:
    """Read-only adapter importing live `heyasa` `urievents.sqlite3` rows into hierarchical UrtEventRecords."""
    path = Path(db_path).resolve()
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    records: list[UrtEventRecord] = []
    try:
        rows = conn.execute(
            "SELECT seq, event_urn, kind, uri, ticket_id, timestamp, status, cause_urn, receipt_urn, payload "
            "FROM uri_events ORDER BY seq DESC LIMIT ?",
            (max(1, int(limit)),),
        ).fetchall()
    finally:
        conn.close()

    for row in rows:
        ts_val = float(row["timestamp"] or 0.0)
        at_us = int(ts_val * 1_000_000) if ts_val > 0 else int(datetime.now(timezone.utc).timestamp() * 1_000_000)
        payload = {}
        if row["payload"]:
            try:
                payload = json.loads(row["payload"])
            except json.JSONDecodeError:
                payload = {}
        start_ts = payload.get("planned_timestamp")
        end_ts = payload.get("planned_end_timestamp")
        start_us = int(float(start_ts) * 1_000_000) if isinstance(start_ts, (int, float)) and start_ts > 0 else None
        end_us = int(float(end_ts) * 1_000_000) if isinstance(end_ts, (int, float)) and end_ts > 0 else None
        if start_us is not None and end_us is not None and start_us >= end_us:
            start_us = end_us = None

        raw_uri = str(row["uri"] or "heyasa://plan/unknown").strip()
        if "://" not in raw_uri or any(ch.isspace() for ch in raw_uri):
            raw_uri = f"heyasa://plan/{_slug(raw_uri, 'unknown')}"
        op_uri = OperationUri.parse(raw_uri)

        raw_status = str(row["status"] or "unknown").lower()
        status = {
            "completed": "succeeded",
            "succeeded": "succeeded",
            "ok": "succeeded",
            "failed": "failed",
            "in_progress": "started",
            "running": "started",
            "canceled": "canceled",
        }.get(raw_status, "unknown")
        stage = "started" if status == "started" else "completed"
        ticket_id = _slug(row["ticket_id"] or op_uri.params.get("id") or f"seq-{row['seq']}", "ticket")
        event_urn = str(row["event_urn"] or f"urn:urievents:event:{ticket_id}:{row['seq']}")
        receipt_urn = row["receipt_urn"]
        cause_urn = row["cause_urn"]
        inputs = (
            (DataRef(urn=str(cause_urn), role="cause", sensitivity=sensitivity),)
            if isinstance(cause_urn, str) and cause_urn.startswith(("urn:", "ni:"))
            else (DataRef(urn=f"urn:uritime:heyasa:ticket:{ticket_id}", role="ticket", sensitivity=sensitivity),)
        )
        outputs = (
            (DataRef(urn=str(receipt_urn), role="receipt", sensitivity=sensitivity),)
            if isinstance(receipt_urn, str) and receipt_urn.startswith(("urn:", "ni:"))
            else (DataRef(urn=event_urn, role="event", sensitivity=sensitivity),)
        )
        records.append(
            UrtEventRecord(
                event_id=f"heyasa-seq-{row['seq']}",
                kind="log",
                source="heyasa",
                urt=UrtTime(at_us=at_us, start_us=start_us, end_us=end_us),
                uri=op_uri,
                inputs=inputs,
                outputs=outputs,
                status=status,
                repository="heyasa/heyasa",
                actor="heyasa",
                sensitivity=sensitivity,
                owner_principal="heyasa",
                run_id=f"heyasa-{ticket_id}",
                call_path=f"/heyasa/{ticket_id}/{stage}",
                stage=stage,
                log_type="error" if status == "failed" else "lifecycle",
                summary=str(payload.get("delay_reason") or payload.get("error") or f"{row['kind']} {ticket_id}"),
                metadata={"heyasa_kind": row["kind"], "ticket_id": ticket_id},
                custody=Custody(commissioned_by="heyasa:scheduler", executed_by="heyasa", recipients=("group:ops", "agent:heyasa")),
            )
        )
    return records


def adapt_willman_events_sqlite(
    db_path: Path | str,
    *,
    limit: int = 1000,
    sensitivity: str = "internal",
) -> list[UrtEventRecord]:
    """Read-only adapter importing live `willman` `.willman.sqlite3` events into hierarchical UrtEventRecords."""
    path = Path(db_path).resolve()
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    records: list[UrtEventRecord] = []
    try:
        rows = conn.execute(
            "SELECT seq, at, action, uri, details, node_id, source_node FROM events ORDER BY seq DESC LIMIT ?",
            (max(1, int(limit)),),
        ).fetchall()
    finally:
        conn.close()

    fallback_us = int(datetime.now(timezone.utc).timestamp() * 1_000_000)
    for row in rows:
        at_us = _ts_to_us(row["at"], fallback_us=fallback_us)
        action_name = _slug(row["action"] or "event", "event")
        raw_uri = str(row["uri"] or f"willman://hub/{action_name}").strip()
        if "://" not in raw_uri or any(ch.isspace() for ch in raw_uri):
            raw_uri = f"willman://hub/{_slug(raw_uri, action_name)}"
        op_uri = OperationUri.parse(raw_uri)
        details = {}
        if row["details"]:
            try:
                details = json.loads(row["details"])
            except json.JSONDecodeError:
                details = {"raw": str(row["details"])[:200]}
        act_upper = str(row["action"] or "").upper()
        if any(tok in act_upper for tok in ("FAIL", "ERROR", "DENIED", "TIMEOUT")):
            status = "failed"
            log_type = "error"
        elif any(tok in act_upper for tok in ("DEFERRED", "SKIP", "WARN", "STALL", "BLOCK")):
            status = "unknown"
            log_type = "warning"
        else:
            status = "succeeded"
            log_type = "lifecycle"
        node = _slug(row["source_node"] or row["node_id"] or "willman-hub", "willman-hub")
        records.append(
            UrtEventRecord(
                event_id=f"willman-seq-{row['seq']}",
                kind="log",
                source="willman",
                urt=UrtTime(at_us=at_us),
                uri=op_uri,
                inputs=(DataRef(urn=f"urn:uritime:willman:node:{node}", role="node", sensitivity=sensitivity),),
                outputs=(DataRef(urn=f"urn:uritime:willman:event:{row['seq']}:{action_name.lower()}", role="event", sensitivity=sensitivity),),
                status=status,
                repository="heyasa/willman",
                actor=f"willman:{node}",
                sensitivity=sensitivity,
                owner_principal="willman",
                run_id=f"willman-{_slug(row['node_id'] or 'hub', 'hub')}",
                call_path=f"/willman/{_slug(row['node_id'] or 'hub', 'hub')}/{action_name.lower()}",
                stage="in_flight" if log_type == "warning" else "completed",
                log_type=log_type,
                summary=str(details.get("code") or details.get("reason") or details.get("status") or row["action"]),
                metadata={"action": row["action"], "node_id": row["node_id"], "source_node": row["source_node"]},
                custody=Custody(commissioned_by="willman:watchdog", executed_by=f"willman:{node}", recipients=("group:ops", "agent:heyasa")),
            )
        )
    return records
