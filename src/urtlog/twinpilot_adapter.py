"""Fail-closed adapter projecting TwinPilot observations into UrtEventRecord."""
from __future__ import annotations

from typing import Any

from .dsl import Custody, DataRef, OperationUri, UrtEventRecord, UrtTime
from .shs_adapter import (
    _SHA256_HEX_RE,
    _TP_EVENT_ID_RE,
    _TP_ID_RE,
    _TP_PARENT_RE,
    _TP_SOURCE_RE,
    _TP_STATUS_MAP,
    _VALID_URN_RE,
    _redact_target,
)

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
