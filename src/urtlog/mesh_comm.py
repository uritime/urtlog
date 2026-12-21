"""EventOps/mesh communication contracts, 64 KiB guard, priority lanes, telemetry liveness, and fail-closed adapters."""
from __future__ import annotations

import base64
from collections import deque
from contextlib import closing
from dataclasses import dataclass, field
from enum import IntEnum
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Any, Iterable

from .dsl import Custody, DataRef, OperationUri, UrtEventRecord, UrtTime, parse_utc_us
from .security import compute_ni_sha256

MAX_INLINE_PAYLOAD_BYTES = 65_536
VALID_PLACEMENT_MODES = frozenset({"any", "local-first", "cloud-first", "local-only"})
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SAFE_TOK_RE = re.compile(r"[^A-Za-z0-9_-]+")
_URN_FULL_RE = re.compile(r"^(?:urn:[a-z0-9][a-z0-9-]{0,31}:[^\s,()]+|ni://[^\s,()]+)$")


class LanePriority(IntEnum):
    """Scheduling priorities across the 9 mesh communication channels (lower = earlier)."""

    P0_ALARM = 0
    P1_COMMAND = 1
    P2_FACT = 2
    P3_CONTROL = 3
    P4_BACKFILL = 4
    P5_TELEMETRY = 5


class PayloadTooLargeError(ValueError):
    """Raised when inline command/event arguments exceed the 64 KiB ceiling."""

    code = "PAYLOAD_TOO_LARGE"
    http_status = 413

    def __init__(self, actual_bytes: int, limit_bytes: int, object_digest: str) -> None:
        self.actual_bytes = actual_bytes
        self.limit_bytes = limit_bytes
        self.object_digest = object_digest
        self.suggested_urn = object_digest
        super().__init__(
            f"{self.code}: payload {actual_bytes} B > {limit_bytes} B; store object out-of-band as {object_digest}"
        )


def normalize_ni_sha256(value: str) -> str:
    """Convert hex or RFC 6920 base64url SHA-256 digests into canonical `ni:///sha-256;<base64url>`."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("digest must be a non-empty string")
    text = value.strip()
    if text.startswith("ni:///sha-256;"):
        token = text[len("ni:///sha-256;") :]
    elif text.startswith("sha256:"):
        token = text[len("sha256:") :]
    else:
        token = text

    if _HEX64_RE.fullmatch(token):
        raw = bytes.fromhex(token)
        b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        return f"ni:///sha-256;{b64}"

    if not re.fullmatch(r"[A-Za-z0-9_-]{43}=*", token):
        raise ValueError(f"invalid SHA-256 digest format: {value!r}")
    padded = token + "=" * (-len(token) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    if len(raw) != 32:
        raise ValueError(f"invalid SHA-256 digest byte length: {len(raw)}")
    canonical = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    if canonical != token.rstrip("="):
        raise ValueError(f"non-canonical RFC 6920 base64url digest: {value!r}")
    return f"ni:///sha-256;{canonical}"


def enforce_inline_payload_limit(
    payload: bytes | str | dict[str, Any],
    *,
    max_bytes: int = MAX_INLINE_PAYLOAD_BYTES,
) -> bytes:
    """Serialize inline payload and fail closed with 413 PayloadTooLargeError when exceeding limit."""
    if isinstance(payload, bytes):
        raw = payload
    elif isinstance(payload, str):
        raw = payload.encode("utf-8")
    elif isinstance(payload, dict):
        raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    else:
        raise TypeError("payload must be bytes, str, or dict")
    if len(raw) > max_bytes:
        raise PayloadTooLargeError(len(raw), max_bytes, compute_ni_sha256(raw))
    return raw


def build_blob_ref(
    urn: str,
    payload_or_digest: bytes | str,
    *,
    media_type: str,
    size_bytes: int | None = None,
    role: str = "attachment",
    sensitivity: str = "internal",
) -> DataRef:
    """Create a URT DataRef pointer for large files, audio, or video stored outside the event bus."""
    if isinstance(payload_or_digest, bytes):
        digest = compute_ni_sha256(payload_or_digest)
        resolved_size = len(payload_or_digest) if size_bytes is None else size_bytes
    elif isinstance(payload_or_digest, str):
        digest = normalize_ni_sha256(payload_or_digest)
        resolved_size = size_bytes
    else:
        raise TypeError("payload_or_digest must be bytes or digest string")
    return DataRef(
        urn=urn,
        role=role,
        digest=digest,
        sensitivity=sensitivity,
        media_type=media_type,
        size_bytes=resolved_size,
    )


def _tok(segment: str) -> str:
    return _SAFE_TOK_RE.sub("_", str(segment).strip()).strip("_") or "x"


def poa_bus_subject(uri: OperationUri | str, tenant: str = "default") -> str:
    """Project an OperationUri (`proc://evops/cmd/.../v1` or general `proc://...`) to NATS `poa.` subject."""
    op = uri if isinstance(uri, OperationUri) else OperationUri.parse(uri)
    proc_parts = [p for p in op.process.split("/") if p]
    if op.scheme == "proc" and re.fullmatch(r"v[0-9]+", op.action) and len(proc_parts) >= 3:
        kind_seg = _tok(proc_parts[0])
        ctx_seg = ".".join(_tok(p) for p in proc_parts[1:-1])
        act_seg = _tok(proc_parts[-1].replace(".", "_"))
        return f"poa.{_tok(tenant)}.{_tok(op.service)}.{kind_seg}.{ctx_seg}.{act_seg}.{op.action}"
    segs = [_tok(op.service), *(_tok(p) for p in proc_parts), _tok(op.action.replace(".", "_"))]
    return f"poa.{_tok(tenant)}." + ".".join(segs)


_KIND_TO_BUS_MODE = {
    "intent": "plan",
    "log": "log",
    "template": "template",
    "trigger": "trigger",
    "sensor": "sensor",
}


def urt_bus_subject(
    record_or_uri: UrtEventRecord | OperationUri | str,
    tenant: str = "default",
    *,
    mode: str | None = None,
    cloud_allowed: bool | None = None,
) -> str:
    """Resolve `urt.<tenant>...` or local-only `urtl.<tenant>...` bus subject from record or URI."""
    is_restricted = False
    resolved_mode = mode
    if isinstance(record_or_uri, UrtEventRecord):
        op = record_or_uri.uri
        is_restricted = record_or_uri.sensitivity in {"restricted", "secret"}
        if resolved_mode is None:
            resolved_mode = _KIND_TO_BUS_MODE.get(record_or_uri.kind, "log")
    elif isinstance(record_or_uri, OperationUri):
        op = record_or_uri
    else:
        op = OperationUri.parse(record_or_uri)

    prefix = "urtl" if (cloud_allowed is False or is_restricted) else "urt"
    lane_mode = resolved_mode or "log"
    proc_parts = [p for p in op.process.split("/") if p]
    if op.scheme == "proc" and re.fullmatch(r"v[0-9]+", op.action) and len(proc_parts) >= 3:
        context = _tok(proc_parts[1])
        action = _tok(proc_parts[-1].replace(".", "_"))
    else:
        context = _tok(proc_parts[0] if proc_parts else op.service)
        action = _tok(op.action.replace(".", "_"))
    return f"{prefix}.{_tok(tenant)}.{lane_mode}.{context}.{action}"


_URT_MODE_LANES = {
    "plan": ("urt_plan", LanePriority.P2_FACT),
    "template": ("urt_template", LanePriority.P3_CONTROL),
    "trigger": ("urt_trigger", LanePriority.P1_COMMAND),
}


def _extract_mesh_payload_parts(payload: dict[str, Any] | None) -> tuple[dict[str, Any], dict[str, Any]]:
    if not isinstance(payload, dict):
        return {}, {}
    rec = payload.get("record") if isinstance(payload.get("record"), dict) else payload
    env = payload.get("envelope") if isinstance(payload.get("envelope"), dict) else {}
    return rec, env


def _extract_mesh_alarm_signals(rec: dict[str, Any], env: dict[str, Any]) -> tuple[Any, str, str]:
    meta = env.get("meta") if isinstance(env.get("meta"), dict) else {}
    tier = rec.get("tier") if rec.get("tier") is not None else meta.get("tier")
    log_type = str(rec.get("log_type") or rec.get("logType") or "").lower()
    ev_type = str(rec.get("eventType") or env.get("eventType") or "").lower()
    return tier, log_type, ev_type


def _is_mesh_alarm(subject: str, rec: dict[str, Any], env: dict[str, Any], *, urgent: bool) -> bool:
    tier, log_type, ev_type = _extract_mesh_alarm_signals(rec, env)
    return bool(
        urgent
        or tier == 2
        or log_type == "security"
        or ev_type.startswith("anomaly.")
        or ".anomaly." in subject
        or ".sys.mesh." in subject
    )


def _classify_simple_mesh_head(head: str, *, is_alarm: bool, urgent: bool) -> tuple[str, LanePriority] | None:
    if head in ("tlm", "tlml"):
        lane = "telemetry_local" if head == "tlml" else "telemetry"
        return lane, (LanePriority.P0_ALARM if urgent else LanePriority.P5_TELEMETRY)
    if head == "poa":
        return "poa_rpc", (LanePriority.P0_ALARM if is_alarm else LanePriority.P1_COMMAND)
    if head == "urtl":
        return "urt_local", (LanePriority.P0_ALARM if is_alarm else LanePriority.P2_FACT)
    return None


def _classify_mesh_control_lane(parts: list[str], *, is_alarm: bool, urgent: bool) -> tuple[str, LanePriority]:
    sub = parts[2] if len(parts) >= 3 else ""
    if sub == "intake":
        return "device_intake", (LanePriority.P0_ALARM if is_alarm else LanePriority.P1_COMMAND)
    if sub == "replay":
        return "mesh_replay", LanePriority.P4_BACKFILL
    return "mesh_control", (LanePriority.P0_ALARM if urgent else LanePriority.P3_CONTROL)


def _classify_urt_lane(parts: list[str], rec: dict[str, Any], *, is_alarm: bool) -> tuple[str, LanePriority]:
    mode = parts[2] if len(parts) >= 3 else "log"
    if mode in _URT_MODE_LANES:
        lane, normal_prio = _URT_MODE_LANES[mode]
        return lane, (LanePriority.P0_ALARM if is_alarm else normal_prio)
    if mode == "sensor":
        rec_status = str(rec.get("status") or "").lower()
        alarm = is_alarm or rec_status in {"alert", "critical"}
        return "urt_sensor", (LanePriority.P0_ALARM if alarm else LanePriority.P5_TELEMETRY)
    return "urt_log", (LanePriority.P0_ALARM if is_alarm else LanePriority.P2_FACT)


def classify_mesh_subject(
    subject: str,
    *,
    payload: dict[str, Any] | None = None,
    urgent: bool = False,
) -> tuple[str, LanePriority]:
    """Classify a 9-lane mesh subject into `(lane_name, LanePriority)` with alarm preemption."""
    parts = [p for p in subject.split(".") if p]
    if not parts:
        raise ValueError("mesh subject must be non-empty")
    head = parts[0]
    rec, env = _extract_mesh_payload_parts(payload)
    is_alarm = _is_mesh_alarm(subject, rec, env, urgent=urgent)
    simple = _classify_simple_mesh_head(head, is_alarm=is_alarm, urgent=urgent)
    if simple is not None:
        return simple
    if head == "mesh":
        return _classify_mesh_control_lane(parts, is_alarm=is_alarm, urgent=urgent)
    if head == "urt":
        return _classify_urt_lane(parts, rec, is_alarm=is_alarm)
    raise ValueError(f"unknown mesh subject lane: {subject!r}")


class PriorityLaneQueue:
    """In-memory multi-lane scheduler guaranteeing alarms/commands preempt telemetry heartbeats."""

    def __init__(self, *, max_telemetry_items: int = 256) -> None:
        if max_telemetry_items < 1:
            raise ValueError("max_telemetry_items must be >= 1")
        self.max_telemetry_items = max_telemetry_items
        self._lanes: dict[LanePriority, deque[tuple[str, dict[str, Any]]]] = {p: deque() for p in LanePriority}
        self._telemetry_index: dict[tuple[str, str], tuple[str, dict[str, Any]]] = {}
        self._telemetry_order: deque[tuple[str, str]] = deque()
        self.coalesced_telemetry = 0
        self.evicted_telemetry = 0

    def push(self, subject: str, message: dict[str, Any], *, urgent: bool = False) -> LanePriority:
        lane_name, prio = classify_mesh_subject(subject, payload=message, urgent=urgent)
        if prio == LanePriority.P5_TELEMETRY and lane_name in ("telemetry", "telemetry_local"):
            dev = str((message or {}).get("device") or "")
            key = (subject, dev)
            if key in self._telemetry_index:
                self._telemetry_index[key] = (subject, message)
                self.coalesced_telemetry += 1
                return prio
            if len(self._telemetry_order) >= self.max_telemetry_items:
                evict_key = self._telemetry_order.popleft()
                self._telemetry_index.pop(evict_key, None)
                self.evicted_telemetry += 1
            self._telemetry_index[key] = (subject, message)
            self._telemetry_order.append(key)
            return prio
        self._lanes[prio].append((subject, message))
        return prio

    def pop(self) -> tuple[LanePriority, str, dict[str, Any]]:
        for prio in (
            LanePriority.P0_ALARM,
            LanePriority.P1_COMMAND,
            LanePriority.P2_FACT,
            LanePriority.P3_CONTROL,
            LanePriority.P4_BACKFILL,
        ):
            bucket = self._lanes[prio]
            if bucket:
                subj, msg = bucket.popleft()
                return prio, subj, msg
        while self._telemetry_order:
            key = self._telemetry_order.popleft()
            item = self._telemetry_index.pop(key, None)
            if item is not None:
                return LanePriority.P5_TELEMETRY, item[0], item[1]
        raise IndexError("pop from an empty PriorityLaneQueue")

    def __len__(self) -> int:
        return sum(len(q) for q in self._lanes.values()) + len(self._telemetry_index)

    def stats(self) -> dict[str, int]:
        out = {prio.name: len(self._lanes[prio]) for prio in LanePriority if prio != LanePriority.P5_TELEMETRY}
        out[LanePriority.P5_TELEMETRY.name] = len(self._telemetry_index)
        out["coalesced_telemetry"] = self.coalesced_telemetry
        out["evicted_telemetry"] = self.evicted_telemetry
        return out


@dataclass(frozen=True)
class CommandEnvelope:
    """Validated command-with-reply request transmitted over `poa.` lanes."""

    uri: OperationUri
    arguments: dict[str, Any]
    actor: str
    command_id: str
    correlation_id: str
    tenant: str = "default"
    causation_id: str | None = None
    idempotency_key: str | None = None
    placement_mode: str = "any"
    expected_version: int | None = None
    max_args_bytes: int = MAX_INLINE_PAYLOAD_BYTES

    def __post_init__(self) -> None:
        if self.placement_mode not in VALID_PLACEMENT_MODES:
            raise ValueError(f"invalid placement_mode: {self.placement_mode!r}")
        if not self.actor or not self.actor.strip():
            raise ValueError("actor must be non-empty")
        if not self.command_id or not self.command_id.strip():
            raise ValueError("command_id must be non-empty")
        if not self.correlation_id or not self.correlation_id.strip():
            raise ValueError("correlation_id must be non-empty")
        enforce_inline_payload_limit(self.arguments, max_bytes=self.max_args_bytes)

    @property
    def bus_subject(self) -> str:
        return poa_bus_subject(self.uri, self.tenant)

    def to_dict(self) -> dict[str, Any]:
        return {
            "uri": self.uri.raw,
            "arguments": self.arguments,
            "actor": self.actor,
            "tenant": self.tenant,
            "command_id": self.command_id,
            "correlation_id": self.correlation_id,
            "causation_id": self.causation_id,
            "idempotency_key": self.idempotency_key,
            "placement_mode": self.placement_mode,
            "expected_version": self.expected_version,
        }


@dataclass(frozen=True)
class CommandReply:
    """Validated reply payload from a `poa.` executor, convertible to a URTLog record."""

    ok: bool
    command_id: str
    correlation_id: str
    uri: OperationUri
    node: str
    status_http: int = 200
    result: Any = None
    event_urns: tuple[str, ...] = ()
    error_code: str | None = None
    error_message: str | None = None
    retryable: bool = False
    checkpoint: int = 0
    remote_checkpoints: dict[str, int] = field(default_factory=dict)
    placement: dict[str, Any] = field(default_factory=dict)
    at_us: int | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": self.ok,
            "command_id": self.command_id,
            "correlation_id": self.correlation_id,
            "uri": self.uri.raw,
            "node": self.node,
            "status_http": self.status_http,
            "freshness": {
                "checkpoint": self.checkpoint,
                "remote": dict(self.remote_checkpoints),
                "node": self.node,
            },
            "placement": dict(self.placement),
        }
        if self.ok:
            payload["result"] = self.result
            payload["event_urns"] = list(self.event_urns)
        else:
            payload["error"] = {
                "code": self.error_code or "COMMAND_FAILED",
                "message": self.error_message or "",
                "retryable": self.retryable,
            }
        return payload

    def to_urt_record(
        self,
        *,
        actor: str,
        tenant: str = "default",
        sensitivity: str = "internal",
        parent_run_id: str | None = None,
        causation_id: str | None = None,
        at_us: int | None = None,
    ) -> UrtEventRecord:
        ts_us = at_us or self.at_us or 1
        outputs = tuple(
            DataRef(urn=urn, role="event", sensitivity=sensitivity)
            for urn in self.event_urns
            if _URN_FULL_RE.fullmatch(urn)
        )
        basis = f"{tenant}:{self.command_id}:{self.node}:{self.ok}:{self.error_code or ''}".encode("utf-8")
        event_id = f"poa-reply-{hashlib.sha256(basis).hexdigest()[:16]}"
        summary = (
            f"{self.uri.op_path} ok on {self.node}"
            if self.ok
            else f"{self.uri.op_path} failed ({self.error_code or 'ERROR'}): {self.error_message or ''}"
        )
        return UrtEventRecord(
            event_id=event_id,
            kind="log",
            source="evops:poa",
            urt=UrtTime(at_us=ts_us),
            uri=self.uri,
            outputs=outputs,
            status="succeeded" if self.ok else "failed",
            actor=actor,
            sensitivity=sensitivity,
            owner_principal=actor,
            causation_id=causation_id,
            summary=summary[:300],
            metadata={
                "tenant": tenant,
                "command_id": self.command_id,
                "correlation_id": self.correlation_id,
                "node": self.node,
                "status_http": self.status_http,
                "error_code": self.error_code,
                "retryable": self.retryable,
                "freshness": {"checkpoint": self.checkpoint, "remote": dict(self.remote_checkpoints)},
                "placement": dict(self.placement),
            },
            run_id=self.command_id,
            parent_run_id=parent_run_id,
            log_type="lifecycle" if self.ok else "error",
            custody=Custody(
                commissioned_by=actor,
                executed_by=f"evops:{self.node}",
            ),
        )


class TelemetryWindow:
    """In-memory last-value store for `tlm.`/`tlml.` emitting URTLog only on `ALIVE <-> SILENT` edges."""

    def __init__(self) -> None:
        self._devices: dict[str, dict[str, Any]] = {}
        self.rejected_count = 0

    def register_device(
        self,
        device_id: str,
        *,
        home_node: str,
        active: bool = True,
        registered_at_s: float = 0.0,
    ) -> None:
        self._devices[device_id] = {
            "home_node": home_node,
            "active": active,
            "state": "ALIVE",  # Active device that never went silent defaults to ALIVE.
            "registered_at_s": registered_at_s,
            "last_seen_s": None,
            "metrics": {},
        }

    def revoke_device(self, device_id: str) -> None:
        if device_id in self._devices:
            self._devices[device_id]["active"] = False

    def device_state(self, device_id: str) -> str | None:
        dev = self._devices.get(device_id)
        return dev["state"] if dev else None

    def last_reading(self, device_id: str) -> dict[str, Any] | None:
        dev = self._devices.get(device_id)
        if not dev:
            return None
        return {"last_seen_s": dev["last_seen_s"], "metrics": dict(dev["metrics"]), "state": dev["state"]}

    def ingest(
        self,
        device_id: str,
        metric: str,
        value: Any,
        *,
        at_s: float,
        sender: str | None = None,
    ) -> bool:
        dev = self._devices.get(device_id)
        if not dev or not dev["active"] or (sender is not None and sender != device_id):
            self.rejected_count += 1
            return False
        dev["last_seen_s"] = at_s
        dev["metrics"][metric] = value
        return True

    def evaluate_liveness(
        self,
        now_s: float,
        *,
        local_node: str,
        silence_threshold_s: float = 30.0,
        tenant: str = "default",
    ) -> list[UrtEventRecord]:
        transitions: list[UrtEventRecord] = []
        uri = OperationUri.parse("proc://evops/cmd/tech/device.report_liveness/v1")
        for device_id, dev in sorted(self._devices.items()):
            if not dev["active"] or dev["home_node"] != local_node:
                continue
            seen_s = dev["registered_at_s"] if dev["last_seen_s"] is None else dev["last_seen_s"]
            quiet_s = max(0.0, now_s - seen_s)
            want = "SILENT" if quiet_s > silence_threshold_s else "ALIVE"
            if want == dev["state"]:
                continue
            dev["state"] = want
            silent_for_s = int(quiet_s) if want == "SILENT" else 0
            at_us = max(1, int(now_s * 1_000_000))
            eid = f"liveness-{_tok(device_id).lower()}-{want.lower()}-{int(seen_s)}"
            transitions.append(
                UrtEventRecord(
                    event_id=eid,
                    kind="log",
                    source="evops:telemetry",
                    urt=UrtTime(at_us=at_us),
                    uri=uri,
                    inputs=(DataRef(urn=f"urn:evops:{_tok(tenant)}:device:{_tok(device_id)}", role="device"),),
                    outputs=(
                        DataRef(
                            urn=f"urn:evops:{_tok(tenant)}:liveness:{_tok(device_id)}:{want.lower()}",
                            role="liveness",
                        ),
                    ),
                    status="failed" if want == "SILENT" else "succeeded",
                    actor=f"evops:{local_node}",
                    summary=f"device {device_id} -> {want} (silent={silent_for_s}s)",
                    metadata={
                        "tenant": tenant,
                        "device_id": device_id,
                        "state": want,
                        "silent_for_s": silent_for_s,
                        "reason_code": "dev-silent" if want == "SILENT" else "dev-recovered",
                    },
                    run_id=eid,
                    log_type="warning" if want == "SILENT" else "lifecycle",
                    custody=Custody(commissioned_by="evops:telemetry", executed_by=f"evops:{local_node}"),
                )
            )
        return transitions


class MeshControlState:
    """Tracks peer TTL, contract digest skew, lifecycle stream ownership, and bounded security notes."""

    def __init__(
        self,
        local_node: str,
        local_contracts_digest: str,
        *,
        site: str = "local",
        tenant: str = "default",
        security_report_s: float = 10.0,
    ) -> None:
        self.local_node = local_node
        self.local_contracts_digest = local_contracts_digest
        self.site = site
        self.tenant = tenant
        self.security_report_s = security_report_s
        self.peers: dict[str, dict[str, Any]] = {}
        self.contract_skew: dict[str, str] = {}
        self.stream_owners: dict[str, str] = {}
        self.conflicts: list[dict[str, Any]] = []
        self._sec_notes: dict[tuple[str, str], dict[str, Any]] = {}
        self._last_flush_s: float | None = None

    def observe_announce(
        self,
        peer_node: str,
        *,
        site: str,
        uris: Iterable[str],
        ttl_s: float,
        head_seq: int,
        contracts_digest: str,
        now_s: float,
    ) -> None:
        self.peers[peer_node] = {
            "site": site,
            "expires_at_s": now_s + ttl_s,
            "head_seq": head_seq,
            "contracts_digest": contracts_digest,
            "uris": tuple(uris),
        }
        if peer_node == self.local_node:
            return
        if contracts_digest != self.local_contracts_digest:
            self.contract_skew[peer_node] = contracts_digest
            self.record_security_note("CONTRACT_SKEW", peer_node, contracts_digest)
        else:
            self.contract_skew.pop(peer_node, None)

    def peer_alive(self, node: str, now_s: float) -> bool:
        if node == self.local_node:
            return True
        peer = self.peers.get(node)
        return bool(peer) and peer["expires_at_s"] > now_s

    def claim_or_check_stream_owner(
        self,
        stream: str,
        writer_node: str,
        *,
        has_lifecycle: bool,
        now_s: float,
    ) -> dict[str, Any]:
        if not has_lifecycle:
            return {"ok": True, "mode": "append_only", "owner": None}
        owner = self.stream_owners.get(stream)
        if owner is None:
            self.stream_owners[stream] = writer_node
            return {"ok": True, "mode": "single_writer", "owner": writer_node}
        if owner == writer_node:
            return {"ok": True, "mode": "single_writer", "owner": owner}
        if not self.peer_alive(owner, now_s):
            return {"ok": False, "error_code": "STREAM_OWNER_UNAVAILABLE", "retryable": True, "owner": owner}
        return {"ok": False, "error_code": "STREAM_OWNER_MISMATCH", "retryable": False, "owner": owner}

    def record_partition_conflict(self, stream: str, version: int, nodes: tuple[str, str]) -> None:
        self.conflicts.append({"stream": stream, "version": version, "nodes": list(nodes)})

    def record_security_note(self, code: str, sender: str | None, where: str | None = None) -> None:
        key = (code, sender or "?")
        entry = self._sec_notes.setdefault(key, {"count": 0, "where": set()})
        entry["count"] += 1
        if where and len(entry["where"]) < 5:
            entry["where"].add(str(where))

    def flush_security_notes(self, now_s: float, *, force: bool = False) -> list[UrtEventRecord]:
        if not self._sec_notes:
            return []
        if not force and self._last_flush_s is not None and (now_s - self._last_flush_s) < self.security_report_s:
            return []
        self._last_flush_s = now_s
        items, self._sec_notes = self._sec_notes, {}
        at_us = max(1, int(now_s * 1_000_000))
        out: list[UrtEventRecord] = []
        for idx, ((code, sender), entry) in enumerate(sorted(items.items())):
            code_slug = _tok(code).lower()
            where = sorted(entry["where"])
            eid = f"mesh-sec-{code_slug}-{at_us}-{idx}"
            out.append(
                UrtEventRecord(
                    event_id=eid,
                    kind="log",
                    source="evops:meshsec",
                    urt=UrtTime(at_us=at_us + idx),
                    uri=OperationUri.parse(f"proc://evops/sys/mesh/{code_slug}"),
                    inputs=(DataRef(urn=f"urn:evops:{_tok(self.tenant)}:node:{_tok(sender)}", role="sender"),),
                    outputs=(DataRef(urn=f"urn:evops:{_tok(self.tenant)}:security:{code_slug}", role="finding"),),
                    status="failed",
                    actor=f"evops:{self.local_node}",
                    summary=f"mesh security {code} from {sender} (count={entry['count']})",
                    metadata={
                        "tenant": self.tenant,
                        "code": code,
                        "reason_code": code_slug,
                        "sender": sender,
                        "count": entry["count"],
                        "where": where,
                    },
                    run_id=eid,
                    log_type="security",
                    custody=Custody(commissioned_by=sender, executed_by=f"evops:{self.local_node}"),
                )
            )
        return out

    def health_snapshot(self, now_s: float) -> dict[str, Any]:
        return {
            "node": self.local_node,
            "site": self.site,
            "contracts_digest": self.local_contracts_digest,
            "alive_peers": sorted(n for n in self.peers if self.peer_alive(n, now_s)),
            "contract_skew": dict(self.contract_skew),
            "conflicts": list(self.conflicts),
        }


def _normalize_evops_urn(raw_urn: Any, *, tenant: str) -> str | None:
    if not isinstance(raw_urn, str) or not raw_urn.strip():
        return None
    text = raw_urn.strip()
    if _URN_FULL_RE.fullmatch(text):
        return text
    if text.startswith("urn:"):
        rest = _SAFE_TOK_RE.sub("-", text[4:]).strip("-").lower() or "ref"
        return f"urn:evops:{_tok(tenant)}:{rest}"
    return None


def _convert_evops_refs(
    raw_refs: Any,
    *,
    tenant: str,
    sensitivity: str,
    planned: bool,
) -> tuple[DataRef, ...]:
    if not raw_refs:
        return ()
    if not isinstance(raw_refs, list):
        raise ValueError("EventOps input/output refs must be a list")
    refs: list[DataRef] = []
    for item in raw_refs:
        if not isinstance(item, dict):
            raise ValueError("EventOps ref entry must be an object")
        norm_urn = _normalize_evops_urn(item.get("urn"), tenant=tenant)
        if not norm_urn:
            continue
        digest = item.get("digest")
        if isinstance(digest, str) and digest.strip():
            digest = normalize_ni_sha256(digest)
        else:
            digest = None
        refs.append(
            DataRef(
                urn=norm_urn,
                role=str(item.get("role") or "primary"),
                digest=digest,
                sensitivity=str(item.get("sensitivity") or sensitivity),
                planned=bool(item.get("planned", planned)),
                media_type=item.get("media_type"),
                size_bytes=item.get("size_bytes"),
            )
        )
    return tuple(refs)


def _unwrap_evops_entry(
    entry: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], bool, dict[str, Any]]:
    """Extract (envelope, record, has_live_record, meta) from a raw EventOps entry."""
    env = entry.get("envelope")
    env_dict = env if isinstance(env, dict) else {}
    nested_rec = env_dict.get("record") if isinstance(env_dict.get("record"), dict) else None
    has_live_record = isinstance(entry.get("record"), dict) or nested_rec is not None or "envelope" not in entry
    if isinstance(entry.get("record"), dict):
        rec = entry["record"]
    elif nested_rec is not None:
        rec = nested_rec
    else:
        rec = entry if "envelope" not in entry else {}
    meta = dict(env_dict.get("meta") or {})
    return env_dict, rec, has_live_record, meta


def _resolve_evops_kind(
    rec: dict[str, Any], env: dict[str, Any], event_type: str, has_live_record: bool
) -> tuple[str, bool]:
    """Resolve canonical URT kind (`log`/`intent`/...) and `planned` flag."""
    explicit_kind = rec.get("kind")
    if explicit_kind is None and not has_live_record:
        explicit_kind = env.get("kind")
    is_scheduled = event_type == "plan.plan.scheduled" or (
        event_type.startswith("plan.") and event_type.endswith(".scheduled")
    )
    default_kind = "PLAN" if is_scheduled else "LOG"
    raw_kind = str(explicit_kind or default_kind).strip()
    kind = {"LOG": "log", "PLAN": "intent"}.get(raw_kind.upper(), raw_kind.lower())
    return kind, kind == "intent"


def _parse_evops_uri_and_time(rec: dict[str, Any], env: dict[str, Any]) -> tuple[OperationUri, int]:
    """Validate and parse required EventOps URI and microsecond timestamp."""
    uri_str = rec.get("uri") or env.get("processUri")
    if isinstance(uri_str, dict):
        uri_str = uri_str.get("raw")
    if not isinstance(uri_str, str) or not uri_str.strip():
        raise ValueError("EventOps record requires URI")
    op_uri = OperationUri.parse(uri_str)

    occurred = rec.get("occurredAt") if rec.get("occurredAt") is not None else env.get("occurredAt")
    at_us = parse_utc_us(str(occurred)) if occurred is not None else rec.get("urt", {}).get("at_us")
    if isinstance(at_us, bool) or not isinstance(at_us, int) or at_us <= 0:
        raise ValueError("EventOps record requires occurredAt timestamp")
    return op_uri, at_us


def _resolve_evops_sensitivity(
    rec: dict[str, Any],
    env: dict[str, Any],
    meta: dict[str, Any],
    *,
    subject: str,
    default_sensitivity: str,
    has_live_record: bool,
) -> str:
    """Resolve EventOps sensitivity with automatic local-only escalation."""
    candidates = (
        rec.get("sensitivity"),
        env.get("sensitivity"),
        meta.get("sensitivity"),
        meta.get("classification"),
    )
    explicit_sens = next((c for c in candidates if c), None)
    fallback = default_sensitivity if has_live_record else "restricted"
    sensitivity = str(explicit_sens) if explicit_sens else fallback
    placement = meta.get("placement")
    placement_mode = placement.get("mode") if isinstance(placement, dict) else None
    if (subject.startswith("urtl.") or placement_mode == "local-only") and sensitivity not in {"restricted", "secret"}:
        return "restricted"
    return sensitivity


def _resolve_evops_inputs(
    rec: dict[str, Any],
    env: dict[str, Any],
    *,
    tenant: str,
    sensitivity: str,
    planned: bool,
) -> tuple[DataRef, ...]:
    """Convert declared inputs or synthesize stream DataRef when absent."""
    raw_inputs = rec.get("inputs") if "inputs" in rec else env.get("inputs")
    inputs = _convert_evops_refs(raw_inputs, tenant=tenant, sensitivity=sensitivity, planned=planned)
    if inputs:
        return inputs
    stream_val = rec.get("stream") or env.get("stream")
    if isinstance(stream_val, str) and stream_val.strip():
        s_clean = stream_val.strip()
        s_tok = _SAFE_TOK_RE.sub("-", s_clean).strip("-").lower() or "stream"
        s_urn = _normalize_evops_urn(s_clean, tenant=tenant) or f"urn:evops:{_tok(tenant)}:stream:{s_tok}"
        return (DataRef(urn=s_urn, role="stream", sensitivity=sensitivity, planned=planned),)
    return inputs


def _non_empty_str(value: Any) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    return None


def _resolve_evops_outputs(
    rec: dict[str, Any],
    env: dict[str, Any],
    *,
    tenant: str,
    sensitivity: str,
    planned: bool,
    fallback_hash: str | None,
) -> tuple[DataRef, ...]:
    """Convert declared outputs or synthesize event digest DataRef when available."""
    raw_outputs = rec.get("outputs") if "outputs" in rec else env.get("outputs")
    outputs = _convert_evops_refs(raw_outputs, tenant=tenant, sensitivity=sensitivity, planned=planned)
    if outputs:
        return outputs
    ev_urn = _non_empty_str(rec.get("eventUrn") or env.get("eventUrn"))
    hash_val = _non_empty_str(fallback_hash or env.get("eventHash") or rec.get("eventHash"))
    if not (hash_val and ev_urn):
        return outputs
    norm_ev_urn = _normalize_evops_urn(ev_urn, tenant=tenant) or ev_urn
    return (
        DataRef(
            urn=norm_ev_urn,
            role="event",
            digest=normalize_ni_sha256(hash_val),
            sensitivity=sensitivity,
            planned=planned,
        ),
    )


def _first_present(values: tuple[Any, ...], default: Any) -> Any:
    for val in values:
        if val not in (None, ""):
            return val
    return default


def _resolve_evops_custody(
    rec: dict[str, Any], env: dict[str, Any], *, node: Any, principal: str
) -> tuple[str, str, tuple[str, ...]]:
    """Extract (commissioned_by, executed_by, delegation_chain) custody fields."""
    cust = rec.get("custody")
    cust_raw = cust if isinstance(cust, dict) else {}
    actor_raw = rec.get("actor") or env.get("actor")
    actor_id = actor_raw.get("id") if isinstance(actor_raw, dict) else actor_raw
    commissioned = str(
        _first_present(
            (
                cust_raw.get("commissionedBy"),
                cust_raw.get("commissioned_by"),
                actor_id,
            ),
            principal,
        )
    )
    executed = str(_first_present((cust_raw.get("executedBy"), cust_raw.get("executed_by"), node), "evops"))
    chain_raw = _first_present((cust_raw.get("delegationChain"), cust_raw.get("delegation_chain")), ())
    return commissioned, executed, tuple(str(x) for x in chain_raw)


def _resolve_evops_event_id(
    rec: dict[str, Any], env: dict[str, Any], *, op_uri: OperationUri, at_us: int, node: Any
) -> str:
    """Resolve explicit EventOps URN/event_id or compute a deterministic hash ID."""
    event_id = rec.get("eventUrn") or env.get("eventUrn") or rec.get("event_id")
    if isinstance(event_id, str) and event_id.strip():
        return event_id.strip()
    digest_in = json.dumps({"uri": op_uri.raw, "at": at_us, "data": rec.get("data"), "node": node}, sort_keys=True)
    return f"evops-{hashlib.sha256(digest_in.encode('utf-8')).hexdigest()[:20]}"


def _extract_evops_reason_code(rec: dict[str, Any]) -> str | None:
    rec_data = rec.get("data")
    if not isinstance(rec_data, dict):
        return None
    err = rec_data.get("error")
    code = err.get("code") if isinstance(err, dict) else rec_data.get("code")
    return str(code).lower() if code else None


def _build_evops_extra_meta(
    rec: dict[str, Any], env: dict[str, Any], meta: dict[str, Any], *, event_type: str, node: Any
) -> dict[str, Any]:
    """Assemble auxiliary metadata and optional reason_code from EventOps data payload."""
    tier_val = rec["tier"] if rec.get("tier") is not None else meta.get("tier")
    seq_val = rec["seq"] if rec.get("seq") is not None else env.get("seq")
    data_val = rec.get("data") if "data" in rec else env.get("data")
    pairs = (
        ("stream", rec.get("stream") or env.get("stream")),
        ("event_type", event_type or None),
        ("rule", rec.get("rule") or meta.get("rule")),
        ("tier", tier_val),
        ("node", node),
        ("seq", seq_val),
        ("placement", meta.get("placement")),
        ("data", data_val),
    )
    extra_meta = {k: v for k, v in pairs if v is not None}
    reason_code = _extract_evops_reason_code(rec)
    if reason_code is not None:
        extra_meta["reason_code"] = reason_code
    return extra_meta


def _extract_evops_trace_fields(
    rec: dict[str, Any], env: dict[str, Any], meta: dict[str, Any], *, op_uri: OperationUri, planned: bool, event_type: str
) -> dict[str, Any]:
    """Extract normalized tenant, status, log_type, node, run IDs, causation, and summary."""
    status = str(
        _first_present((rec.get("status"), env.get("status")), "planned" if planned else "succeeded")
    ).strip().lower()
    return {
        "tenant": str(_first_present((rec.get("tenant"), env.get("tenant"), meta.get("tenant")), "demo")),
        "status": status,
        "log_type": str(_first_present((rec.get("log_type"), rec.get("logType"), env.get("logType")), "lifecycle")),
        "node": _first_present((rec.get("node"), meta.get("node")), None),
        "causation": _first_present((rec.get("causationUrn"), env.get("causationUrn"), rec.get("causation_id")), None),
        "run_id": _first_present((rec.get("runId"), env.get("commandId"), rec.get("run_id")), None),
        "parent_run_id": _first_present((rec.get("parentRunId"), rec.get("parent_run_id")), None),
        "summary": event_type or f"evops {op_uri.op_path} ({status})",
    }


def _adapt_single_evops_entry(
    entry: dict[str, Any],
    *,
    principal: str,
    default_sensitivity: str,
    fallback_hash: str | None = None,
) -> UrtEventRecord:
    env, rec, has_live_record, meta = _unwrap_evops_entry(entry)
    subject = str(_first_present((entry.get("subjectUri"), rec.get("subject"), env.get("subjectUri")), ""))
    event_type = str(_first_present((rec.get("eventType"), env.get("eventType")), "")).strip()
    kind, planned = _resolve_evops_kind(rec, env, event_type, has_live_record)
    op_uri, at_us = _parse_evops_uri_and_time(rec, env)
    sensitivity = _resolve_evops_sensitivity(
        rec,
        env,
        meta,
        subject=subject,
        default_sensitivity=default_sensitivity,
        has_live_record=has_live_record,
    )
    fields = _extract_evops_trace_fields(rec, env, meta, op_uri=op_uri, planned=planned, event_type=event_type)
    inputs = _resolve_evops_inputs(rec, env, tenant=fields["tenant"], sensitivity=sensitivity, planned=planned)
    outputs = _resolve_evops_outputs(
        rec, env, tenant=fields["tenant"], sensitivity=sensitivity, planned=planned, fallback_hash=fallback_hash
    )
    commissioned, executed, delegation = _resolve_evops_custody(
        rec, env, node=fields["node"], principal=principal
    )
    event_id = _resolve_evops_event_id(rec, env, op_uri=op_uri, at_us=at_us, node=fields["node"])
    extra_meta = _build_evops_extra_meta(rec, env, meta, event_type=event_type, node=fields["node"])

    return UrtEventRecord(
        event_id=event_id,
        kind=kind,
        source="evops",
        urt=UrtTime(at_us=at_us),
        uri=op_uri,
        inputs=inputs,
        outputs=outputs,
        status=fields["status"],
        actor=executed,
        sensitivity=sensitivity,
        owner_principal=principal,
        causation_id=fields["causation"],
        summary=fields["summary"],
        metadata=extra_meta,
        run_id=fields["run_id"],
        parent_run_id=fields["parent_run_id"],
        stage=rec.get("stage"),
        log_type=fields["log_type"],
        custody=Custody(commissioned_by=commissioned, delegation_chain=delegation, executed_by=executed),
    )


def adapt_evops_records(
    payload: dict[str, Any] | list[Any] | str,
    *,
    principal: str = "evops",
    default_sensitivity: str = "internal",
) -> list[UrtEventRecord]:
    """Convert EventOps bus JSON/JSONL messages or URT v2 records into canonical UrtEventRecords (fail-closed)."""
    items: list[Any]
    if isinstance(payload, str):
        lines = [ln.strip() for ln in payload.splitlines() if ln.strip()]
        if not lines:
            raise ValueError("EventOps JSONL payload is empty")
        items = [json.loads(ln) for ln in lines]
    elif isinstance(payload, list):
        items = list(payload)
    elif isinstance(payload, dict):
        if isinstance(payload.get("events"), list):
            items = list(payload["events"])
        elif isinstance(payload.get("records"), list):
            items = list(payload["records"])
        else:
            items = [payload]
    else:
        raise ValueError("EventOps payload must be JSON object, list, or JSONL text")

    records: list[UrtEventRecord] = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("each EventOps item must be a JSON object")
        records.append(
            _adapt_single_evops_entry(
                item,
                principal=principal,
                default_sensitivity=default_sensitivity,
            )
        )
    return records


def adapt_evops_sqlite(
    db_path: Path | str,
    *,
    limit: int = 1000,
    principal: str = "evops",
    default_sensitivity: str = "internal",
) -> list[UrtEventRecord]:
    """Read EventOps SQLite `EventStore` rows read-only into canonical UrtEventRecords."""
    path = Path(db_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"EventOps SQLite database not found: {path}")
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as conn:
        rows = conn.execute(
            "SELECT seq, tenant, stream, version, event_urn, event_type, envelope, event_hash "
            "FROM events ORDER BY seq ASC LIMIT ?",
            (limit,),
        ).fetchall()
    records: list[UrtEventRecord] = []
    for seq, tenant, stream, _version, event_urn, event_type, raw_env, event_hash in rows:
        env = json.loads(raw_env)
        if not isinstance(env, dict):
            raise ValueError(f"invalid EventOps envelope JSON at seq={seq}")
        env["seq"] = seq
        if tenant:
            env["tenant"] = tenant
        if stream:
            env["stream"] = stream
        if event_urn:
            env["eventUrn"] = event_urn
        if event_type:
            env["eventType"] = event_type
        records.append(
            _adapt_single_evops_entry(
                {"envelope": env},
                principal=principal,
                default_sensitivity=default_sensitivity,
                fallback_hash=event_hash,
            )
        )
    return records
