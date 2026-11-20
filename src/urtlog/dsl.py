"""Parser and canonical serializer for the dual-mode URT/URI/URN_in/URN_out DSL.

Syntax (single-line log projection or planned execution statement):

    LOG  URT(at=2026-11-20T17:00:00Z, range=2026-11-20T17:00:00Z/2026-11-20T17:00:12Z, step=PT0S) \
         URI(proc://semcod/diagit/audit?repo=heyasa/willman) \
         URN_IN(urn:uritime:repo:heyasa/willman@sha256:abc123) \
         URN_OUT(urn:uritime:report:diagit/run-001) \
         STATUS(succeeded)

    PLAN URT(at=2026-11-20T19:00:00Z, range=2026-11-20T19:00:00Z/2026-11-20T19:05:00Z, step=PT300S) \
         URI(proc://heyasa/willman/retire_stale_observations) \
         URN_IN(urn:uritime:report:diagit/run-001) \
         URN_OUT(urn:uritime:receipt:willman/retire-001)

The same 4-tuple represents:
- Past/present facts (`kind="log"`): what ran, when/how long, on which input URNs, producing which output URNs.
- Future executable plans (`kind="intent"`): when/how often to run, which URI operation, which planned input URNs
  (including outputs of earlier planned steps -> automatic DAG edges), and which future output URNs are expected.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlsplit

SCHEMA = "uritime.urtlog.record/v1"
VALID_KINDS = frozenset({"log", "intent"})
VALID_STATUSES = frozenset({"planned", "started", "succeeded", "failed", "unknown", "canceled"})
VALID_SENSITIVITIES = frozenset({"public", "internal", "restricted", "secret"})

_DURATION_RE = re.compile(r"^(?P<neg>-)?PT(?:(?P<h>\d+)H)?(?:(?P<m>\d+)M)?(?:(?P<s>\d+)S)?$")
_URN_RE = re.compile(r"^(?:urn:[a-z0-9][a-z0-9-]{0,31}:[^\s,()]+|ni://[^\s,()]+)$")
_URI_RE = re.compile(r"^(?:[a-z][a-z0-9+.-]*://[^\s,()]+|urn:[a-z0-9][a-z0-9-]{0,31}:[^\s,()]+)$")
_BLOCK_RE = re.compile(r"\b(URT|URI|URN_IN|URN_OUT|STATUS|META)\(([^()]*)\)")


def parse_utc_us(value: str) -> int:
    """Parse RFC3339 timestamp into integer UTC microseconds."""
    text = value.strip()
    if not text:
        raise ValueError("empty timestamp")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        raise ValueError(f"timestamp requires explicit UTC/offset: {value}")
    dt_utc = dt.astimezone(timezone.utc)
    return int(dt_utc.timestamp() * 1_000_000)


def format_utc_us(ts_us: int) -> str:
    dt = datetime.fromtimestamp(ts_us / 1_000_000, tz=timezone.utc)
    if dt.microsecond:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%f").rstrip("0") + "Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_duration_seconds(value: str) -> int:
    """Parse URT v1 duration (`PT<h>H<m>M<s>S` or `-PT...`) into integer seconds."""
    text = value.strip()
    if text in {"", "none", "0"}:
        return 0
    m = _DURATION_RE.fullmatch(text)
    if not m or not any(m.group(k) for k in ("h", "m", "s")):
        raise ValueError(f"invalid URT duration: {value}")
    total = int(m.group("h") or 0) * 3600 + int(m.group("m") or 0) * 60 + int(m.group("s") or 0)
    if total > 315_576_000:
        raise ValueError(f"duration exceeds URT v1 ceiling: {value}")
    return -total if m.group("neg") else total


def format_duration_seconds(seconds: int) -> str:
    if seconds == 0:
        return "PT0S"
    sign = "-" if seconds < 0 else ""
    return f"{sign}PT{abs(int(seconds))}S"


@dataclass(frozen=True)
class UrtTime:
    """URT(czas, zakres, odstep): canonical temporal descriptor."""

    at_us: int
    start_us: int | None = None
    end_us: int | None = None
    step_seconds: int = 0
    anchor: str | None = None
    tzid: str = "UTC"

    @property
    def urt_kind(self) -> str:
        if self.anchor:
            return "relative"
        if self.step_seconds > 0:
            return "rate"
        if self.start_us is not None and self.end_us is not None:
            return "interval"
        return "instant"

    @property
    def range_start_us(self) -> int:
        return self.start_us if self.start_us is not None else self.at_us

    @property
    def range_end_us(self) -> int:
        return self.end_us if self.end_us is not None else self.at_us

    def to_urt_uri(self) -> str:
        if self.urt_kind == "interval" and self.start_us is not None and self.end_us is not None:
            return f"urt:v1:interval:{format_utc_us(self.start_us)}/{format_utc_us(self.end_us)}"
        return f"urt:v1:instant:{format_utc_us(self.at_us)}"

    def to_dsl(self) -> str:
        parts = [f"at={format_utc_us(self.at_us)}"]
        if self.start_us is not None and self.end_us is not None:
            parts.append(f"range={format_utc_us(self.start_us)}/{format_utc_us(self.end_us)}")
        if self.step_seconds:
            parts.append(f"step={format_duration_seconds(self.step_seconds)}")
        if self.anchor:
            parts.append(f"anchor={self.anchor}")
        return f"URT({', '.join(parts)})"

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.urt_kind,
            "at": format_utc_us(self.at_us),
            "at_us": self.at_us,
            "start": format_utc_us(self.start_us) if self.start_us is not None else None,
            "end": format_utc_us(self.end_us) if self.end_us is not None else None,
            "step_seconds": self.step_seconds,
            "anchor": self.anchor,
            "tzid": self.tzid,
            "urt_uri": self.to_urt_uri(),
        }


@dataclass(frozen=True)
class OperationUri:
    """URI(proces, akcja, usluga): parsed addressable operation across files, languages, services."""

    raw: str
    scheme: str
    service: str
    process: str
    action: str
    params: dict[str, str] = field(default_factory=dict)

    @classmethod
    def parse(cls, uri: str) -> "OperationUri":
        text = uri.strip()
        if not _URI_RE.fullmatch(text):
            raise ValueError(f"invalid operation URI: {uri}")
        if text.startswith("urn:"):
            # Support addressable capability URNs such as urn:paxlet:example:hello[:action]
            base, _, query = text.partition("?")
            parts = base.split(":")
            if len(parts) < 3 or any(not p for p in parts):
                raise ValueError(f"invalid operation URN: {uri}")
            service = parts[1].lower()
            if len(parts) >= 5:
                process = "/".join(parts[2:-1])
                action = parts[-1]
            elif len(parts) == 4:
                process = f"{parts[2]}/{parts[3]}"
                action = parts[3]
            else:
                process = parts[2]
                action = "run"
            params = dict(parse_qsl(query, keep_blank_values=False)) if query else {}
            return cls(
                raw=text,
                scheme="urn",
                service=service,
                process=process,
                action=action,
                params=params,
            )
        parsed = urlsplit(text)
        service = parsed.netloc or "local"
        segments = [seg for seg in parsed.path.split("/") if seg]
        if parsed.fragment:
            process = "/".join(segments) if segments else "root"
            action = parsed.fragment
        elif len(segments) >= 2:
            process = "/".join(segments[:-1])
            action = segments[-1]
        elif len(segments) == 1:
            process = segments[0]
            action = "run"
        else:
            process = "root"
            action = "run"
        params = dict(parse_qsl(parsed.query, keep_blank_values=False))
        return cls(
            raw=text,
            scheme=parsed.scheme.lower(),
            service=service.lower(),
            process=process,
            action=action,
            params=params,
        )


@dataclass(frozen=True)
class DataRef:
    """URN(dane wejsciowe / wyjsciowe) with optional content-addressed digest and classification."""

    urn: str
    role: str = "primary"
    digest: str | None = None  # e.g. ni:///sha-256;<b64url>
    sensitivity: str = "internal"
    planned: bool = False

    def __post_init__(self) -> None:
        if not _URN_RE.fullmatch(self.urn):
            raise ValueError(f"invalid URN/ni reference: {self.urn}")
        if self.sensitivity not in VALID_SENSITIVITIES:
            raise ValueError(f"invalid sensitivity: {self.sensitivity}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "urn": self.urn,
            "role": self.role,
            "digest": self.digest,
            "sensitivity": self.sensitivity,
            "planned": self.planned,
        }


@dataclass(frozen=True)
class UrtEventRecord:
    """Canonical 4-tuple temporal event or planned DSL operation."""

    event_id: str
    kind: str  # "log" | "intent"
    source: str  # e.g. "monag", "diagit", "reflex", "heyasa", "dockuri", "paxlet", "taskand"
    urt: UrtTime
    uri: OperationUri
    inputs: tuple[DataRef, ...] = ()
    outputs: tuple[DataRef, ...] = ()
    status: str = "succeeded"
    repository: str | None = None
    actor: str = "system"
    sensitivity: str = "internal"
    owner_principal: str | None = None
    causation_id: str | None = None
    summary: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.kind not in VALID_KINDS:
            raise ValueError(f"invalid kind: {self.kind}")
        if self.status not in VALID_STATUSES:
            raise ValueError(f"invalid status: {self.status}")
        if self.sensitivity not in VALID_SENSITIVITIES:
            raise ValueError(f"invalid sensitivity: {self.sensitivity}")
        if self.kind == "intent" and self.status not in {"planned", "canceled"}:
            raise ValueError("intent records must have status 'planned' or 'canceled'")

    def to_dsl(self) -> str:
        prefix = "PLAN" if self.kind == "intent" else "LOG"
        in_str = ", ".join(ref.urn for ref in self.inputs) if self.inputs else "none"
        out_str = ", ".join(ref.urn for ref in self.outputs) if self.outputs else "none"
        return (
            f"{prefix} {self.urt.to_dsl()} "
            f"URI({self.uri.raw}) "
            f"URN_IN({in_str}) "
            f"URN_OUT({out_str}) "
            f"STATUS({self.status})"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA,
            "event_id": self.event_id,
            "kind": self.kind,
            "source": self.source,
            "urt": self.urt.to_dict(),
            "uri": {
                "raw": self.uri.raw,
                "scheme": self.uri.scheme,
                "service": self.uri.service,
                "process": self.uri.process,
                "action": self.uri.action,
                "params": self.uri.params,
            },
            "inputs": [ref.to_dict() for ref in self.inputs],
            "outputs": [ref.to_dict() for ref in self.outputs],
            "status": self.status,
            "repository": self.repository,
            "actor": self.actor,
            "sensitivity": self.sensitivity,
            "owner_principal": self.owner_principal,
            "causation_id": self.causation_id,
            "summary": self.summary,
            "metadata": self.metadata,
            "dsl": self.to_dsl(),
        }


def _parse_kv_pairs(body: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for token in [part.strip() for part in body.split(",") if part.strip()]:
        if "=" not in token:
            raise ValueError(f"expected key=value in '{token}'")
        k, v = token.split("=", 1)
        result[k.strip()] = v.strip()
    return result


def _parse_urn_list(body: str, *, planned: bool, sensitivity: str) -> tuple[DataRef, ...]:
    cleaned = body.strip()
    if not cleaned or cleaned.lower() == "none":
        return ()
    refs: list[DataRef] = []
    for raw_item in [part.strip() for part in cleaned.split(",") if part.strip()]:
        role = "primary"
        urn = raw_item
        if "=" in raw_item and not raw_item.startswith(("urn:", "ni:")):
            role, urn = [s.strip() for s in raw_item.split("=", 1)]
        refs.append(DataRef(urn=urn, role=role, sensitivity=sensitivity, planned=planned))
    return tuple(refs)


def parse_dsl_line(
    line: str,
    *,
    source: str = "dsl",
    actor: str = "user",
    owner_principal: str | None = None,
) -> UrtEventRecord:
    """Parse one `LOG ...` or `PLAN ...` DSL line into a validated UrtEventRecord."""
    text = line.strip()
    if not text:
        raise ValueError("empty DSL line")
    if text.startswith("PLAN "):
        kind = "intent"
        default_status = "planned"
    elif text.startswith("LOG "):
        kind = "log"
        default_status = "succeeded"
    else:
        raise ValueError("DSL statement must start with 'LOG ' or 'PLAN '")

    blocks = {m.group(1): m.group(2).strip() for m in _BLOCK_RE.finditer(text)}
    for required in ("URT", "URI", "URN_IN", "URN_OUT"):
        if required not in blocks:
            raise ValueError(f"missing required DSL clause: {required}(...)")

    urt_kv = _parse_kv_pairs(blocks["URT"])
    if "at" not in urt_kv:
        raise ValueError("URT(...) requires at=<RFC3339>")
    at_us = parse_utc_us(urt_kv["at"])
    start_us = end_us = None
    if "range" in urt_kv and urt_kv["range"].lower() != "none":
        if "/" not in urt_kv["range"]:
            raise ValueError("URT range must be start/end")
        s_raw, e_raw = urt_kv["range"].split("/", 1)
        start_us = parse_utc_us(s_raw)
        end_us = parse_utc_us(e_raw)
        if start_us >= end_us:
            raise ValueError("URT interval requires start < end")
    step_seconds = parse_duration_seconds(urt_kv.get("step", "PT0S"))
    anchor = urt_kv.get("anchor")
    tzid = urt_kv.get("tz", "UTC")
    urt = UrtTime(at_us=at_us, start_us=start_us, end_us=end_us, step_seconds=step_seconds, anchor=anchor, tzid=tzid)

    op_uri = OperationUri.parse(blocks["URI"])
    meta_kv = _parse_kv_pairs(blocks["META"]) if "META" in blocks else {}
    sensitivity = meta_kv.get("sensitivity", "internal")
    repository = meta_kv.get("repo") or op_uri.params.get("repo") or op_uri.params.get("repository")
    status = blocks.get("STATUS", default_status).strip().lower()
    planned = kind == "intent"

    inputs = _parse_urn_list(blocks["URN_IN"], planned=planned, sensitivity=sensitivity)
    outputs = _parse_urn_list(blocks["URN_OUT"], planned=planned, sensitivity=sensitivity)

    canonical_basis = json.dumps(
        {
            "kind": kind,
            "source": meta_kv.get("source", source),
            "urt": urt.to_dict(),
            "uri": op_uri.raw,
            "in": [r.urn for r in inputs],
            "out": [r.urn for r in outputs],
            "status": status,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    event_id = meta_kv.get("id") or f"evt-{hashlib.sha256(canonical_basis).hexdigest()[:16]}"

    return UrtEventRecord(
        event_id=event_id,
        kind=kind,
        source=meta_kv.get("source", source),
        urt=urt,
        uri=op_uri,
        inputs=inputs,
        outputs=outputs,
        status=status,
        repository=repository,
        actor=meta_kv.get("actor", actor),
        sensitivity=sensitivity,
        owner_principal=meta_kv.get("owner", owner_principal),
        causation_id=meta_kv.get("cause"),
        summary=meta_kv.get("summary", ""),
        metadata={k: v for k, v in meta_kv.items() if k not in {"id", "source", "repo", "actor", "sensitivity", "owner", "cause", "summary"}},
    )
