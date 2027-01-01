"""Parser, prefix-family normalizers, custody metadata, and canonical serializer for dual-mode URT/URI/URN DSL.

Optimized for O(log N) B-tree range queries across three hierarchical prefix families plus execution call paths:
- Time family (`time_path`):      `t/YYYY/MM/DD/HH/MM/SS.uuuuuu`
- Operation family (`op_path`):   `op/<scheme>/<service>/<process>/<action>`
- Resource family (`res_path`):   `res/<namespace>/<family>/...`
- Logic tree path (`call_path`):  `/<root_plan_or_run>/<child_run>/<stage_or_seq>`
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import lru_cache
import hashlib
import json
import re
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlsplit

SCHEMA = "uritime.urtlog.record/v2"
VALID_KINDS = frozenset({"log", "intent", "template", "trigger", "sensor", "contract"})
DSL_KIND_PREFIXES: dict[str, str] = {
    "log": "LOG",
    "intent": "PLAN",
    "template": "TEMPLATE",
    "trigger": "TRIGGER",
    "sensor": "SENSOR",
    "contract": "CONTRACT",
}
KIND_ALIASES: dict[str, str] = {
    "LOG": "log",
    "PLAN": "intent",
    "INTENT": "intent",
    "TEMPLATE": "template",
    "FLOW": "template",
    "TRIGGER": "trigger",
    "SENSOR": "sensor",
    "CONTRACT": "contract",
}
_TEMPLATE_STATUSES = frozenset({"defined", "active", "deprecated", "archived", "planned", "canceled"})
_TRIGGER_STATUSES = frozenset({"armed", "fired", "suppressed", "disabled", "canceled"})
_SENSOR_STATUSES = frozenset({"ok", "degraded", "alert", "critical", "unknown", "offline"})
_CONTRACT_STATUSES = frozenset({"draft", "proposed", "active", "superseded", "revoked", "expired", "canceled"})
_HIL_STATUSES = frozenset({"awaiting_human", "approved", "rejected", "deployed"})
VALID_STATUSES = (
    frozenset({"planned", "started", "succeeded", "failed", "unknown", "canceled"})
    | _TEMPLATE_STATUSES
    | _TRIGGER_STATUSES
    | _SENSOR_STATUSES
    | _CONTRACT_STATUSES
    | _HIL_STATUSES
)
VALID_SENSITIVITIES = frozenset({"public", "internal", "restricted", "secret"})
VALID_STAGES = frozenset(
    {
        "commissioned",
        "input_bound",
        "started",
        "in_flight",
        "output_committed",
        "completed",
        "access_audit",
        "defined",
        "armed",
        "fired",
        "observed",
        "ratified",
        "awaiting_human",
        "human_decided",
        "dispatched",
        "deployed",
        "verified",
    }
)
VALID_LOG_TYPES = frozenset(
    {
        "lifecycle",
        "trace",
        "checkpoint",
        "metric",
        "warning",
        "error",
        "security",
        "audit",
        "stderr",
        "summary",
        "template",
        "trigger",
        "sensor",
        "contract",
    }
)

_DURATION_RE = re.compile(r"^(?P<neg>-)?PT(?:(?P<h>\d+)H)?(?:(?P<m>\d+)M)?(?:(?P<s>\d+)S)?$")
_URN_RE = re.compile(r"^(?:urn:[a-z0-9][a-z0-9-]{0,31}:[^\s,()]+|ni://[^\s,()]+)$")
_URI_RE = re.compile(r"^(?:[a-z][a-z0-9+.-]*://[^\s,()]+|urn:[a-z0-9][a-z0-9-]{0,31}:[^\s,()]+)$")
_BLOCK_RE = re.compile(r"\b(URT|URI|URN_IN|URN_OUT|STATUS|STAGE|CUSTODY|META|CONTRACT)\(([^()]*)\)")
_SEG_CLEAN_RE = re.compile(r"[^a-z0-9._-]+")


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MICROSECOND = timedelta(microseconds=1)


def _epoch_us(dt: datetime) -> int:
    # Float seconds can truncate a tick and collapse two different time keys.
    return (dt.astimezone(timezone.utc) - _EPOCH) // _MICROSECOND


def _now_us() -> int:
    return _epoch_us(datetime.now(timezone.utc))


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
    return _epoch_us(dt)


@lru_cache(maxsize=2048)
def format_utc_us(ts_us: int) -> str:
    dt = _EPOCH + timedelta(microseconds=ts_us)
    if dt.microsecond:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%f").rstrip("0") + "Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


_CONTRACT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,159}$")
_CONTRACT_PARTY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,159}$")
_CONTRACT_DIGEST_RE = re.compile(r"^(?:sha256:)?[0-9a-fA-F]{64}$")


def _contract_values(value: object, label: str, *, limit: int = 64) -> tuple[str, ...]:
    if isinstance(value, str):
        values = [part.strip() for part in value.split("|") if part.strip()]
    elif isinstance(value, (list, tuple)):
        values = [str(part).strip() for part in value if str(part).strip()]
    else:
        raise ValueError(f"contract {label} must be a list or pipe-separated string")
    if len(values) > limit:
        raise ValueError(f"contract {label} exceeds {limit} entries")
    return tuple(values)


def normalize_contract_metadata(value: object) -> dict[str, Any]:
    """Validate a CONTRACT record's closed, content-addressed metadata."""
    if not isinstance(value, dict):
        raise ValueError("contract metadata must be an object")
    allowed = {"id", "digest", "parties", "terms", "effective", "expires", "supersedes"}
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"contract metadata has unknown fields: {sorted(unknown)}")
    contract_id = value.get("id")
    if not isinstance(contract_id, str) or not _CONTRACT_ID_RE.fullmatch(contract_id.strip()):
        raise ValueError("contract id is missing or invalid")
    digest = value.get("digest")
    if not isinstance(digest, str) or not _CONTRACT_DIGEST_RE.fullmatch(digest.strip()):
        raise ValueError("contract digest must be sha256:<64 hex>")
    digest = digest.strip().lower()
    if not digest.startswith("sha256:"):
        digest = "sha256:" + digest
    parties = _contract_values(value.get("parties"), "parties", limit=32)
    if not parties or any(not _CONTRACT_PARTY_RE.fullmatch(item) for item in parties):
        raise ValueError("contract parties must contain valid party identifiers")
    raw_terms = value.get("terms", ())
    terms = () if isinstance(raw_terms, str) and raw_terms.strip().lower() == "none" else _contract_values(raw_terms, "terms")
    for term in terms:
        if not (_URN_RE.fullmatch(term) or _URI_RE.fullmatch(term) or _CONTRACT_DIGEST_RE.fullmatch(term)):
            raise ValueError("contract terms must be URN, URI, or sha256 references")
    effective = value.get("effective")
    expires = value.get("expires")
    if effective is not None:
        if not isinstance(effective, str):
            raise ValueError("contract effective must be an RFC3339 string")
        effective_us = parse_utc_us(effective)
    else:
        effective_us = None
    if expires is not None:
        if not isinstance(expires, str):
            raise ValueError("contract expires must be an RFC3339 string")
        expires_us = parse_utc_us(expires)
        if effective_us is not None and expires_us <= effective_us:
            raise ValueError("contract expires must follow effective")
    supersedes = value.get("supersedes")
    if supersedes is not None and (
        not isinstance(supersedes, str) or not _CONTRACT_ID_RE.fullmatch(supersedes.strip())
    ):
        raise ValueError("contract supersedes must be a valid contract id")
    return {
        "id": contract_id.strip(),
        "digest": digest,
        "parties": list(parties),
        "terms": list(terms),
        "effective": effective.strip() if isinstance(effective, str) else None,
        "expires": expires.strip() if isinstance(expires, str) else None,
        "supersedes": supersedes.strip() if isinstance(supersedes, str) else None,
    }


def time_prefix_path(ts_us: int) -> str:
    """Lexicographically sortable hierarchical UTC time key for B-tree prefix scans."""
    dt = _EPOCH + timedelta(microseconds=ts_us)
    return dt.strftime("t/%Y/%m/%d/%H/%M/%S.") + f"{dt.microsecond:06d}"


@lru_cache(maxsize=8192)
def _clean_path_segment(seg: str) -> str:
    cleaned = _SEG_CLEAN_RE.sub("-", seg.strip().lower()).strip("-")
    return cleaned or "_"


@lru_cache(maxsize=8192)
def res_prefix_path(urn: str) -> str:
    """Normalize a URN or RFC 6920 `ni://` URI into a B-tree prefix-searchable resource family path."""
    raw = urn.strip()
    base = raw.split("@", 1)[0]
    if base.startswith("urn:"):
        parts: list[str] = []
        for token in base[4:].split(":"):
            for sub in token.split("/"):
                if sub:
                    parts.append(_clean_path_segment(sub))
        return "res/" + "/".join(parts) if parts else "res/unknown"
    if base.startswith("ni:///"):
        body = base[6:]
        algo, _, digest = body.partition(";")
        return f"res/ni/{_clean_path_segment(algo)}/{_clean_path_segment(digest[:24])}"
    return "res/" + _clean_path_segment(base)


def prefix_upper_bound(prefix: str) -> str:
    """Compute exclusive upper bound for a lexicographical B-tree prefix range scan (`col >= p AND col < hi`)."""
    if not prefix:
        return "\uffff"
    return prefix[:-1] + chr(ord(prefix[-1]) + 1)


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


_VALID_URT_PRECISIONS = frozenset({"second", "millisecond", "microsecond", "nanosecond"})


def _parse_urt_query(query: str, allowed_keys: frozenset[str]) -> dict[str, str]:
    """Parse a URT URI query string, rejecting unknown or duplicate keys."""
    if not query:
        return {}
    parsed: dict[str, str] = {}
    for key, value in parse_qsl(query, keep_blank_values=True):
        if key not in allowed_keys:
            raise ValueError(f"unknown URT URI parameter: {key}")
        if key in parsed:
            raise ValueError(f"duplicate URT URI parameter: {key}")
        parsed[key] = value
    return parsed


def _parse_urt_range_param(raw_range: str) -> tuple[int, int]:
    """Parse `start/end` RFC3339 interval into ordered UTC microsecond bounds."""
    parts = raw_range.split("/")
    if len(parts) != 2:
        raise ValueError(f"URT interval must be start/end: {raw_range}")
    start_us = parse_utc_us(parts[0])
    end_us = parse_utc_us(parts[1])
    if start_us > end_us:
        raise ValueError("URT interval requires start <= end")
    return start_us, end_us


def _resolve_urt_tzid(params: dict[str, str]) -> str:
    """Extract and validate optional `tz` parameter, defaulting to UTC."""
    if "tz" not in params:
        return "UTC"
    tzid = params["tz"]
    if not tzid or not tzid.strip():
        raise ValueError("URT tz parameter must be non-empty")
    return tzid


@dataclass(frozen=True)
class UrtTime:
    """URT(czas, zakres, odstep): canonical temporal descriptor with sortable prefix key.

    Note: `urt:` is a project-local scheme, not an IANA-registered URI scheme.
    """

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
        if self.step_seconds != 0:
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

    @property
    def time_path(self) -> str:
        return time_prefix_path(self.at_us)

    def _validate_range_pair(self) -> bool:
        if (self.start_us is None) != (self.end_us is None):
            raise ValueError("URT interval requires both start_us and end_us")
        if self.start_us is not None and self.end_us is not None:
            if self.start_us > self.end_us:
                raise ValueError("URT interval requires start <= end")
            return True
        return False

    def to_urt_uri(self) -> str:
        """Serialize all four URT kinds losslessly to a `urt:v1:...` URI."""
        has_range = self._validate_range_pair()
        params: list[str] = []
        if self.urt_kind == "relative":
            assert self.anchor is not None
            params.append(f"at={format_utc_us(self.at_us)}")
            if has_range:
                assert self.start_us is not None and self.end_us is not None
                params.append(f"range={format_utc_us(self.start_us)}/{format_utc_us(self.end_us)}")
            if self.step_seconds != 0:
                params.append(f"step={format_duration_seconds(self.step_seconds)}")
            if self.tzid != "UTC":
                params.append(f"tz={quote(self.tzid, safe='')}")
            return f"urt:v1:relative:{quote(self.anchor, safe='')}?{'&'.join(params)}"

        if self.urt_kind == "rate":
            step = format_duration_seconds(self.step_seconds)
            if has_range:
                assert self.start_us is not None and self.end_us is not None
                base = f"urt:v1:rate:{format_utc_us(self.start_us)}/{format_utc_us(self.end_us)}/{step}"
                if self.at_us != self.end_us:
                    params.append(f"at={format_utc_us(self.at_us)}")
            else:
                base = f"urt:v1:rate:{format_utc_us(self.at_us)}/{step}"
        elif has_range:
            assert self.start_us is not None and self.end_us is not None
            base = f"urt:v1:interval:{format_utc_us(self.start_us)}/{format_utc_us(self.end_us)}"
            if self.at_us != self.end_us:
                params.append(f"at={format_utc_us(self.at_us)}")
        else:
            base = f"urt:v1:instant:{format_utc_us(self.at_us)}"

        if self.tzid != "UTC":
            params.append(f"tz={quote(self.tzid, safe='')}")
        return f"{base}?{'&'.join(params)}" if params else base

    @classmethod
    def from_urt_uri(cls, uri: str) -> "UrtTime":
        """Parse a `urt:v1:...` URI back into an exact `UrtTime` instance."""
        if not isinstance(uri, str) or not uri.startswith("urt:v1:"):
            raise ValueError(f"expected urt:v1 URI: {uri!r}")
        body = uri[len("urt:v1:"):]
        path, sep, query = body.partition("?")
        if ":" not in path:
            raise ValueError(f"missing URT kind payload: {uri}")
        kind, payload = path.split(":", 1)
        if kind == "instant":
            params = _parse_urt_query(query if sep else "", frozenset({"tz"}))
            return cls(at_us=parse_utc_us(payload), tzid=_resolve_urt_tzid(params))
        if kind == "interval":
            params = _parse_urt_query(query if sep else "", frozenset({"at", "tz"}))
            start_us, end_us = _parse_urt_range_param(payload)
            at_us = parse_utc_us(params["at"]) if "at" in params else end_us
            return cls(at_us=at_us, start_us=start_us, end_us=end_us, tzid=_resolve_urt_tzid(params))
        if kind == "rate":
            parts = payload.split("/")
            if len(parts) == 2:
                params = _parse_urt_query(query if sep else "", frozenset({"tz"}))
                at_us = parse_utc_us(parts[0])
                start_us = end_us = None
                step_seconds = parse_duration_seconds(parts[1])
            elif len(parts) == 3:
                params = _parse_urt_query(query if sep else "", frozenset({"at", "tz"}))
                start_us, end_us = _parse_urt_range_param(f"{parts[0]}/{parts[1]}")
                at_us = parse_utc_us(params["at"]) if "at" in params else end_us
                step_seconds = parse_duration_seconds(parts[2])
            else:
                raise ValueError(f"invalid URT rate payload: {payload}")
            if step_seconds == 0:
                raise ValueError("URT rate URI requires non-zero step")
            return cls(
                at_us=at_us,
                start_us=start_us,
                end_us=end_us,
                step_seconds=step_seconds,
                tzid=_resolve_urt_tzid(params),
            )
        if kind == "relative":
            anchor = unquote(payload)
            if not anchor:
                raise ValueError("URT relative URI requires a non-empty anchor")
            params = _parse_urt_query(query if sep else "", frozenset({"at", "range", "step", "tz"}))
            if "at" not in params:
                raise ValueError("URT relative URI requires at=<RFC3339>")
            at_us = parse_utc_us(params["at"])
            start_us: int | None = None
            end_us: int | None = None
            if "range" in params:
                start_us, end_us = _parse_urt_range_param(params["range"])
            step_seconds = parse_duration_seconds(params["step"]) if "step" in params else 0
            return cls(
                at_us=at_us,
                start_us=start_us,
                end_us=end_us,
                step_seconds=step_seconds,
                anchor=anchor,
                tzid=_resolve_urt_tzid(params),
            )
        raise ValueError(f"unsupported URT kind: {kind}")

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
            "time_path": self.time_path,
            "start": format_utc_us(self.start_us) if self.start_us is not None else None,
            "end": format_utc_us(self.end_us) if self.end_us is not None else None,
            "step_seconds": self.step_seconds,
            "anchor": self.anchor,
            "tzid": self.tzid,
            "urt_uri": self.to_urt_uri(),
        }

    def to_portable_dict(
        self,
        *,
        observed_at_us: int | None = None,
        clock_source: str = "system_utc",
        clock_quality: str = "unspecified",
        precision: str = "microsecond",
        monotonic_seq: int | None = None,
    ) -> dict[str, Any]:
        """Serialize URT with stringified microsecond epochs and explicit clock/observation metadata.

        Stringified `*_us_str` fields prevent IEEE-754 precision loss across JS/Tauri/mobile runtimes.
        Event time (`at_us`) stays distinct from observation time (`observed_at_us`).
        """
        if precision not in _VALID_URT_PRECISIONS:
            raise ValueError(f"invalid precision: {precision}")
        if not isinstance(clock_source, str) or not clock_source.strip():
            raise ValueError("clock_source must be a non-empty string")
        if not isinstance(clock_quality, str) or not clock_quality.strip():
            raise ValueError("clock_quality must be a non-empty string")
        if observed_at_us is not None and (isinstance(observed_at_us, bool) or not isinstance(observed_at_us, int)):
            raise ValueError("observed_at_us must be an integer microsecond timestamp")
        if monotonic_seq is not None and (
            isinstance(monotonic_seq, bool) or not isinstance(monotonic_seq, int) or monotonic_seq < 0
        ):
            raise ValueError("monotonic_seq must be a non-negative integer")
        base = self.to_dict()
        return {
            **base,
            "at_us_str": str(self.at_us),
            "start_us": self.start_us,
            "start_us_str": str(self.start_us) if self.start_us is not None else None,
            "end_us": self.end_us,
            "end_us_str": str(self.end_us) if self.end_us is not None else None,
            "observed_at_us": observed_at_us,
            "observed_at_us_str": str(observed_at_us) if observed_at_us is not None else None,
            "observed_at": format_utc_us(observed_at_us) if observed_at_us is not None else None,
            "clock_source": clock_source,
            "clock_quality": clock_quality,
            "precision": precision,
            "monotonic_seq": monotonic_seq,
        }


@lru_cache(maxsize=8192)
def _format_op_path(scheme: str, service: str, process: str, action: str) -> str:
    segs = [
        _clean_path_segment(scheme),
        _clean_path_segment(service),
        *(_clean_path_segment(p) for p in process.split("/") if p),
        _clean_path_segment(action),
    ]
    return "op/" + "/".join(segs)


@dataclass(frozen=True)
class OperationUri:
    """URI(proces, akcja, usluga): stable operation address with hierarchical B-tree `op_path`."""

    raw: str
    scheme: str
    service: str
    process: str
    action: str
    params: dict[str, str] = field(default_factory=dict)

    @property
    def op_path(self) -> str:
        return _format_op_path(self.scheme, self.service, self.process, self.action)

    @classmethod
    def parse(cls, uri: str) -> "OperationUri":
        text = uri.strip()
        if not _URI_RE.fullmatch(text):
            raise ValueError(f"invalid operation URI: {uri}")
        if text.startswith("urn:"):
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
    """URN(dane wejsciowe / wyjsciowe) with content-addressed digest, sensitivity, and `res_path`."""

    urn: str
    role: str = "primary"
    digest: str | None = None
    sensitivity: str = "internal"
    planned: bool = False
    media_type: str | None = None
    size_bytes: int | None = None

    def __post_init__(self) -> None:
        if not _URN_RE.fullmatch(self.urn):
            raise ValueError(f"invalid URN/ni reference: {self.urn}")
        if self.sensitivity not in VALID_SENSITIVITIES:
            raise ValueError(f"invalid sensitivity: {self.sensitivity}")
        if self.media_type is not None and (not isinstance(self.media_type, str) or not self.media_type.strip()):
            raise ValueError(f"invalid media_type: {self.media_type!r}")
        if self.size_bytes is not None and (
            isinstance(self.size_bytes, bool) or not isinstance(self.size_bytes, int) or self.size_bytes < 0
        ):
            raise ValueError(f"invalid size_bytes: {self.size_bytes!r}")

    @property
    def res_path(self) -> str:
        return res_prefix_path(self.urn)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "urn": self.urn,
            "res_path": self.res_path,
            "role": self.role,
            "digest": self.digest,
            "sensitivity": self.sensitivity,
            "planned": self.planned,
        }
        if self.media_type is not None:
            data["media_type"] = self.media_type
        if self.size_bytes is not None:
            data["size_bytes"] = self.size_bytes
        return data

    @classmethod
    def from_dict(
        cls,
        data: dict[str, Any],
        *,
        default_sensitivity: str = "internal",
        default_planned: bool = False,
    ) -> "DataRef":
        if not isinstance(data, dict):
            raise ValueError("DataRef requires an object mapping")
        urn = data.get("urn")
        if not isinstance(urn, str) or not urn.strip():
            raise ValueError(f"invalid DataRef urn: {urn!r}")
        return cls(
            urn=urn.strip(),
            role=str(data.get("role") or "primary"),
            digest=data.get("digest"),
            sensitivity=str(data.get("sensitivity") or default_sensitivity),
            planned=bool(data["planned"]) if "planned" in data else default_planned,
            media_type=data.get("media_type"),
            size_bytes=data.get("size_bytes"),
        )


@dataclass(frozen=True)
class Custody:
    """SOA/POA/URN chain-of-custody roles: who commissioned, who executed, who may receive."""

    commissioned_by: str = "system"
    delegation_chain: tuple[str, ...] = ()
    executed_by: str = "system"
    recipients: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "commissioned_by": self.commissioned_by,
            "delegation_chain": list(self.delegation_chain),
            "executed_by": self.executed_by,
            "recipients": list(self.recipients),
        }


_DEFAULT_ANCHOR_BY_KIND = {"template": "template", "trigger": "reactive", "sensor": "sensor"}
_DEFAULT_STATUS_BY_KIND = {
    "intent": "planned",
    "log": "succeeded",
    "template": "active",
    "trigger": "armed",
    "sensor": "ok",
    "contract": "proposed",
}


def _optional_field(data: dict[str, Any], snake: str, camel: str) -> Any:
    """Return explicit snake_case field if present, preserving falsy/None values before camelCase fallback."""
    return data.get(snake) if snake in data else data.get(camel)


def _str_tuple(raw: Any) -> tuple[str, ...]:
    """Convert an optional iterable of values into a tuple of strings."""
    return tuple(str(x) for x in (raw or ()))


def _resolve_urt_at_us(raw_urt: dict[str, Any], kind: str) -> int:
    """Extract microsecond timestamp from a mapping ``urt`` block or reactive default."""
    at_us = raw_urt.get("at_us")
    if isinstance(at_us, bool) or not isinstance(at_us, int):
        at_raw = raw_urt.get("at")
        if isinstance(at_raw, str):
            return parse_utc_us(at_raw)
        if kind in _DEFAULT_ANCHOR_BY_KIND:
            return _now_us()
        raise ValueError("urt.at_us or urt.at is required")
    return at_us


def _parse_urt_from_mapping(raw_urt: dict[str, Any], kind: str) -> UrtTime:
    """Parse a dictionary ``urt`` block into ``UrtTime``."""
    at_us = _resolve_urt_at_us(raw_urt, kind)
    start_us = raw_urt.get("start_us")
    if start_us is None and isinstance(raw_urt.get("start"), str):
        start_us = parse_utc_us(raw_urt["start"])
    end_us = raw_urt.get("end_us")
    if end_us is None and isinstance(raw_urt.get("end"), str):
        end_us = parse_utc_us(raw_urt["end"])
    return UrtTime(
        at_us=at_us,
        start_us=start_us,
        end_us=end_us,
        step_seconds=int(raw_urt.get("step_seconds") or 0),
        anchor=raw_urt.get("anchor") or _DEFAULT_ANCHOR_BY_KIND.get(kind),
        tzid=str(raw_urt.get("tzid") or "UTC"),
    )


def _parse_urt_from_record_dict(data: dict[str, Any], kind: str) -> UrtTime:
    """Resolve ``UrtTime`` from structured ``urt`` dict, top-level timestamps, or reactive defaults."""
    raw_urt = data.get("urt")
    if isinstance(raw_urt, dict):
        return _parse_urt_from_mapping(raw_urt, kind)
    at_raw = data.get("occurredAt") or data.get("at") or data.get("at_us")
    if isinstance(at_raw, int) and not isinstance(at_raw, bool):
        return UrtTime(at_us=at_raw)
    if isinstance(at_raw, str):
        return UrtTime(at_us=parse_utc_us(at_raw))
    if kind in _DEFAULT_ANCHOR_BY_KIND:
        return UrtTime(
            at_us=_now_us(),
            anchor=_DEFAULT_ANCHOR_BY_KIND[kind],
        )
    raise ValueError("record timestamp is required")


def _parse_record_uri(data: dict[str, Any]) -> OperationUri:
    """Parse canonical string or ``{"raw": ...}`` URI field into ``OperationUri``."""
    raw_uri = data.get("uri")
    raw_uri_str = raw_uri.get("raw") if isinstance(raw_uri, dict) else raw_uri
    if not isinstance(raw_uri_str, str) or not raw_uri_str.strip():
        raise ValueError("record uri is required")
    return OperationUri.parse(raw_uri_str)


def _parse_data_refs(raw_items: Any, *, sensitivity: str, planned: bool) -> tuple[DataRef, ...]:
    """Deserialize an optional sequence of ``DataRef`` dictionaries."""
    return tuple(
        DataRef.from_dict(item, default_sensitivity=sensitivity, default_planned=planned)
        for item in (raw_items or ())
    )


def _parse_record_custody(data: dict[str, Any]) -> Custody | None:
    """Parse optional chain-of-custody mapping into ``Custody``."""
    cust_raw = data.get("custody")
    if not isinstance(cust_raw, dict):
        return None
    return Custody(
        commissioned_by=str(cust_raw.get("commissioned_by") or cust_raw.get("commissionedBy") or "system"),
        delegation_chain=_str_tuple(cust_raw.get("delegation_chain") or cust_raw.get("delegationChain")),
        executed_by=str(cust_raw.get("executed_by") or cust_raw.get("executedBy") or "system"),
        recipients=_str_tuple(cust_raw.get("recipients")),
    )


def _resolve_record_kind_and_status(data: dict[str, Any]) -> tuple[str, bool, str]:
    """Normalize kind alias, planned flag, and default-aware lowercase status."""
    raw_kind = str(data.get("kind") or "log").strip()
    kind = KIND_ALIASES.get(raw_kind.upper(), raw_kind.lower())
    planned = kind in {"intent", "template"}
    status = str(data.get("status") or _DEFAULT_STATUS_BY_KIND.get(kind, "succeeded")).strip().lower()
    return kind, planned, status


def _resolve_record_meta_and_source(data: dict[str, Any]) -> tuple[dict[str, Any], str, str]:
    """Extract normalized metadata dict, source string, and log_type."""
    meta = dict(data.get("metadata") or {})
    source = str(data.get("source") or meta.get("source") or "urtlog")
    log_type = str(data.get("log_type") or data.get("logType") or "lifecycle")
    return meta, source, log_type


def _resolve_record_actor(data: dict[str, Any], custody: Custody | None) -> str:
    """Resolve effective actor string from explicit actor field, custody, or default."""
    raw_actor = data.get("actor")
    if isinstance(raw_actor, dict):
        return str(raw_actor.get("id") or "system")
    if isinstance(raw_actor, str) and raw_actor.strip():
        return raw_actor.strip()
    if custody is not None:
        return custody.executed_by
    return "system"


def _resolve_record_event_id(
    data: dict[str, Any],
    *,
    kind: str,
    op_uri: OperationUri,
    at_us: int,
    run_id: Any,
    causation_id: Any,
) -> str:
    """Use supplied ``event_id``/``eventUrn`` or derive deterministic content SHA-256 ID."""
    event_id = data.get("event_id") or data.get("eventUrn")
    if isinstance(event_id, str) and event_id.strip():
        return event_id.strip()
    basis = json.dumps(
        {"kind": kind, "uri": op_uri.raw, "at_us": at_us, "run": run_id, "cause": causation_id},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"evt-{hashlib.sha256(basis).hexdigest()[:16]}"


_INTENT_STATUSES = frozenset({"planned", "canceled"})
_KIND_STATUS_SETS: dict[str, frozenset[str]] = {
    "intent": _INTENT_STATUSES,
    "template": _TEMPLATE_STATUSES,
    "trigger": _TRIGGER_STATUSES,
    "sensor": _SENSOR_STATUSES,
    "contract": _CONTRACT_STATUSES,
}
_LOG_STATUS_TO_STAGE: dict[str, str] = {
    "started": "started",
    "awaiting_human": "awaiting_human",
    "approved": "human_decided",
    "rejected": "human_decided",
    "deployed": "deployed",
}


def _validate_record_kind_status(kind: str, status: str, sensitivity: str) -> None:
    if kind not in VALID_KINDS:
        raise ValueError(f"invalid kind: {kind}")
    if status not in VALID_STATUSES:
        raise ValueError(f"invalid status: {status}")
    if sensitivity not in VALID_SENSITIVITIES:
        raise ValueError(f"invalid sensitivity: {sensitivity}")
    if kind == "intent" and status not in _INTENT_STATUSES:
        raise ValueError("intent records must have status 'planned' or 'canceled'")
    allowed_statuses = _KIND_STATUS_SETS.get(kind)
    if allowed_statuses is not None and status not in allowed_statuses:
        raise ValueError(f"{kind} records require status in {sorted(allowed_statuses)}, got: {status}")


def _normalize_record_contract_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(metadata.get("contract"), dict):
        raise ValueError("contract records require metadata['contract']")
    updated = dict(metadata)
    updated["contract"] = normalize_contract_metadata(updated["contract"])
    return updated


def _infer_record_stage(kind: str, status: str) -> str:
    if kind == "intent":
        return "commissioned"
    if kind == "template":
        return "defined"
    if kind == "trigger":
        return "fired" if status == "fired" else "armed"
    if kind == "sensor":
        return "observed"
    if kind == "contract":
        if status in {"superseded", "revoked", "expired", "canceled"}:
            return "completed"
        return "ratified" if status == "active" else "defined"
    return _LOG_STATUS_TO_STAGE.get(status, "completed")


def _resolve_record_stage_and_log_type(kind: str, status: str, stage: str | None, log_type: str) -> str:
    resolved_stage = _infer_record_stage(kind, status) if stage is None else stage
    if resolved_stage not in VALID_STAGES:
        raise ValueError(f"invalid stage: {resolved_stage}")
    if log_type not in VALID_LOG_TYPES:
        raise ValueError(f"invalid log_type: {log_type}")
    return resolved_stage


def _default_record_custody(
    custody: Custody | None,
    *,
    owner_principal: str | None,
    actor: str,
) -> Custody:
    if custody is not None:
        return custody
    return Custody(
        commissioned_by=owner_principal or actor,
        executed_by=actor,
    )


def _derive_record_call_path(
    event_id: str,
    stage: str,
    *,
    parent_run_id: str | None,
    causation_id: str | None,
    run_id: str | None,
) -> str:
    if parent_run_id and run_id:
        return f"/{parent_run_id}/{run_id}/{stage}"
    if causation_id and run_id:
        return f"/{causation_id}/{run_id}/{stage}"
    if causation_id:
        return f"/{causation_id}/{event_id}"
    if run_id:
        return f"/{run_id}/{stage}"
    return f"/{event_id}"


@dataclass(frozen=True)
class UrtEventRecord:
    """Canonical 4-tuple temporal event or planned DSL operation with prefix families, lifecycle stage, and custody."""

    event_id: str
    kind: str  # "log" | "intent"
    source: str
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
    run_id: str | None = None
    parent_run_id: str | None = None
    call_path: str | None = None
    stage: str | None = None
    log_type: str = "lifecycle"
    log_urn: str | None = None
    custody: Custody | None = None

    def __post_init__(self) -> None:
        _validate_record_kind_status(self.kind, self.status, self.sensitivity)
        if self.kind == "contract":
            object.__setattr__(self, "metadata", _normalize_record_contract_metadata(self.metadata))
        resolved_stage = _resolve_record_stage_and_log_type(self.kind, self.status, self.stage, self.log_type)
        if self.stage is None:
            object.__setattr__(self, "stage", resolved_stage)
        if self.custody is None:
            object.__setattr__(
                self,
                "custody",
                _default_record_custody(self.custody, owner_principal=self.owner_principal, actor=self.actor),
            )
        if self.call_path is None:
            object.__setattr__(
                self,
                "call_path",
                _derive_record_call_path(
                    self.event_id,
                    resolved_stage,
                    parent_run_id=self.parent_run_id,
                    causation_id=self.causation_id,
                    run_id=self.run_id,
                ),
            )

    @property
    def time_path(self) -> str:
        return self.urt.time_path

    @property
    def op_path(self) -> str:
        return self.uri.op_path

    @property
    def effective_call_path(self) -> str:
        return self.call_path or f"/{self.event_id}"

    @property
    def effective_custody(self) -> Custody:
        return self.custody or Custody(commissioned_by=self.owner_principal or self.actor, executed_by=self.actor)

    def to_dsl(self) -> str:
        prefix = DSL_KIND_PREFIXES.get(self.kind, "LOG")
        in_str = ", ".join(ref.urn for ref in self.inputs) if self.inputs else "none"
        out_str = ", ".join(ref.urn for ref in self.outputs) if self.outputs else "none"
        base = (
            f"{prefix} {self.urt.to_dsl()} "
            f"URI({self.uri.raw}) "
            f"URN_IN({in_str}) "
            f"URN_OUT({out_str}) "
            f"STATUS({self.status})"
        )
        if self.stage == "in_flight" or self.log_type != "lifecycle" or self.log_urn:
            stage_parts = [f"stage={self.stage}", f"log_type={self.log_type}"]
            if self.run_id:
                stage_parts.append(f"run_id={self.run_id}")
            if self.log_urn:
                stage_parts.append(f"log_urn={self.log_urn}")
            base += f" STAGE({', '.join(stage_parts)})"
        if self.kind == "contract":
            contract = self.metadata["contract"]
            parts = [f"id={contract['id']}", f"digest={contract['digest']}"]
            if contract["parties"]:
                parts.append("parties=" + "|".join(contract["parties"]))
            if contract["terms"]:
                parts.append("terms=" + "|".join(contract["terms"]))
            for key in ("effective", "expires", "supersedes"):
                if contract.get(key):
                    parts.append(f"{key}={contract[key]}")
            base += f" CONTRACT({', '.join(parts)})"
        return base

    def to_dict(self, *, include_refs: bool = True, include_dsl: bool = True) -> dict[str, Any]:
        cust = self.effective_custody
        return {
            "schema": SCHEMA,
            "event_id": self.event_id,
            "kind": self.kind,
            "source": self.source,
            "urt": self.urt.to_dict(),
            "uri": {
                "raw": self.uri.raw,
                "op_path": self.uri.op_path,
                "scheme": self.uri.scheme,
                "service": self.uri.service,
                "process": self.uri.process,
                "action": self.uri.action,
                "params": self.uri.params,
            },
            "inputs": [ref.to_dict() for ref in self.inputs] if include_refs else [],
            "outputs": [ref.to_dict() for ref in self.outputs] if include_refs else [],
            "status": self.status,
            "stage": self.stage,
            "log_type": self.log_type,
            "log_urn": self.log_urn,
            "run_id": self.run_id,
            "parent_run_id": self.parent_run_id,
            "call_path": self.effective_call_path,
            "custody": cust.to_dict(),
            "repository": self.repository,
            "actor": self.actor,
            "sensitivity": self.sensitivity,
            "owner_principal": self.owner_principal,
            "causation_id": self.causation_id,
            "summary": self.summary,
            "metadata": self.metadata,
            "dsl": self.to_dsl() if include_dsl else "",
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "UrtEventRecord":
        """Deserialize canonical v2 dicts or uppercase/camelCase wire records."""
        if not isinstance(data, dict):
            raise ValueError("UrtEventRecord requires an object mapping")
        kind, planned, status = _resolve_record_kind_and_status(data)
        urt = _parse_urt_from_record_dict(data, kind)
        op_uri = _parse_record_uri(data)
        sensitivity = str(data.get("sensitivity") or "internal")
        inputs = _parse_data_refs(data.get("inputs"), sensitivity=sensitivity, planned=planned)
        outputs = _parse_data_refs(data.get("outputs"), sensitivity=sensitivity, planned=planned)
        custody = _parse_record_custody(data)
        actor = _resolve_record_actor(data, custody)

        run_id = _optional_field(data, "run_id", "runId")
        parent_run_id = _optional_field(data, "parent_run_id", "parentRunId")
        causation_id = _optional_field(data, "causation_id", "causationUrn")
        meta, source, log_type = _resolve_record_meta_and_source(data)
        log_urn = _optional_field(data, "log_urn", "logUrn")
        event_id = _resolve_record_event_id(
            data, kind=kind, op_uri=op_uri, at_us=urt.at_us, run_id=run_id, causation_id=causation_id
        )
        return cls(
            event_id=event_id,
            kind=kind,
            source=source,
            urt=urt,
            uri=op_uri,
            inputs=inputs,
            outputs=outputs,
            status=status,
            repository=data.get("repository"),
            actor=actor,
            sensitivity=sensitivity,
            owner_principal=_optional_field(data, "owner_principal", "ownerPrincipal"),
            causation_id=causation_id,
            summary=str(data.get("summary") or ""),
            metadata=meta,
            run_id=run_id,
            parent_run_id=parent_run_id,
            call_path=_optional_field(data, "call_path", "callPath"),
            stage=data.get("stage"),
            log_type=log_type,
            log_urn=log_urn,
            custody=custody,
        )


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


_PROACTIVE_AT_TOKENS = frozenset({"none", "template", "now", "reactive", "sensor"})
_DSL_RESERVED_META_KEYS = frozenset({"id", "source", "repo", "actor", "sensitivity", "owner", "cause", "summary"})


def _parse_dsl_header_and_blocks(line: str) -> tuple[str, str, bool, dict[str, str]]:
    """Validate statement header, resolve record kind/proactivity, and extract clause blocks."""
    text = line.strip()
    if not text:
        raise ValueError("empty DSL line")
    head, _, rest = text.partition(" ")
    if not rest.strip():
        raise ValueError("DSL statement must start with LOG, PLAN, TEMPLATE, FLOW, TRIGGER, SENSOR, or CONTRACT")
    head_upper = head.upper()
    if head_upper not in KIND_ALIASES or head_upper == "INTENT":
        raise ValueError("DSL statement must start with LOG, PLAN, TEMPLATE, FLOW, TRIGGER, SENSOR, or CONTRACT")
    kind = KIND_ALIASES[head_upper]
    default_status = _DEFAULT_STATUS_BY_KIND[kind]
    proactive = kind in _DEFAULT_ANCHOR_BY_KIND
    blocks = {m.group(1): m.group(2).strip() for m in _BLOCK_RE.finditer(text)}
    required_clauses = ("URI",) if proactive else ("URT", "URI", "URN_IN", "URN_OUT")
    for required in required_clauses:
        if required not in blocks:
            raise ValueError(f"missing required DSL clause: {required}(...)")
    return kind, default_status, proactive, blocks


def _parse_dsl_urt_range(urt_kv: dict[str, str]) -> tuple[int | None, int | None]:
    """Parse optional `range=start/end` URT clause into microsecond bounds."""
    if "range" not in urt_kv or urt_kv["range"].lower() == "none":
        return None, None
    if "/" not in urt_kv["range"]:
        raise ValueError("URT range must be start/end")
    s_raw, e_raw = urt_kv["range"].split("/", 1)
    start_us = parse_utc_us(s_raw)
    end_us = parse_utc_us(e_raw)
    if start_us > end_us:
        raise ValueError("URT interval requires start <= end")
    return start_us, end_us


def _parse_dsl_urt_block(blocks: dict[str, str], *, kind: str, proactive: bool) -> UrtTime:
    """Resolve `UrtTime` from optional `URT(...)` clause or proactive kind default."""
    if "URT" not in blocks:
        return UrtTime(
            at_us=_now_us(),
            anchor=_DEFAULT_ANCHOR_BY_KIND[kind],
        )
    urt_kv = _parse_kv_pairs(blocks["URT"])
    at_token = urt_kv.get("at")
    if at_token is None:
        if not proactive:
            raise ValueError("URT(...) requires at=<RFC3339>")
        at_us = _now_us()
        anchor = urt_kv.get("anchor") or _DEFAULT_ANCHOR_BY_KIND[kind]
    elif proactive and at_token.strip().lower() in _PROACTIVE_AT_TOKENS:
        at_us = _now_us()
        anchor = urt_kv.get("anchor") or at_token.strip().lower()
    else:
        at_us = parse_utc_us(at_token)
        anchor = urt_kv.get("anchor")
    start_us, end_us = _parse_dsl_urt_range(urt_kv)
    step_seconds = parse_duration_seconds(urt_kv.get("step", "PT0S"))
    tzid = urt_kv.get("tz", "UTC")
    return UrtTime(at_us=at_us, start_us=start_us, end_us=end_us, step_seconds=step_seconds, anchor=anchor, tzid=tzid)


def _parse_optional_dsl_kv(blocks: dict[str, str], name: str) -> dict[str, str]:
    """Parse an optional key=value clause block when present."""
    return _parse_kv_pairs(blocks[name]) if name in blocks else {}


def _parse_dsl_contract_metadata(kind: str, blocks: dict[str, str]) -> dict[str, Any] | None:
    """Validate and normalize `CONTRACT(...)` metadata according to record kind."""
    contract_block = blocks.get("CONTRACT")
    if kind == "contract":
        if contract_block is None:
            raise ValueError("CONTRACT records require a CONTRACT(...) block")
        return normalize_contract_metadata(_parse_kv_pairs(contract_block))
    if contract_block is not None:
        raise ValueError("CONTRACT(...) is only valid on CONTRACT records")
    return None


def _build_dsl_custody(
    custody_kv: dict[str, str],
    *,
    eff_actor: str,
    eff_owner: str | None,
    commissioned_by: str | None,
    recipients: tuple[str, ...],
) -> Custody:
    """Build `Custody` from `CUSTODY(...)` pairs and caller defaults."""
    raw_recipients = custody_kv.get("recipients")
    recipient_items = raw_recipients.split("|") if raw_recipients else recipients
    parsed_recipients = tuple(r.strip() for r in recipient_items if r.strip())
    parsed_delegation = tuple(d.strip() for d in custody_kv.get("delegation", "").split(">") if d.strip())
    eff_commissioned = custody_kv.get("commissioned_by") or commissioned_by or eff_owner or eff_actor
    return Custody(
        commissioned_by=eff_commissioned,
        delegation_chain=parsed_delegation,
        executed_by=custody_kv.get("executed_by", eff_actor),
        recipients=parsed_recipients,
    )


def _derive_dsl_event_id(
    meta_kv: dict[str, str],
    *,
    kind: str,
    eff_source: str,
    urt: UrtTime,
    op_uri: OperationUri,
    inputs: tuple[DataRef, ...],
    outputs: tuple[DataRef, ...],
    status: str,
    stage_kv: dict[str, str],
) -> str:
    """Return explicit `META(id=...)` or deterministic content-addressed SHA-256 event ID."""
    explicit_id = meta_kv.get("id")
    if explicit_id:
        return explicit_id
    canonical_basis = json.dumps(
        {
            "kind": kind,
            "source": eff_source,
            "urt": urt.to_dict(),
            "uri": op_uri.raw,
            "in": [r.urn for r in inputs],
            "out": [r.urn for r in outputs],
            "status": status,
            "stage": stage_kv.get("stage"),
            "log_urn": stage_kv.get("log_urn"),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"evt-{hashlib.sha256(canonical_basis).hexdigest()[:16]}"


def _resolve_dsl_repository(meta_kv: dict[str, str], op_uri: OperationUri) -> str | None:
    """Resolve optional repository slug from `META(repo=...)` or operation URI parameters."""
    return meta_kv.get("repo") or op_uri.params.get("repo") or op_uri.params.get("repository")


def _resolve_dsl_summary(meta_kv: dict[str, str], contract_metadata: dict[str, Any] | None) -> str:
    """Resolve record summary, defaulting `CONTRACT` statements to `CONTRACT <id>`."""
    summary = meta_kv.get("summary")
    if summary:
        return summary
    if contract_metadata is not None:
        return f"CONTRACT {contract_metadata['id']}"
    return ""


def _build_dsl_metadata(meta_kv: dict[str, str], contract_metadata: dict[str, Any] | None) -> dict[str, Any]:
    """Build extension metadata excluding reserved scalar keys and attaching contract data."""
    metadata: dict[str, Any] = {k: v for k, v in meta_kv.items() if k not in _DSL_RESERVED_META_KEYS}
    if contract_metadata is not None:
        metadata["contract"] = contract_metadata
    return metadata


def parse_dsl_line(
    line: str,
    *,
    source: str = "dsl",
    actor: str = "user",
    owner_principal: str | None = None,
    commissioned_by: str | None = None,
    recipients: tuple[str, ...] = (),
) -> UrtEventRecord:
    """Parse one `LOG`, `PLAN`, `TEMPLATE`/`FLOW`, `TRIGGER`, `SENSOR`, or `CONTRACT` DSL line."""
    kind, default_status, proactive, blocks = _parse_dsl_header_and_blocks(line)
    urt = _parse_dsl_urt_block(blocks, kind=kind, proactive=proactive)
    op_uri = OperationUri.parse(blocks["URI"])
    meta_kv = _parse_optional_dsl_kv(blocks, "META")
    stage_kv = _parse_optional_dsl_kv(blocks, "STAGE")
    custody_kv = _parse_optional_dsl_kv(blocks, "CUSTODY")

    sensitivity = meta_kv.get("sensitivity", "internal")
    repository = _resolve_dsl_repository(meta_kv, op_uri)
    status = blocks.get("STATUS", default_status).strip().lower()
    planned = kind in {"intent", "template"}
    contract_metadata = _parse_dsl_contract_metadata(kind, blocks)

    inputs = _parse_urn_list(blocks.get("URN_IN", "none"), planned=planned, sensitivity=sensitivity)
    outputs = _parse_urn_list(blocks.get("URN_OUT", "none"), planned=planned, sensitivity=sensitivity)

    eff_actor = meta_kv.get("actor", actor)
    eff_owner = meta_kv.get("owner", owner_principal)
    eff_source = meta_kv.get("source", source)
    custody = _build_dsl_custody(
        custody_kv,
        eff_actor=eff_actor,
        eff_owner=eff_owner,
        commissioned_by=commissioned_by,
        recipients=recipients,
    )
    event_id = _derive_dsl_event_id(
        meta_kv,
        kind=kind,
        eff_source=eff_source,
        urt=urt,
        op_uri=op_uri,
        inputs=inputs,
        outputs=outputs,
        status=status,
        stage_kv=stage_kv,
    )

    return UrtEventRecord(
        event_id=event_id,
        kind=kind,
        source=eff_source,
        urt=urt,
        uri=op_uri,
        inputs=inputs,
        outputs=outputs,
        status=status,
        repository=repository,
        actor=eff_actor,
        sensitivity=sensitivity,
        owner_principal=eff_owner,
        causation_id=meta_kv.get("cause"),
        summary=_resolve_dsl_summary(meta_kv, contract_metadata),
        metadata=_build_dsl_metadata(meta_kv, contract_metadata),
        run_id=stage_kv.get("run_id"),
        parent_run_id=stage_kv.get("parent_run_id"),
        call_path=stage_kv.get("call_path"),
        stage=stage_kv.get("stage"),
        log_type=stage_kv.get("log_type", "contract" if kind == "contract" else "lifecycle"),
        log_urn=stage_kv.get("log_urn"),
        custody=custody,
    )
