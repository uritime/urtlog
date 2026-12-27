"""Cryptographic TellMesh & Subactor approval receipt signing, verification, anti-replay, and revocation."""
from __future__ import annotations

import base64
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import fnmatch
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import threading
from typing import Any, Callable, Mapping, Sequence

from .dsl import DataRef, OperationUri, UrtEventRecord, UrtTime, format_utc_us, parse_utc_us
from .store import UrtLogStore

APPROVAL_RECEIPT_SCHEMA = "tellmesh.grant-receipt/v1"
APPROVAL_RECEIPT_TOKEN_PREFIX = "tmrcpt1."
VALID_RECEIPT_ALGS = frozenset({"hmac-sha256"})
VALID_RISK_CLASSES = frozenset({"read_only", "reversible", "boundary", "governance"})
SINGLE_USE_RISK_CLASSES = frozenset({"boundary", "governance"})
SUBACTOR_APPLY_GRANT_ALG = "HS256"
SUBACTOR_APPLY_GRANT_TYP = "apply-grant"
SUBACTOR_CLAIM_KEYS = (
    "run_id",
    "actor",
    "intent_pack",
    "plan_hash",
    "artifact_sha256",
    "target",
    "expires_at",
    "risk_class",
    "jti",
    "iat",
)
MAX_ISSUED_SKEW_US = 60_000_000
SUBACTOR_CLOCK_SKEW_US = 60_000_000
_MUTATING_CHECK_EFFECTS = frozenset({"write", "exec", "actuate", "deploy", "merge"})
_SECRET_FIELD_NAMES = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "password",
        "passwd",
        "secret",
        "secret_value",
        "api_key",
        "private_key",
        "credential_value",
    }
)


def _now_us() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1_000_000)


def _secret_bytes(secret: bytes | str) -> bytes:
    if isinstance(secret, bytes):
        raw = secret
    elif isinstance(secret, str):
        raw = secret.encode("utf-8")
    else:
        raise TypeError("issuer secret must be bytes or str")
    if not raw:
        raise ValueError("issuer secret must not be empty")
    return raw


def _normalize_issuer_secrets(secret: bytes | str | Sequence[bytes | str]) -> tuple[bytes, ...]:
    if isinstance(secret, (bytes, str)):
        return (_secret_bytes(secret),)
    if isinstance(secret, Sequence):
        items = tuple(_secret_bytes(s) for s in secret)
        if not items:
            raise ValueError("issuer secret sequence must not be empty")
        return items
    raise TypeError("issuer secret must be bytes, str, or a sequence of secrets")


def _b64url_decode(part: str) -> bytes:
    padded = part + ("=" * ((4 - len(part) % 4) % 4))
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _safe_urn_segment(value: str) -> str:
    cleaned = "".join(ch if (ch.isalnum() or ch in "-._") else "-" for ch in value.strip())
    return cleaned.strip("-") or "unknown"


def assert_secret_free(value: Any, path: str = "payload") -> None:
    """Reject secret-bearing keys or `secret_value_visible` flags in approval payloads."""
    if isinstance(value, Mapping):
        if "secret_value_visible" in value and value["secret_value_visible"] is not False:
            raise ValueError(f"approval_secret_exposed:{path}.secret_value_visible")
        for key, item in value.items():
            key_str = str(key)
            if key_str.lower() in _SECRET_FIELD_NAMES:
                raise ValueError(f"approval_secret_exposed:{path}.{key_str}")
            assert_secret_free(item, f"{path}.{key_str}")
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            assert_secret_free(item, f"{path}[{idx}]")


def hash_command_payload(payload: Mapping[str, Any]) -> str:
    """Assert `payload` contains no secret material and return its canonical SHA-256 hex digest."""
    if not isinstance(payload, Mapping):
        raise ValueError("payload must be a mapping")
    assert_secret_free(payload)
    canonical = json.dumps(dict(payload), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class ApprovalReceipt:
    """Signed `tellmesh.grant-receipt/v1` (or adapted Subactor HS256) approval grant."""

    receipt_id: str
    issuer: str
    principal: str
    uri_pattern: str
    effects: tuple[str, ...]
    issued_at: str
    expires_at: str
    tenant: str = "default"
    subject_kind: str | None = None
    grant_id: str | None = None
    schema: str = APPROVAL_RECEIPT_SCHEMA
    signature_alg: str = "hmac-sha256"
    signature: str = ""
    approved_by: str | None = None
    risk_class: str = "reversible"
    jti: str | None = None
    single_use: bool | None = None
    plan_hash: str | None = None
    command_payload_sha256: str | None = None
    max_mutations: int | None = None
    max_cost_amount: float | None = None
    max_cost_currency: str | None = None
    contract_id: str | None = None
    contract_digest: str | None = None
    scope_uri: str | None = None
    max_calls: int | None = None
    _signed_fields: Mapping[str, Any] | None = field(default=None, repr=False, compare=False, hash=False)

    def __post_init__(self) -> None:
        if self.schema != APPROVAL_RECEIPT_SCHEMA:
            raise ValueError(f"unsupported receipt schema: {self.schema!r}")
        for field_name in ("receipt_id", "issuer", "principal", "uri_pattern", "tenant"):
            val = getattr(self, field_name)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"{field_name} must be a non-empty string")
        if self.signature_alg not in VALID_RECEIPT_ALGS:
            raise ValueError(f"unsupported signature_alg: {self.signature_alg!r}")
        if self.risk_class not in VALID_RISK_CLASSES:
            raise ValueError(f"invalid risk_class: {self.risk_class!r}")
        if self.max_mutations is not None and (isinstance(self.max_mutations, bool) or self.max_mutations < 1):
            raise ValueError("max_mutations must be >= 1")
        if self.max_calls is not None and (isinstance(self.max_calls, bool) or self.max_calls < 1):
            raise ValueError("max_calls must be >= 1")
        if self.contract_digest is not None and not re.fullmatch(r"(?:sha256:)?[0-9a-fA-F]{64}", self.contract_digest.strip()):
            raise ValueError("invalid contract_digest")
        if self.max_cost_amount is not None and (isinstance(self.max_cost_amount, bool) or self.max_cost_amount < 0):
            raise ValueError("max_cost_amount must be >= 0")
        norm_effects = tuple(sorted({str(e).strip() for e in self.effects if str(e).strip()}))
        if not norm_effects:
            raise ValueError("effects must include at least one effect")
        object.__setattr__(self, "effects", norm_effects)
        issued_us = parse_utc_us(self.issued_at)
        expires_us = parse_utc_us(self.expires_at)
        if expires_us <= issued_us:
            raise ValueError("expires_at must be strictly after issued_at")

    @property
    def effective_single_use(self) -> bool:
        if self.single_use is not None:
            return bool(self.single_use)
        return self.risk_class in SINGLE_USE_RISK_CLASSES

    @property
    def effective_jti(self) -> str:
        return (self.jti or self.receipt_id).strip()

    def to_dict(self, *, include_signature: bool = True) -> dict[str, Any]:
        """Serialize the receipt to a canonical JSON-compatible dictionary."""
        if self._signed_fields is not None:
            data = dict(self._signed_fields)
            data["signature_alg"] = self.signature_alg
            if include_signature:
                data["signature"] = self.signature
            return data
        data: dict[str, Any] = {
            "schema": self.schema,
            "receipt_id": self.receipt_id,
            "issuer": self.issuer,
            "principal": self.principal,
            "uri_pattern": self.uri_pattern,
            "effects": list(self.effects),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "tenant": self.tenant,
            "subject_kind": self.subject_kind,
            "grant_id": self.grant_id,
            "signature_alg": self.signature_alg,
        }
        optional_fields: tuple[tuple[str, Any], ...] = (
            ("approved_by", self.approved_by),
            ("risk_class", self.risk_class if self.risk_class != "reversible" else None),
            ("jti", self.jti),
            ("single_use", self.single_use),
            ("plan_hash", self.plan_hash),
            ("command_payload_sha256", self.command_payload_sha256),
            ("max_mutations", self.max_mutations),
            ("max_cost_amount", self.max_cost_amount),
            ("max_cost_currency", self.max_cost_currency),
            ("contract_id", self.contract_id),
            ("contract_digest", self.contract_digest),
            ("scope_uri", self.scope_uri),
            ("max_calls", self.max_calls),
        )
        for key, val in optional_fields:
            if val is not None:
                data[key] = val
        if include_signature:
            data["signature"] = self.signature
        return data

    def encode_token(self) -> str:
        """Encode the signed receipt as a compact `tmrcpt1.<base64url>` token."""
        raw = json.dumps(self.to_dict(include_signature=True), sort_keys=True, separators=(",", ":")).encode("utf-8")
        encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        return f"{APPROVAL_RECEIPT_TOKEN_PREFIX}{encoded}"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ApprovalReceipt":
        """Build an `ApprovalReceipt` from a dictionary payload."""
        if not isinstance(data, Mapping):
            raise ValueError("receipt payload must be a mapping")
        raw_effects = data.get("effects")
        if not isinstance(raw_effects, (list, tuple)):
            raise ValueError("effects must be a list or tuple")
        opt_str = lambda key: (str(data[key]).strip() or None) if data.get(key) is not None else None
        raw_single = data.get("single_use")
        unsigned_map = {str(k): v for k, v in data.items() if str(k) != "signature"}
        assert_secret_free(unsigned_map, "receipt")
        return cls(
            schema=str(data.get("schema") or APPROVAL_RECEIPT_SCHEMA),
            receipt_id=str(data.get("receipt_id") or "").strip(),
            issuer=str(data.get("issuer") or "").strip(),
            principal=str(data.get("principal") or "").strip(),
            uri_pattern=str(data.get("uri_pattern") or "").strip(),
            effects=tuple(str(item) for item in raw_effects),
            issued_at=str(data.get("issued_at") or "").strip(),
            expires_at=str(data.get("expires_at") or "").strip(),
            tenant=str(data.get("tenant") or "default").strip() or "default",
            subject_kind=opt_str("subject_kind"),
            grant_id=opt_str("grant_id"),
            signature_alg=str(data.get("signature_alg") or "hmac-sha256").strip(),
            signature=str(data.get("signature") or "").strip(),
            approved_by=opt_str("approved_by"),
            risk_class=str(data.get("risk_class") or "reversible").strip(),
            jti=opt_str("jti"),
            single_use=bool(raw_single) if raw_single is not None else None,
            plan_hash=opt_str("plan_hash"),
            command_payload_sha256=opt_str("command_payload_sha256"),
            max_mutations=int(data["max_mutations"]) if data.get("max_mutations") is not None else None,
            max_cost_amount=float(data["max_cost_amount"]) if data.get("max_cost_amount") is not None else None,
            max_cost_currency=opt_str("max_cost_currency"),
            contract_id=opt_str("contract_id"),
            contract_digest=opt_str("contract_digest"),
            scope_uri=opt_str("scope_uri"),
            max_calls=int(data["max_calls"]) if data.get("max_calls") is not None else None,
            _signed_fields=unsigned_map,
        )

    @classmethod
    def parse(cls, raw: "ApprovalReceipt | Mapping[str, Any] | str") -> "ApprovalReceipt":
        """Decode an `ApprovalReceipt` from a `tmrcpt1.` token, JSON object string, or mapping."""
        if isinstance(raw, cls):
            return raw
        if isinstance(raw, Mapping):
            return cls.from_dict(raw)
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError("approval receipt is empty")
        text = raw.strip()
        if text.startswith(APPROVAL_RECEIPT_TOKEN_PREFIX):
            b64 = text[len(APPROVAL_RECEIPT_TOKEN_PREFIX):]
            try:
                decoded = _b64url_decode(b64).decode("utf-8")
                obj = json.loads(decoded)
            except Exception as exc:
                raise ValueError(f"invalid receipt token encoding: {exc}") from exc
            return cls.from_dict(obj)
        if text.startswith("{"):
            try:
                obj = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid receipt JSON: {exc}") from exc
            return cls.from_dict(obj)
        raise ValueError("unrecognized approval receipt format")


@dataclass(frozen=True)
class ReceiptVerificationResult:
    """Structured outcome of `ApprovalReceiptRegistry.verify_for_request`."""

    valid: bool
    reason_code: str
    reason: str
    receipt: ApprovalReceipt | None = None


class JtiReplayStore:
    """Single-use `jti` anti-replay store (in-memory or atomic JSON file backed)."""

    def __init__(self, path: Path | str | None = None) -> None:
        self._lock = threading.RLock()
        self.path = Path(path) if path is not None else None
        self._entries: dict[str, int] = {}
        if self.path is not None:
            self._entries = self._load_file()

    def _load_file(self) -> dict[str, int]:
        if self.path is None or not self.path.exists():
            return {}
        data = json.loads(self.path.read_text(encoding="utf-8"))
        entries = data.get("entries") if isinstance(data, Mapping) else {}
        if not isinstance(entries, Mapping):
            return {}
        return {str(k): int(v) for k, v in entries.items() if isinstance(v, (int, float))}

    def _save_file(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f"{self.path.name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            payload = json.dumps({"schema": "apply-grant-jti-replay-1", "entries": self._entries}, sort_keys=True) + "\n"
            os.write(fd, payload.encode("utf-8"))
        finally:
            os.close(fd)
        os.replace(tmp, self.path)

    def _purge_expired(self, cur_us: int) -> None:
        if self.path is not None:
            self._entries = self._load_file()
        stale = [key for key, until_us in self._entries.items() if until_us <= cur_us]
        for key in stale:
            del self._entries[key]

    def has(self, jti: str, *, now_us: int | None = None) -> bool:
        key = str(jti or "").strip()
        if not key:
            return False
        cur_us = _now_us() if now_us is None else int(now_us)
        with self._lock:
            self._purge_expired(cur_us)
            return key in self._entries

    def consume(self, jti: str, expires_at_us: int, *, now_us: int | None = None) -> tuple[bool, str]:
        """Atomically record `jti` as consumed; return `(False, 'approval_receipt_replay')` on reuse."""
        key = str(jti or "").strip()
        if not key:
            return False, "approval_receipt_malformed"
        cur_us = _now_us() if now_us is None else int(now_us)
        with self._lock:
            self._purge_expired(cur_us)
            if key in self._entries:
                return False, "approval_receipt_replay"
            self._entries[key] = max(cur_us, int(expires_at_us)) + SUBACTOR_CLOCK_SKEW_US
            self._save_file()
            return True, "allowed"


def is_subactor_apply_grant_token(raw: str) -> bool:
    """Return True if `raw` looks like a compact Subactor `HS256` `apply-grant` JWT-like token."""
    text = str(raw or "").strip()
    parts = text.split(".")
    if len(parts) != 3 or not all(parts):
        return False
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    except Exception:
        return False
    return (
        isinstance(header, Mapping)
        and header.get("alg") == SUBACTOR_APPLY_GRANT_ALG
        and header.get("typ") == SUBACTOR_APPLY_GRANT_TYP
    )


def verify_subactor_apply_grant(
    token: str,
    secrets: bytes | str | Sequence[bytes | str],
    *,
    issuer: str = "subactor-control",
    default_effects: tuple[str, ...] = ("write", "exec", "actuate", "deploy"),
    now_us: int | None = None,
) -> tuple[bool, str, str, ApprovalReceipt | None]:
    """Verify a Subactor `HS256` `apply-grant` token and project it to `ApprovalReceipt`."""
    try:
        secret_candidates = _normalize_issuer_secrets(secrets)
    except (TypeError, ValueError):
        return False, "approval_receipt_unknown_issuer", f"no secret configured for issuer {issuer!r}", None
    parts = str(token or "").strip().split(".")
    if len(parts) != 3 or not all(parts):
        return False, "approval_receipt_malformed", "invalid HS256 grant token structure", None
    header_part, payload_part, sig_part = parts
    try:
        header = json.loads(_b64url_decode(header_part).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_part).decode("utf-8"))
        sig_bytes = _b64url_decode(sig_part)
    except Exception as exc:
        return False, "approval_receipt_malformed", f"invalid HS256 token encoding: {exc}", None
    if (
        not isinstance(header, Mapping)
        or header.get("alg") != SUBACTOR_APPLY_GRANT_ALG
        or header.get("typ") != SUBACTOR_APPLY_GRANT_TYP
        or not isinstance(payload, Mapping)
    ):
        return False, "approval_receipt_malformed", "invalid HS256 apply-grant header or payload", None

    signing_input = f"{header_part}.{payload_part}".encode("utf-8")
    if not any(hmac.compare_digest(hmac.new(sec, signing_input, hashlib.sha256).digest(), sig_bytes) for sec in secret_candidates):
        return False, "approval_receipt_invalid_signature", "HS256 apply-grant signature mismatch", None

    for key in SUBACTOR_CLAIM_KEYS:
        if not str(payload.get(key) or "").strip():
            return False, "approval_receipt_malformed", f"missing required claim {key!r}", None

    cur_us = _now_us() if now_us is None else int(now_us)
    try:
        issued_us = parse_utc_us(str(payload["iat"]).strip())
        expires_us = parse_utc_us(str(payload["expires_at"]).strip())
    except (ValueError, TypeError) as exc:
        return False, "approval_receipt_malformed", f"invalid apply-grant timestamp: {exc}", None
    if cur_us > expires_us + SUBACTOR_CLOCK_SKEW_US:
        return False, "approval_receipt_expired", f"apply-grant {payload['jti']!r} expired", None

    risk_class = str(payload["risk_class"]).strip()
    if risk_class not in VALID_RISK_CLASSES:
        return False, "approval_receipt_malformed", f"invalid risk_class {risk_class!r}", None

    try:
        receipt = ApprovalReceipt(
            receipt_id=str(payload["jti"]).strip(),
            issuer=issuer,
            approved_by=issuer,
            principal=str(payload["actor"]).strip(),
            uri_pattern=str(payload["target"]).strip(),
            effects=default_effects,
            issued_at=format_utc_us(issued_us),
            expires_at=format_utc_us(expires_us),
            risk_class=risk_class,
            jti=str(payload["jti"]).strip(),
            single_use=True,
            plan_hash=str(payload["plan_hash"]).strip(),
            signature_alg="hmac-sha256",
            signature="subactor-hs256",
        )
    except ValueError as exc:
        return False, "approval_receipt_malformed", str(exc), None
    return True, "allowed", "subactor HS256 grant verified", receipt


def canonical_receipt_payload(receipt: ApprovalReceipt | Mapping[str, Any]) -> bytes:
    """Compute canonical UTF-8 JSON signing bytes excluding `signature`."""
    obj = receipt if isinstance(receipt, ApprovalReceipt) else ApprovalReceipt.from_dict(receipt)
    return json.dumps(
        obj.to_dict(include_signature=False), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sign_approval_receipt(receipt: ApprovalReceipt | Mapping[str, Any], secret: bytes | str) -> ApprovalReceipt:
    """Return a copy of `receipt` signed with `hmac-sha256` using `secret`."""
    obj = receipt if isinstance(receipt, ApprovalReceipt) else ApprovalReceipt.from_dict(receipt)
    sig = hmac.new(_secret_bytes(secret), canonical_receipt_payload(obj), hashlib.sha256).hexdigest()
    return replace(obj, signature_alg="hmac-sha256", signature=sig)


def verify_receipt_signature(
    receipt: ApprovalReceipt,
    trusted_issuers: Mapping[str, bytes | str | Sequence[bytes | str]],
) -> tuple[bool, str, str]:
    """Verify `receipt` HMAC signature against `trusted_issuers` (supporting rotated key tuples)."""
    if receipt.schema != APPROVAL_RECEIPT_SCHEMA:
        return False, "approval_receipt_malformed", f"unexpected schema {receipt.schema!r}"
    if receipt.signature_alg not in VALID_RECEIPT_ALGS:
        return False, "approval_receipt_malformed", f"unsupported signature_alg {receipt.signature_alg!r}"
    if receipt.issuer not in trusted_issuers:
        return False, "approval_receipt_unknown_issuer", f"untrusted receipt issuer {receipt.issuer!r}"
    if not receipt.signature:
        return False, "approval_receipt_invalid_signature", "missing receipt signature"
    payload = canonical_receipt_payload(receipt)
    candidates = _normalize_issuer_secrets(trusted_issuers[receipt.issuer])
    sig_lower = receipt.signature.lower()
    if any(hmac.compare_digest(hmac.new(sec, payload, hashlib.sha256).hexdigest(), sig_lower) for sec in candidates):
        return True, "allowed", "signature verified"
    return False, "approval_receipt_invalid_signature", "receipt HMAC signature mismatch"


def _is_missing_raw_receipt(raw_receipt: Any) -> bool:
    return raw_receipt is None or (isinstance(raw_receipt, str) and not raw_receipt.strip())


def _normalize_contract_digest(digest: str | None) -> str | None:
    if digest is None:
        return None
    return "sha256:" + digest.strip().lower().removeprefix("sha256:")


def _optional_field_mismatch(actual: str | None, expected: str | None, *, lower: bool = False) -> bool:
    if not actual or not expected:
        return False
    return (actual.lower() != expected.lower()) if lower else (actual != expected)


def _verify_receipt_time_window(
    receipt: ApprovalReceipt,
    *,
    cur_us: int,
    exp_us: int,
    is_subactor: bool,
) -> ReceiptVerificationResult | None:
    if is_subactor:
        if cur_us > exp_us + SUBACTOR_CLOCK_SKEW_US:
            return ReceiptVerificationResult(
                False, "approval_receipt_expired", f"receipt {receipt.receipt_id!r} expired at {receipt.expires_at}", receipt
            )
        return None
    if exp_us <= cur_us:
        return ReceiptVerificationResult(
            False, "approval_receipt_expired", f"receipt {receipt.receipt_id!r} expired at {receipt.expires_at}", receipt
        )
    if parse_utc_us(receipt.issued_at) > cur_us + MAX_ISSUED_SKEW_US:
        return ReceiptVerificationResult(
            False, "approval_receipt_not_yet_valid", f"receipt {receipt.receipt_id!r} issued_at is in the future", receipt
        )
    return None


def _verify_receipt_not_self_approved(
    receipt: ApprovalReceipt,
    principal: str,
) -> ReceiptVerificationResult | None:
    self_approved = bool(receipt.approved_by and receipt.approved_by == principal)
    single_use_self_issued = (
        receipt.risk_class in SINGLE_USE_RISK_CLASSES and receipt.issuer == principal
    )
    if self_approved or single_use_self_issued:
        return ReceiptVerificationResult(
            False,
            "approval_self_approval_denied",
            f"principal {principal!r} cannot self-approve receipt {receipt.receipt_id!r}",
            receipt,
        )
    return None


def _verify_receipt_core_bindings(
    receipt: ApprovalReceipt,
    *,
    principal: str,
    uri: str,
    effect: str,
    tenant: str,
    subject_kind: str | None,
) -> ReceiptVerificationResult | None:
    effect_ok = (
        bool(set(receipt.effects) & _MUTATING_CHECK_EFFECTS)
        if effect == "mutating"
        else (effect in receipt.effects)
    )
    checks = (
        (
            receipt.principal != principal,
            "approval_receipt_principal_mismatch",
            f"receipt principal {receipt.principal!r} != {principal!r}",
        ),
        (
            not fnmatch.fnmatchcase(uri, receipt.uri_pattern),
            "approval_receipt_scope_mismatch",
            f"uri {uri!r} outside pattern {receipt.uri_pattern!r}",
        ),
        (
            not effect_ok,
            "approval_receipt_effect_mismatch",
            f"effect {effect!r} not in receipt effects",
        ),
        (
            _optional_field_mismatch(receipt.tenant, tenant),
            "approval_receipt_tenant_mismatch",
            f"receipt tenant {receipt.tenant!r} != {tenant!r}",
        ),
        (
            _optional_field_mismatch(receipt.subject_kind, subject_kind),
            "approval_receipt_subject_kind_mismatch",
            f"receipt subject_kind {receipt.subject_kind!r} != {subject_kind!r}",
        ),
    )
    for failed, err_code, err_reason in checks:
        if failed:
            return ReceiptVerificationResult(False, err_code, err_reason, receipt)
    return None


def _verify_receipt_contract_bindings(
    receipt: ApprovalReceipt,
    *,
    grant_id: str | None,
    plan_hash: str | None,
    contract_id: str | None,
    contract_digest: str | None,
    scope_uri: str | None,
) -> ReceiptVerificationResult | None:
    norm_req_digest = _normalize_contract_digest(contract_digest)
    norm_rcpt_digest = _normalize_contract_digest(receipt.contract_digest)
    checks = (
        (
            _optional_field_mismatch(receipt.grant_id, grant_id),
            "approval_receipt_grant_mismatch",
            f"receipt grant_id {receipt.grant_id!r} != {grant_id!r}",
        ),
        (
            _optional_field_mismatch(receipt.plan_hash, plan_hash, lower=True),
            "approval_receipt_plan_hash_mismatch",
            "plan_hash mismatch",
        ),
        (
            contract_id is not None and (receipt.contract_id or "") != contract_id,
            "approval_receipt_contract_mismatch",
            f"receipt contract_id {receipt.contract_id!r} != {contract_id!r}",
        ),
        (
            norm_req_digest is not None and norm_rcpt_digest != norm_req_digest,
            "approval_receipt_contract_digest_mismatch",
            "contract_digest mismatch",
        ),
        (
            bool(scope_uri is not None and receipt.scope_uri and receipt.scope_uri != scope_uri),
            "approval_receipt_scope_uri_mismatch",
            f"receipt scope_uri {receipt.scope_uri!r} != {scope_uri!r}",
        ),
    )
    for failed, err_code, err_reason in checks:
        if failed:
            return ReceiptVerificationResult(False, err_code, err_reason, receipt)
    return None


def _verify_receipt_payload_hash(
    receipt: ApprovalReceipt,
    payload: Mapping[str, Any] | None,
) -> ReceiptVerificationResult | None:
    if not (receipt.command_payload_sha256 and payload is not None):
        return None
    try:
        computed_hash = hash_command_payload(payload)
    except ValueError as exc:
        return ReceiptVerificationResult(False, "approval_receipt_secret_exposed", str(exc), receipt)
    if computed_hash.lower() != receipt.command_payload_sha256.lower():
        return ReceiptVerificationResult(
            False, "approval_receipt_payload_mismatch", "command_payload_sha256 mismatch", receipt
        )
    return None


class ApprovalReceiptRegistry:
    """Stateful verifier, key-rotation, anti-replay (`jti`), and revocation registry."""

    def __init__(
        self,
        trusted_issuers: Mapping[str, bytes | str | Sequence[bytes | str]] | None = None,
        *,
        store: UrtLogStore | None = None,
        replay_store: JtiReplayStore | None = None,
        persistence_path: Path | str | None = None,
        subactor_secrets: bytes | str | Sequence[bytes | str] | None = None,
        subactor_issuer: str = "subactor-control",
        clock: Callable[[], int] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._issuers: dict[str, tuple[bytes, ...]] = {
            str(issuer).strip(): _normalize_issuer_secrets(secret)
            for issuer, secret in (trusted_issuers or {}).items()
            if str(issuer).strip()
        }
        self._subactor_issuer = str(subactor_issuer or "subactor-control").strip() or "subactor-control"
        if subactor_secrets is not None:
            self._issuers[self._subactor_issuer] = _normalize_issuer_secrets(subactor_secrets)
        self._receipts: dict[str, ApprovalReceipt] = {}
        self._revocations: dict[str, dict[str, Any]] = {}
        self.store = store
        self.replay_store = replay_store or JtiReplayStore()
        self.persistence_path = Path(persistence_path) if persistence_path is not None else None
        self._clock = clock or _now_us
        if self.persistence_path is not None:
            self._load_state()

    @classmethod
    def from_env(
        cls,
        *,
        store: UrtLogStore | None = None,
        replay_store: JtiReplayStore | None = None,
        persistence_path: Path | str | None = None,
        clock: Callable[[], int] | None = None,
    ) -> "ApprovalReceiptRegistry | None":
        """Build a registry from `TELLMESH_GRANT_HMAC_SECRET*` and `APPLY_GRANT_HMAC_SECRET*` env vars."""
        tm_keys = [
            val
            for name in ("TELLMESH_GRANT_HMAC_SECRET", "TELLMESH_GRANT_HMAC_SECRET_NEXT")
            if (val := os.environ.get(name, "").strip())
        ]
        sub_keys = [
            val
            for name in ("APPLY_GRANT_HMAC_SECRET", "APPLY_GRANT_HMAC_SECRET_NEXT")
            if (val := os.environ.get(name, "").strip())
        ]
        if not tm_keys and not sub_keys:
            return None
        issuers: dict[str, tuple[str, ...]] = {}
        if tm_keys:
            tm_tuple = tuple(tm_keys)
            issuers["tellmesh-permissions"] = tm_tuple
            issuers["tellmesh.com"] = tm_tuple
        state_root: Path | None = None
        if store is not None and getattr(store, "state_dir", None) is not None:
            state_root = Path(store.state_dir)
        elif not os.environ.get("PYTEST_CURRENT_TEST") and (env_dir := os.environ.get("URTLOG_STATE_DIR", "").strip()):
            state_root = Path(env_dir)
        eff_persist = (
            Path(persistence_path)
            if persistence_path is not None
            else (state_root / "approval_receipts_state.json" if state_root is not None else None)
        )
        eff_replay = (
            replay_store
            if replay_store is not None
            else (JtiReplayStore(state_root / "approval_jti_replay.json") if state_root is not None else None)
        )
        return cls(
            issuers,
            store=store,
            replay_store=eff_replay,
            persistence_path=eff_persist,
            subactor_secrets=tuple(sub_keys) if sub_keys else None,
            clock=clock,
        )

    def _load_state(self) -> None:
        if self.persistence_path is None or not self.persistence_path.is_file():
            return
        try:
            data = json.loads(self.persistence_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(data, Mapping):
            return
        cur_us = self._clock()
        raw_rev = data.get("revocations")
        if isinstance(raw_rev, Mapping):
            for rid, rec in raw_rev.items():
                if isinstance(rec, Mapping) and str(rid).strip():
                    self._revocations[str(rid).strip()] = dict(rec)
        raw_rcpts = data.get("receipts")
        if isinstance(raw_rcpts, list):
            for entry in raw_rcpts:
                try:
                    rcpt = ApprovalReceipt.parse(entry)
                except ValueError:
                    continue
                if rcpt.receipt_id in self._revocations:
                    continue
                if parse_utc_us(rcpt.expires_at) <= cur_us:
                    continue
                sig_ok, _, _ = verify_receipt_signature(rcpt, self._issuers)
                if sig_ok:
                    self._receipts[rcpt.receipt_id] = rcpt

    def _save_state(self) -> None:
        if self.persistence_path is None:
            return
        cur_us = self._clock()
        active_receipts = [
            rcpt.to_dict(include_signature=True)
            for rid, rcpt in sorted(self._receipts.items())
            if rid not in self._revocations and parse_utc_us(rcpt.expires_at) > cur_us
        ]
        payload = json.dumps(
            {
                "schema": "urtlog.approval-receipts-state/v1",
                "receipts": active_receipts,
                "revocations": self._revocations,
            },
            sort_keys=True,
            ensure_ascii=False,
        ) + "\n"
        try:
            self.persistence_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.persistence_path.with_name(f".{self.persistence_path.name}.{os.getpid()}.tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, payload.encode("utf-8"))
            finally:
                os.close(fd)
            os.replace(tmp, self.persistence_path)
        except OSError:
            pass

    def add_issuer(self, issuer: str, secret: bytes | str | Sequence[bytes | str]) -> None:
        name = issuer.strip()
        if not name:
            raise ValueError("issuer must be non-empty")
        with self._lock:
            self._issuers[name] = _normalize_issuer_secrets(secret)

    def rotate_issuer_key(self, issuer: str, next_secret: bytes | str) -> None:
        """Promote `next_secret` to primary while keeping the previous key active for dual-verify."""
        name = issuer.strip()
        if not name:
            raise ValueError("issuer must be non-empty")
        new_key = _secret_bytes(next_secret)
        with self._lock:
            prev = self._issuers.get(name, ())
            self._issuers[name] = (new_key, *(k for k in prev if k != new_key))

    def _emit_store_event(
        self,
        op: str,
        *,
        receipt_id: str,
        actor: str,
        owner_principal: str | None,
        summary: str,
        metadata: dict[str, Any],
        ts_us: int,
    ) -> None:
        if self.store is None:
            return
        safe_id = _safe_urn_segment(receipt_id)
        rec = UrtEventRecord(
            event_id=f"approval-{op}-{safe_id}-{ts_us}",
            kind="log",
            source="approval_receipts",
            urt=UrtTime(at_us=ts_us),
            uri=OperationUri.parse(f"proc://urtlog/approval/{op}"),
            inputs=(DataRef(urn=f"urn:tellmesh:approval-receipt:{safe_id}"),),
            actor=actor,
            owner_principal=owner_principal,
            summary=summary,
            metadata=metadata,
        )
        self.store.append(rec)

    def _decode_and_verify_crypto(
        self, raw_receipt: ApprovalReceipt | Mapping[str, Any] | str, *, cur_us: int
    ) -> tuple[ApprovalReceipt | None, str, str, bool]:
        """Resolve and verify cryptographic signature across `tmrcpt1.`, JSON, registered ID, and Subactor HS256."""
        if isinstance(raw_receipt, str):
            text = raw_receipt.strip()
            if is_subactor_apply_grant_token(text):
                secrets = self._issuers.get(self._subactor_issuer)
                if not secrets:
                    return (
                        None,
                        "approval_receipt_unknown_issuer",
                        f"untrusted receipt issuer {self._subactor_issuer!r}",
                        True,
                    )
                ok, code, msg, rec = verify_subactor_apply_grant(
                    text, secrets, issuer=self._subactor_issuer, now_us=cur_us
                )
                return rec, code, msg, True
            if text and not text.startswith(APPROVAL_RECEIPT_TOKEN_PREFIX) and not text.startswith("{"):
                if text in self._revocations:
                    return None, "approval_receipt_revoked", f"approval receipt {text!r} is revoked", False
                cached = self._receipts.get(text)
                if cached is None:
                    return None, "approval_receipt_malformed", f"unrecognized or unregistered receipt {text!r}", False
                sig_ok, sig_code, sig_reason = verify_receipt_signature(cached, self._issuers)
                return (cached if sig_ok else cached), sig_code, sig_reason, False
        try:
            receipt = ApprovalReceipt.parse(raw_receipt)
        except ValueError as exc:
            return None, "approval_receipt_malformed", str(exc), False
        sig_ok, sig_code, sig_reason = verify_receipt_signature(receipt, self._issuers)
        return receipt, sig_code, sig_reason, False

    def _is_identically_registered(self, receipt: ApprovalReceipt) -> bool:
        existing = self._receipts.get(receipt.receipt_id)
        return existing is not None and existing.to_dict(include_signature=True) == receipt.to_dict(include_signature=True)

    def register_receipt(
        self,
        raw_receipt: ApprovalReceipt | Mapping[str, Any] | str,
        *,
        actor: str = "system",
        now_us: int | None = None,
    ) -> ApprovalReceipt:
        """Verify and register a signed receipt (fail-closed on bad signature, expiry, replay, or revocation)."""
        cur_us = self._clock() if now_us is None else int(now_us)
        with self._lock:
            receipt, code, reason, is_subactor = self._decode_and_verify_crypto(raw_receipt, cur_us=cur_us)
            if receipt is None or code != "allowed":
                raise PermissionError(reason)
            if receipt.receipt_id in self._revocations:
                raise PermissionError(f"receipt {receipt.receipt_id!r} has been revoked")
            if self.replay_store.has(receipt.effective_jti, now_us=cur_us):
                raise PermissionError(f"receipt {receipt.receipt_id!r} has already been consumed")
            exp_us = parse_utc_us(receipt.expires_at)
            skew = SUBACTOR_CLOCK_SKEW_US if is_subactor else 0
            if cur_us > exp_us + skew if is_subactor else exp_us <= cur_us:
                raise PermissionError(f"receipt {receipt.receipt_id!r} is expired")
            if self._is_identically_registered(receipt):
                return self._receipts[receipt.receipt_id]
            self._receipts[receipt.receipt_id] = receipt
            self._save_state()
            self._emit_store_event(
                "register",
                receipt_id=receipt.receipt_id,
                actor=actor,
                owner_principal=receipt.principal,
                summary=f"registered approval receipt {receipt.receipt_id} for {receipt.principal}",
                metadata={"receipt_id": receipt.receipt_id, "issuer": receipt.issuer, "uri_pattern": receipt.uri_pattern},
                ts_us=cur_us,
            )
            return receipt

    def revoke(
        self,
        receipt_id: str,
        *,
        revoked_by: str = "system",
        reason: str = "revoked",
        now_us: int | None = None,
    ) -> dict[str, Any]:
        """Revoke an approval receipt by ID so subsequent authorizations fail closed."""
        rid = str(receipt_id or "").strip()
        if not rid:
            raise ValueError("receipt_id is required")
        cur_us = self._clock() if now_us is None else int(now_us)
        with self._lock:
            record = {
                "receipt_id": rid,
                "revoked": True,
                "revoked_by": revoked_by,
                "reason": str(reason or "revoked"),
                "revoked_at": format_utc_us(cur_us),
            }
            self._revocations[rid] = record
            existing = self._receipts.get(rid)
            self._save_state()
            self._emit_store_event(
                "revoke",
                receipt_id=rid,
                actor=revoked_by,
                owner_principal=existing.principal if existing else None,
                summary=f"revoked approval receipt {rid}: {record['reason']}",
                metadata=record,
                ts_us=cur_us,
            )
            return dict(record)

    def is_revoked(self, receipt_id: str) -> bool:
        with self._lock:
            return receipt_id.strip() in self._revocations

    def get_receipt(self, receipt_id: str) -> ApprovalReceipt | None:
        with self._lock:
            return self._receipts.get(receipt_id.strip())

    def find_matching_registered_token(
        self,
        *,
        principal: str,
        uri: str,
        effect: str,
        tenant: str = "default",
        subject_kind: str | None = None,
        payload: Mapping[str, Any] | None = None,
        now_us: int | None = None,
    ) -> str | None:
        """Return an encoded registered non-plan-bound receipt token matching `(principal, uri, effect)`."""
        cur_us = self._clock() if now_us is None else int(now_us)
        with self._lock:
            for receipt in self._receipts.values():
                if receipt.plan_hash:
                    continue
                ver = self.verify_for_request(
                    receipt,
                    principal=principal,
                    uri=uri,
                    effect=effect,
                    tenant=tenant,
                    subject_kind=subject_kind,
                    payload=payload,
                    consume=False,
                    now_us=cur_us,
                )
                if ver.valid and ver.receipt is not None:
                    return ver.receipt.encode_token()
        return None

    def remaining_ttl_seconds(
        self,
        raw_receipt: ApprovalReceipt | Mapping[str, Any] | str | None,
        *,
        now_us: int | None = None,
    ) -> int | None:
        """Return non-negative remaining receipt lifetime in whole seconds, or None if unresolvable."""
        if raw_receipt is None or (isinstance(raw_receipt, str) and not raw_receipt.strip()):
            return None
        cur_us = self._clock() if now_us is None else int(now_us)
        with self._lock:
            receipt, _, _, _ = self._decode_and_verify_crypto(raw_receipt, cur_us=cur_us)
            if receipt is None:
                return None
            remaining_us = parse_utc_us(receipt.expires_at) - cur_us
            return max(0, int(remaining_us // 1_000_000))

    def _verify_or_consume_single_use(
        self,
        receipt: ApprovalReceipt,
        *,
        principal: str,
        uri: str,
        effect: str,
        exp_us: int,
        cur_us: int,
        consume: bool,
    ) -> ReceiptVerificationResult | None:
        if not receipt.effective_single_use:
            return None
        jti = receipt.effective_jti
        if consume:
            ok, replay_code = self.replay_store.consume(jti, exp_us, now_us=cur_us)
            if not ok:
                return ReceiptVerificationResult(
                    False, replay_code, f"single-use receipt {receipt.receipt_id!r} already consumed", receipt
                )
            self._emit_store_event(
                "consume",
                receipt_id=receipt.receipt_id,
                actor=principal,
                owner_principal=receipt.approved_by or receipt.issuer,
                summary=f"consumed single-use approval receipt {receipt.receipt_id} for {uri}",
                metadata={"receipt_id": receipt.receipt_id, "jti": jti, "uri": uri, "effect": effect},
                ts_us=cur_us,
            )
            return None
        if self.replay_store.has(jti, now_us=cur_us):
            return ReceiptVerificationResult(
                False, "approval_receipt_replay", f"single-use receipt {receipt.receipt_id!r} already consumed", receipt
            )
        return None

    def _verify_decoded_receipt(
        self,
        receipt: ApprovalReceipt,
        *,
        is_subactor: bool,
        cur_us: int,
        principal: str,
        uri: str,
        effect: str,
        tenant: str,
        subject_kind: str | None,
        grant_id: str | None,
        plan_hash: str | None,
        payload: Mapping[str, Any] | None,
        contract_id: str | None,
        contract_digest: str | None,
        scope_uri: str | None,
        consume: bool,
    ) -> ReceiptVerificationResult:
        if receipt.receipt_id in self._revocations:
            return ReceiptVerificationResult(
                False, "approval_receipt_revoked", f"receipt {receipt.receipt_id!r} has been revoked", receipt
            )
        exp_us = parse_utc_us(receipt.expires_at)
        for failure in (
            _verify_receipt_time_window(receipt, cur_us=cur_us, exp_us=exp_us, is_subactor=is_subactor),
            _verify_receipt_not_self_approved(receipt, principal),
            _verify_receipt_core_bindings(
                receipt, principal=principal, uri=uri, effect=effect, tenant=tenant, subject_kind=subject_kind
            ),
            _verify_receipt_contract_bindings(
                receipt,
                grant_id=grant_id,
                plan_hash=plan_hash,
                contract_id=contract_id,
                contract_digest=contract_digest,
                scope_uri=scope_uri,
            ),
            _verify_receipt_payload_hash(receipt, payload),
        ):
            if failure is not None:
                return failure
        replay_failure = self._verify_or_consume_single_use(
            receipt, principal=principal, uri=uri, effect=effect, exp_us=exp_us, cur_us=cur_us, consume=consume
        )
        if replay_failure is not None:
            return replay_failure
        return ReceiptVerificationResult(True, "allowed", f"verified approval receipt {receipt.receipt_id}", receipt)

    def verify_for_request(
        self,
        raw_receipt: ApprovalReceipt | Mapping[str, Any] | str | None,
        *,
        principal: str,
        uri: str,
        effect: str,
        tenant: str = "default",
        subject_kind: str | None = None,
        grant_id: str | None = None,
        plan_hash: str | None = None,
        payload: Mapping[str, Any] | None = None,
        contract_id: str | None = None,
        contract_digest: str | None = None,
        scope_uri: str | None = None,
        consume: bool = False,
        now_us: int | None = None,
    ) -> ReceiptVerificationResult:
        """Verify receipt signature, revocation, TTL, scope, `SELF_APPROVAL`, payload binding, and single-use `jti`."""
        if _is_missing_raw_receipt(raw_receipt):
            return ReceiptVerificationResult(False, "approval_receipt_required", "signed approval receipt is required")
        cur_us = self._clock() if now_us is None else int(now_us)
        with self._lock:
            receipt, sig_code, sig_reason, is_subactor = self._decode_and_verify_crypto(raw_receipt, cur_us=cur_us)
            if receipt is None:
                return ReceiptVerificationResult(False, sig_code, sig_reason)
            if sig_code != "allowed":
                return ReceiptVerificationResult(False, sig_code, sig_reason, receipt)
            return self._verify_decoded_receipt(
                receipt,
                is_subactor=is_subactor,
                cur_us=cur_us,
                principal=principal,
                uri=uri,
                effect=effect,
                tenant=tenant,
                subject_kind=subject_kind,
                grant_id=grant_id,
                plan_hash=plan_hash,
                payload=payload,
                contract_id=contract_id,
                contract_digest=contract_digest,
                scope_uri=scope_uri,
                consume=consume,
            )

    def verify_and_consume_for_request(
        self,
        raw_receipt: ApprovalReceipt | Mapping[str, Any] | str | None,
        *,
        principal: str,
        uri: str,
        effect: str,
        tenant: str = "default",
        subject_kind: str | None = None,
        grant_id: str | None = None,
        plan_hash: str | None = None,
        payload: Mapping[str, Any] | None = None,
        contract_id: str | None = None,
        contract_digest: str | None = None,
        scope_uri: str | None = None,
        now_us: int | None = None,
    ) -> ReceiptVerificationResult:
        """Verify receipt and atomically consume its `jti` if `effective_single_use`."""
        return self.verify_for_request(
            raw_receipt,
            principal=principal,
            uri=uri,
            effect=effect,
            tenant=tenant,
            subject_kind=subject_kind,
            grant_id=grant_id,
            plan_hash=plan_hash,
            payload=payload,
            contract_id=contract_id,
            contract_digest=contract_digest,
            scope_uri=scope_uri,
            consume=True,
            now_us=now_us,
        )


__all__ = [
    "APPROVAL_RECEIPT_SCHEMA",
    "APPROVAL_RECEIPT_TOKEN_PREFIX",
    "ApprovalReceipt",
    "ApprovalReceiptRegistry",
    "JtiReplayStore",
    "ReceiptVerificationResult",
    "SINGLE_USE_RISK_CLASSES",
    "SUBACTOR_APPLY_GRANT_ALG",
    "SUBACTOR_APPLY_GRANT_TYP",
    "SUBACTOR_CLAIM_KEYS",
    "SUBACTOR_CLOCK_SKEW_US",
    "VALID_RECEIPT_ALGS",
    "VALID_RISK_CLASSES",
    "assert_secret_free",
    "canonical_receipt_payload",
    "hash_command_payload",
    "is_subactor_apply_grant_token",
    "sign_approval_receipt",
    "verify_receipt_signature",
    "verify_subactor_apply_grant",
]
