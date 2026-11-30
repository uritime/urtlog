"""Cryptographic TellMesh human/owner approval receipt signing, verification, and revocation."""
from __future__ import annotations

import base64
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import fnmatch
import hashlib
import hmac
import json
import threading
from typing import Any, Callable, Mapping

from .dsl import DataRef, OperationUri, UrtEventRecord, UrtTime, format_utc_us, parse_utc_us
from .store import UrtLogStore

APPROVAL_RECEIPT_SCHEMA = "tellmesh.grant-receipt/v1"
APPROVAL_RECEIPT_TOKEN_PREFIX = "tmrcpt1."
VALID_RECEIPT_ALGS = frozenset({"hmac-sha256"})
MAX_ISSUED_SKEW_US = 60_000_000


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


def _safe_urn_segment(value: str) -> str:
    cleaned = "".join(ch if (ch.isalnum() or ch in "-._") else "-" for ch in value.strip())
    return cleaned.strip("-") or "unknown"


@dataclass(frozen=True)
class ApprovalReceipt:
    """Signed `tellmesh.grant-receipt/v1` approval grant for mutating operations."""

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

    def __post_init__(self) -> None:
        if self.schema != APPROVAL_RECEIPT_SCHEMA:
            raise ValueError(f"unsupported receipt schema: {self.schema!r}")
        for field_name in ("receipt_id", "issuer", "principal", "uri_pattern", "tenant"):
            val = getattr(self, field_name)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"{field_name} must be a non-empty string")
        if self.signature_alg not in VALID_RECEIPT_ALGS:
            raise ValueError(f"unsupported signature_alg: {self.signature_alg!r}")
        norm_effects = tuple(sorted({str(e).strip() for e in self.effects if str(e).strip()}))
        if not norm_effects:
            raise ValueError("effects must include at least one effect")
        object.__setattr__(self, "effects", norm_effects)
        issued_us = parse_utc_us(self.issued_at)
        expires_us = parse_utc_us(self.expires_at)
        if expires_us <= issued_us:
            raise ValueError("expires_at must be strictly after issued_at")

    def to_dict(self, *, include_signature: bool = True) -> dict[str, Any]:
        """Serialize the receipt to a canonical JSON-compatible dictionary."""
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
            subject_kind=(str(data["subject_kind"]).strip() or None) if data.get("subject_kind") is not None else None,
            grant_id=(str(data["grant_id"]).strip() or None) if data.get("grant_id") is not None else None,
            signature_alg=str(data.get("signature_alg") or "hmac-sha256").strip(),
            signature=str(data.get("signature") or "").strip(),
        )

    @classmethod
    def parse(cls, raw: "ApprovalReceipt | Mapping[str, Any] | str") -> "ApprovalReceipt":
        """Decode an `ApprovalReceipt` from a token string, JSON object string, or mapping."""
        if isinstance(raw, cls):
            return raw
        if isinstance(raw, Mapping):
            return cls.from_dict(raw)
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError("approval receipt is empty")
        text = raw.strip()
        if text.startswith(APPROVAL_RECEIPT_TOKEN_PREFIX):
            b64 = text[len(APPROVAL_RECEIPT_TOKEN_PREFIX):]
            padded = b64 + ("=" * ((4 - len(b64) % 4) % 4))
            try:
                decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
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


def canonical_receipt_payload(receipt: ApprovalReceipt | Mapping[str, Any]) -> bytes:
    """Compute canonical UTF-8 JSON signing bytes excluding `signature`."""
    obj = receipt if isinstance(receipt, ApprovalReceipt) else ApprovalReceipt.from_dict(receipt)
    return json.dumps(obj.to_dict(include_signature=False), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_approval_receipt(receipt: ApprovalReceipt | Mapping[str, Any], secret: bytes | str) -> ApprovalReceipt:
    """Return a copy of `receipt` signed with `hmac-sha256` using `secret`."""
    obj = receipt if isinstance(receipt, ApprovalReceipt) else ApprovalReceipt.from_dict(receipt)
    sig = hmac.new(_secret_bytes(secret), canonical_receipt_payload(obj), hashlib.sha256).hexdigest()
    return replace(obj, signature_alg="hmac-sha256", signature=sig)


def verify_receipt_signature(
    receipt: ApprovalReceipt, trusted_issuers: Mapping[str, bytes | str]
) -> tuple[bool, str, str]:
    """Verify `receipt` HMAC signature against `trusted_issuers`."""
    if receipt.schema != APPROVAL_RECEIPT_SCHEMA:
        return False, "approval_receipt_malformed", f"unexpected schema {receipt.schema!r}"
    if receipt.signature_alg not in VALID_RECEIPT_ALGS:
        return False, "approval_receipt_malformed", f"unsupported signature_alg {receipt.signature_alg!r}"
    if receipt.issuer not in trusted_issuers:
        return False, "approval_receipt_unknown_issuer", f"untrusted receipt issuer {receipt.issuer!r}"
    if not receipt.signature:
        return False, "approval_receipt_invalid_signature", "missing receipt signature"
    expected = hmac.new(
        _secret_bytes(trusted_issuers[receipt.issuer]),
        canonical_receipt_payload(receipt),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, receipt.signature.lower()):
        return False, "approval_receipt_invalid_signature", "receipt HMAC signature mismatch"
    return True, "allowed", "signature verified"


class ApprovalReceiptRegistry:
    """Stateful verifier & revocation registry for `tellmesh.grant-receipt/v1` approvals."""

    def __init__(
        self,
        trusted_issuers: Mapping[str, bytes | str] | None = None,
        *,
        store: UrtLogStore | None = None,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._issuers: dict[str, bytes] = {
            str(issuer).strip(): _secret_bytes(secret)
            for issuer, secret in (trusted_issuers or {}).items()
            if str(issuer).strip()
        }
        self._receipts: dict[str, ApprovalReceipt] = {}
        self._revocations: dict[str, dict[str, Any]] = {}
        self.store = store
        self._clock = clock or _now_us

    def add_issuer(self, issuer: str, secret: bytes | str) -> None:
        name = issuer.strip()
        if not name:
            raise ValueError("issuer must be non-empty")
        with self._lock:
            self._issuers[name] = _secret_bytes(secret)

    def _emit_store_event(
        self, op: str, *, receipt_id: str, actor: str, owner_principal: str | None, summary: str, metadata: dict[str, Any], ts_us: int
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

    def register_receipt(
        self,
        raw_receipt: ApprovalReceipt | Mapping[str, Any] | str,
        *,
        actor: str = "system",
        now_us: int | None = None,
    ) -> ApprovalReceipt:
        """Verify and register a signed receipt (fail-closed on bad signature, expiry, or revocation)."""
        receipt = ApprovalReceipt.parse(raw_receipt)
        cur_us = self._clock() if now_us is None else now_us
        with self._lock:
            sig_ok, _, sig_reason = verify_receipt_signature(receipt, self._issuers)
            if not sig_ok:
                raise PermissionError(sig_reason)
            if receipt.receipt_id in self._revocations:
                raise PermissionError(f"receipt {receipt.receipt_id!r} has been revoked")
            if parse_utc_us(receipt.expires_at) <= cur_us:
                raise PermissionError(f"receipt {receipt.receipt_id!r} is expired")
            self._receipts[receipt.receipt_id] = receipt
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
        cur_us = self._clock() if now_us is None else now_us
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

    def remaining_ttl_seconds(
        self,
        raw_receipt: ApprovalReceipt | Mapping[str, Any] | str | None,
        *,
        now_us: int | None = None,
    ) -> int | None:
        """Return non-negative remaining receipt lifetime in whole seconds, or None if unresolvable."""
        if raw_receipt is None or (isinstance(raw_receipt, str) and not raw_receipt.strip()):
            return None
        cur_us = self._clock() if now_us is None else now_us
        with self._lock:
            receipt, _, _ = self._resolve_receipt(raw_receipt)
            if receipt is None:
                return None
            remaining_us = parse_utc_us(receipt.expires_at) - cur_us
            return max(0, int(remaining_us // 1_000_000))

    def _resolve_receipt(self, raw_receipt: ApprovalReceipt | Mapping[str, Any] | str) -> tuple[ApprovalReceipt | None, str, str]:
        if isinstance(raw_receipt, str):
            text = raw_receipt.strip()
            if text and not text.startswith(APPROVAL_RECEIPT_TOKEN_PREFIX) and not text.startswith("{"):
                if text in self._revocations:
                    return None, "approval_receipt_revoked", f"approval receipt {text!r} is revoked"
                cached = self._receipts.get(text)
                if cached is None:
                    return None, "approval_receipt_malformed", f"unrecognized or unregistered receipt {text!r}"
                return cached, "allowed", "resolved registered receipt"
        try:
            return ApprovalReceipt.parse(raw_receipt), "allowed", "parsed receipt"
        except ValueError as exc:
            return None, "approval_receipt_malformed", str(exc)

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
        now_us: int | None = None,
    ) -> ReceiptVerificationResult:
        """Cryptographically verify receipt signature, revocation, TTL, and bound request scope."""
        if raw_receipt is None or (isinstance(raw_receipt, str) and not raw_receipt.strip()):
            return ReceiptVerificationResult(False, "approval_receipt_required", "signed approval receipt is required")
        cur_us = self._clock() if now_us is None else now_us
        with self._lock:
            receipt, code, msg = self._resolve_receipt(raw_receipt)
            if receipt is None:
                return ReceiptVerificationResult(False, code, msg)
            sig_ok, sig_code, sig_reason = verify_receipt_signature(receipt, self._issuers)
            if not sig_ok:
                return ReceiptVerificationResult(False, sig_code, sig_reason, receipt)
            if receipt.receipt_id in self._revocations:
                return ReceiptVerificationResult(
                    False, "approval_receipt_revoked", f"receipt {receipt.receipt_id!r} has been revoked", receipt
                )
            if parse_utc_us(receipt.expires_at) <= cur_us:
                return ReceiptVerificationResult(
                    False, "approval_receipt_expired", f"receipt {receipt.receipt_id!r} expired at {receipt.expires_at}", receipt
                )
            if parse_utc_us(receipt.issued_at) > cur_us + MAX_ISSUED_SKEW_US:
                return ReceiptVerificationResult(
                    False, "approval_receipt_not_yet_valid", f"receipt {receipt.receipt_id!r} issued_at is in the future", receipt
                )
            checks = (
                (receipt.principal != principal, "approval_receipt_principal_mismatch", f"receipt principal {receipt.principal!r} != {principal!r}"),
                (not fnmatch.fnmatchcase(uri, receipt.uri_pattern), "approval_receipt_scope_mismatch", f"uri {uri!r} outside pattern {receipt.uri_pattern!r}"),
                (effect not in receipt.effects, "approval_receipt_effect_mismatch", f"effect {effect!r} not in receipt effects"),
                (bool(receipt.tenant and receipt.tenant != tenant), "approval_receipt_tenant_mismatch", f"receipt tenant {receipt.tenant!r} != {tenant!r}"),
                (bool(receipt.subject_kind and subject_kind and receipt.subject_kind != subject_kind), "approval_receipt_subject_kind_mismatch", f"receipt subject_kind {receipt.subject_kind!r} != {subject_kind!r}"),
                (bool(receipt.grant_id and grant_id and receipt.grant_id != grant_id), "approval_receipt_grant_mismatch", f"receipt grant_id {receipt.grant_id!r} != {grant_id!r}"),
            )
            for failed, err_code, err_reason in checks:
                if failed:
                    return ReceiptVerificationResult(False, err_code, err_reason, receipt)
            return ReceiptVerificationResult(True, "allowed", f"verified approval receipt {receipt.receipt_id}", receipt)


__all__ = [
    "APPROVAL_RECEIPT_SCHEMA",
    "APPROVAL_RECEIPT_TOKEN_PREFIX",
    "ApprovalReceipt",
    "ApprovalReceiptRegistry",
    "ReceiptVerificationResult",
    "VALID_RECEIPT_ALGS",
    "canonical_receipt_payload",
    "sign_approval_receipt",
    "verify_receipt_signature",
]
