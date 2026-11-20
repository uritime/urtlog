"""Fail-closed URI/URN access control, redaction, and content-addressed URN vault."""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
import fnmatch
import hashlib
import json
from pathlib import Path
from typing import Any

from .dsl import DataRef, UrtEventRecord, VALID_SENSITIVITIES

SENSITIVITY_RANK: dict[str, int] = {
    "public": 0,
    "internal": 1,
    "restricted": 2,
    "secret": 3,
}


class AccessDeniedError(PermissionError):
    """Raised when a principal lacks clearance to access a URI or dereference a URN."""


@dataclass(frozen=True)
class AccessContext:
    """Authenticated caller identity — never derived from untrusted URI/URN strings."""

    principal: str
    roles: frozenset[str] = frozenset()
    max_sensitivity: str = "internal"

    def __post_init__(self) -> None:
        if not self.principal or not self.principal.strip():
            raise ValueError("principal must be a non-empty string")
        if self.max_sensitivity not in VALID_SENSITIVITIES:
            raise ValueError(f"invalid max_sensitivity: {self.max_sensitivity}")

    @property
    def clearance_rank(self) -> int:
        return SENSITIVITY_RANK[self.max_sensitivity]


@dataclass(frozen=True)
class AclRule:
    """Explicit allow/deny rule matching URI or URN glob patterns."""

    target: str  # "uri" | "urn"
    pattern: str
    allowed_principals: frozenset[str] = frozenset()
    allowed_roles: frozenset[str] = frozenset()
    min_sensitivity: str = "restricted"
    on_deny: str = "redact"  # "redact" | "drop"

    def matches(self, value: str) -> bool:
        return fnmatch.fnmatchcase(value, self.pattern)

    def permits(self, ctx: AccessContext, *, owner_principal: str | None = None) -> bool:
        if owner_principal and ctx.principal == owner_principal:
            return True
        if ctx.principal in self.allowed_principals:
            return True
        if self.allowed_roles and not self.allowed_roles.isdisjoint(ctx.roles):
            return True
        return False


def _redacted_token(prefix: str, value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
    return f"{prefix}:redacted:sha256:{digest}"


@dataclass
class SecurityPolicy:
    """Fail-closed authorization & redaction boundary for URI operations and URN data."""

    rules: tuple[AclRule, ...] = ()
    default_on_deny: str = "redact"  # "redact" | "drop"

    def can_view_uri(self, uri: str, sensitivity: str, ctx: AccessContext, *, owner_principal: str | None = None) -> tuple[bool, str]:
        if owner_principal and ctx.principal == owner_principal:
            return True, "owner"
        for rule in self.rules:
            if rule.target == "uri" and rule.matches(uri):
                if not rule.permits(ctx, owner_principal=owner_principal):
                    return False, rule.on_deny
        if ctx.clearance_rank < SENSITIVITY_RANK[sensitivity]:
            return False, self.default_on_deny
        return True, "allowed"

    def can_view_urn(self, urn: str, sensitivity: str, ctx: AccessContext, *, owner_principal: str | None = None) -> tuple[bool, str]:
        if owner_principal and ctx.principal == owner_principal:
            return True, "owner"
        for rule in self.rules:
            if rule.target == "urn" and rule.matches(urn):
                if not rule.permits(ctx, owner_principal=owner_principal):
                    return False, rule.on_deny
        if ctx.clearance_rank < SENSITIVITY_RANK[sensitivity]:
            return False, self.default_on_deny
        return True, "allowed"

    def project_record(self, record: UrtEventRecord, ctx: AccessContext) -> dict[str, Any] | None:
        """Return a security-filtered dict for ``ctx``, or ``None`` if row must be dropped."""
        allowed_uri, uri_action = self.can_view_uri(
            record.uri.raw, record.sensitivity, ctx, owner_principal=record.owner_principal
        )
        if not allowed_uri and uri_action == "drop":
            return None

        data = record.to_dict()
        redacted_fields: list[str] = []

        if not allowed_uri:
            redacted_uri = _redacted_token("uri", record.uri.raw)
            data["uri"] = {
                "raw": redacted_uri,
                "scheme": record.uri.scheme,
                "service": "[redacted]",
                "process": "[redacted]",
                "action": "[redacted]",
                "params": {},
            }
            data["summary"] = "[redacted]"
            data["metadata"] = {}
            redacted_fields.append("uri")

        def filter_refs(refs: tuple[DataRef, ...], field_name: str) -> list[dict[str, Any]] | None:
            projected: list[dict[str, Any]] = []
            for ref in refs:
                eff_sens = (
                    ref.sensitivity
                    if SENSITIVITY_RANK[ref.sensitivity] >= SENSITIVITY_RANK[record.sensitivity]
                    else record.sensitivity
                )
                ok, action = self.can_view_urn(ref.urn, eff_sens, ctx, owner_principal=record.owner_principal)
                if ok:
                    projected.append(ref.to_dict())
                elif action == "drop":
                    return None
                else:
                    redacted_fields.append(field_name)
                    projected.append(
                        {
                            "urn": _redacted_token("urn", ref.urn),
                            "role": ref.role,
                            "digest": None,
                            "sensitivity": eff_sens,
                            "planned": ref.planned,
                            "redacted": True,
                        }
                    )
            return projected

        proj_in = filter_refs(record.inputs, "inputs")
        if proj_in is None:
            return None
        proj_out = filter_refs(record.outputs, "outputs")
        if proj_out is None:
            return None

        data["inputs"] = proj_in
        data["outputs"] = proj_out
        if redacted_fields:
            data["redacted_fields"] = sorted(set(redacted_fields))
            in_str = ", ".join(r["urn"] for r in proj_in) if proj_in else "none"
            out_str = ", ".join(r["urn"] for r in proj_out) if proj_out else "none"
            prefix = "PLAN" if record.kind == "intent" else "LOG"
            data["dsl"] = (
                f"{prefix} {record.urt.to_dsl()} "
                f"URI({data['uri']['raw']}) "
                f"URN_IN({in_str}) "
                f"URN_OUT({out_str}) "
                f"STATUS({record.status})"
            )
        return data


def compute_ni_sha256(payload: bytes) -> str:
    """Compute RFC 6920 content digest `ni:///sha-256;<unpadded-base64url>`."""
    digest = base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).decode("ascii").rstrip("=")
    return f"ni:///sha-256;{digest}"


class UrnVault:
    """Content-addressed blob store separating sensitive URN payloads from the searchable index."""

    def __init__(self, root: Path | str, policy: SecurityPolicy | None = None) -> None:
        self.root = Path(root)
        self.blobs_dir = self.root / "blobs"
        self.meta_dir = self.root / "meta"
        self.policy = policy or SecurityPolicy()
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        self.meta_dir.mkdir(parents=True, exist_ok=True)

    def _meta_path(self, urn: str) -> Path:
        key = hashlib.sha256(urn.encode("utf-8")).hexdigest()
        return self.meta_dir / f"{key}.json"

    def put(
        self,
        urn: str,
        payload: bytes | dict[str, Any] | str,
        *,
        sensitivity: str = "internal",
        owner_principal: str | None = None,
        allowed_principals: frozenset[str] = frozenset(),
        allowed_roles: frozenset[str] = frozenset(),
        media_type: str = "application/json",
    ) -> DataRef:
        if sensitivity not in VALID_SENSITIVITIES:
            raise ValueError(f"invalid sensitivity: {sensitivity}")
        if isinstance(payload, bytes):
            raw = payload
        elif isinstance(payload, str):
            raw = payload.encode("utf-8")
            media_type = "text/plain"
        else:
            raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

        ni_digest = compute_ni_sha256(raw)
        hex_digest = hashlib.sha256(raw).hexdigest()
        blob_path = self.blobs_dir / hex_digest
        if not blob_path.exists():
            blob_path.write_bytes(raw)

        meta = {
            "urn": urn,
            "digest": ni_digest,
            "sha256": hex_digest,
            "size_bytes": len(raw),
            "media_type": media_type,
            "sensitivity": sensitivity,
            "owner_principal": owner_principal,
            "allowed_principals": sorted(allowed_principals),
            "allowed_roles": sorted(allowed_roles),
        }
        self._meta_path(urn).write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return DataRef(urn=urn, digest=ni_digest, sensitivity=sensitivity)

    def get(self, urn: str, ctx: AccessContext) -> tuple[bytes, dict[str, Any]]:
        meta_path = self._meta_path(urn)
        if not meta_path.is_file():
            raise KeyError(f"unknown URN: {urn}")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        owner = meta.get("owner_principal")
        sensitivity = meta.get("sensitivity", "restricted")
        allowed_p = set(meta.get("allowed_principals") or ())
        allowed_r = set(meta.get("allowed_roles") or ())

        explicit_grant = (
            (owner and ctx.principal == owner)
            or ctx.principal in allowed_p
            or bool(allowed_r and not allowed_r.isdisjoint(ctx.roles))
        )
        ok_policy, _ = self.policy.can_view_urn(urn, sensitivity, ctx, owner_principal=owner)
        if not (explicit_grant or (ok_policy and not allowed_p and not allowed_r)):
            raise AccessDeniedError(f"principal '{ctx.principal}' denied access to URN '{urn}'")

        blob_path = self.blobs_dir / meta["sha256"]
        raw = blob_path.read_bytes()
        if compute_ni_sha256(raw) != meta["digest"]:
            raise ValueError(f"integrity mismatch for URN '{urn}'")
        return raw, meta
