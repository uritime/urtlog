"""Content-addressed URN blob vault with fail-closed ACL read enforcement."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from tempfile import mkstemp
import threading
from typing import Any

from .dsl import DataRef, VALID_SENSITIVITIES, res_prefix_path
from .security_acl import (
    AccessContext,
    AccessDeniedError,
    SecurityPolicy,
    _redacted_token,
    compute_ni_sha256,
)


def _extract_vault_acl(meta: dict[str, Any]) -> tuple[set[str], set[str], set[str], set[str]]:
    """Extract normalized principal, role, group, and recipient ACL sets from metadata."""
    return (
        set(meta.get("allowed_principals") or ()),
        set(meta.get("allowed_roles") or ()),
        set(meta.get("allowed_groups") or ()),
        set(meta.get("recipients") or ()),
    )


def _matches_prefixed_member(recipients: set[str], items: Any, prefix: str) -> bool:
    """Return True if any item matches recipients directly or via `prefix:item`."""
    for item in items:
        if item in recipients or f"{prefix}:{item}" in recipients:
            return True
    return False


def _matches_vault_recipient(recipients: set[str], ctx: AccessContext) -> bool:
    """Check whether `ctx` matches the URN's envelope recipients list."""
    if not recipients:
        return False
    if ctx.principal in recipients or f"user:{ctx.principal}" in recipients:
        return True
    return _matches_prefixed_member(recipients, ctx.groups, "group") or _matches_prefixed_member(
        recipients, ctx.roles, "role"
    )


def _has_explicit_vault_grant(
    owner: Any,
    allowed_p: set[str],
    allowed_r: set[str],
    allowed_g: set[str],
    recipient_grant: bool,
    ctx: AccessContext,
) -> bool:
    """Return True when ownership, explicit vault ACLs, or recipients authorize access."""
    if recipient_grant or ctx.principal in allowed_p:
        return True
    if owner and ctx.principal == owner:
        return True
    if allowed_r and not allowed_r.isdisjoint(ctx.roles):
        return True
    return bool(allowed_g and not allowed_g.isdisjoint(ctx.groups))


def _find_explicit_urn_deny(
    policy: SecurityPolicy,
    urn: str,
    res_path: str,
    ctx: AccessContext,
) -> tuple[str, str] | None:
    """Return `(rule_label, reason)` for the first explicit policy DENY matching `urn`."""
    for rule in policy.rules:
        if rule.target != "urn" or not rule.matches(urn, normalized_path=res_path):
            continue
        denied, why = rule.explicitly_denies(ctx)
        if denied:
            return rule.label, why
    return None


def _resolve_vault_allow_rule(*, recipient_grant: bool, explicit_grant: bool, rule_reason: str) -> str:
    """Compute the audit `matched_rule` tag for an allowed vault read."""
    if recipient_grant:
        return "vault:recipient"
    if explicit_grant:
        return "vault:explicit"
    return rule_reason.split(":", 1)[0]


def _is_vault_access_allowed(explicit_grant: bool, ok_policy: bool, acl_sets: tuple[set[str], ...]) -> bool:
    """Allow on explicit vault grant, or on policy allow when no narrow vault ACL restricts access."""
    return explicit_grant or (ok_policy and not any(acl_sets))


def _load_verified_blob(blobs_dir: Path, urn: str, meta: dict[str, Any]) -> bytes:
    """Read raw vault blob bytes and verify their NI SHA-256 digest against metadata."""
    blob_path = blobs_dir / meta["sha256"]
    raw = blob_path.read_bytes()
    if compute_ni_sha256(raw) != meta["digest"]:
        raise ValueError(f"integrity mismatch for URN '{urn}'")
    return raw


def _emit_vault_read_audit(
    policy: SecurityPolicy,
    ctx: AccessContext,
    *,
    target_ref: str,
    res_path: str,
    decision: str,
    matched_rule: str,
    reason: str,
    commissioned_by: Any,
    run_id: str | None,
    at_us: int | None,
) -> None:
    """Emit a standardized URN read audit event via the backing `SecurityPolicy`."""
    policy._emit_audit(
        ctx,
        target_kind="urn",
        target_ref=target_ref,
        target_path=res_path,
        action="read",
        decision=decision,
        matched_rule=matched_rule,
        reason=reason,
        commissioned_by=commissioned_by,
        run_id=run_id,
        at_us=at_us,
    )


class UrnVault:
    """Content-addressed blob store separating sensitive URN payloads from the index with full read-access auditing."""

    def __init__(self, root: Path | str, policy: SecurityPolicy | None = None) -> None:
        self.root = Path(root)
        self.blobs_dir = self.root / "blobs"
        self.meta_dir = self.root / "meta"
        self.policy = policy or SecurityPolicy()
        self._write_lock = threading.Lock()
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        self.meta_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _atomic_write(path: Path, data: bytes) -> None:
        fd, name = mkstemp(dir=path.parent, prefix=f".{path.name}.")
        tmp = Path(name)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)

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
        commissioned_by: str | None = None,
        recipients: tuple[str, ...] = (),
        allowed_principals: frozenset[str] = frozenset(),
        allowed_roles: frozenset[str] = frozenset(),
        allowed_groups: frozenset[str] = frozenset(),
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

        meta = {
            "urn": urn,
            "res_path": res_prefix_path(urn),
            "digest": ni_digest,
            "sha256": hex_digest,
            "size_bytes": len(raw),
            "media_type": media_type,
            "sensitivity": sensitivity,
            "owner_principal": owner_principal,
            "commissioned_by": commissioned_by or owner_principal,
            "recipients": list(recipients),
            "allowed_principals": sorted(allowed_principals),
            "allowed_roles": sorted(allowed_roles),
            "allowed_groups": sorted(allowed_groups),
        }
        meta_bytes = (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8")
        with self._write_lock:
            if not blob_path.exists():
                self._atomic_write(blob_path, raw)
            self._atomic_write(self._meta_path(urn), meta_bytes)
        return DataRef(urn=urn, digest=ni_digest, sensitivity=sensitivity)

    def get(
        self,
        urn: str,
        ctx: AccessContext,
        *,
        run_id: str | None = None,
        at_us: int | None = None,
    ) -> tuple[bytes, dict[str, Any]]:
        meta_path = self._meta_path(urn)
        if not meta_path.is_file():
            raise KeyError(f"unknown URN: {urn}")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        owner = meta.get("owner_principal")
        commissioned_by = meta.get("commissioned_by")
        sensitivity = meta.get("sensitivity", "restricted")
        res_path = meta.get("res_path") or res_prefix_path(urn)
        allowed_p, allowed_r, allowed_g, recipients = _extract_vault_acl(meta)

        # Explicit policy DENY always overrides vault-level grants!
        explicit_deny = _find_explicit_urn_deny(self.policy, urn, res_path, ctx)
        if explicit_deny is not None:
            rule_label, why = explicit_deny
            _emit_vault_read_audit(
                self.policy,
                ctx,
                target_ref=_redacted_token("urn", urn),
                res_path=res_path,
                decision="DENY",
                matched_rule=rule_label,
                reason=why,
                commissioned_by=commissioned_by,
                run_id=run_id,
                at_us=at_us,
            )
            raise AccessDeniedError(f"principal '{ctx.principal}' explicitly denied access to URN '{urn}'")

        recipient_grant = _matches_vault_recipient(recipients, ctx)
        explicit_grant = _has_explicit_vault_grant(
            owner, allowed_p, allowed_r, allowed_g, recipient_grant, ctx
        )
        ok_policy, _, rule_reason = self.policy._evaluate(
            target="urn",
            raw_value=urn,
            normalized_path=res_path,
            sensitivity=sensitivity,
            ctx=ctx,
            owner_principal=owner,
        )
        if not _is_vault_access_allowed(explicit_grant, ok_policy, (allowed_p, allowed_r, allowed_g, recipients)):
            _emit_vault_read_audit(
                self.policy,
                ctx,
                target_ref=_redacted_token("urn", urn),
                res_path=res_path,
                decision="DENY",
                matched_rule=rule_reason.split(":", 1)[0],
                reason="vault_acl_denied",
                commissioned_by=commissioned_by,
                run_id=run_id,
                at_us=at_us,
            )
            raise AccessDeniedError(f"principal '{ctx.principal}' denied access to URN '{urn}'")

        raw = _load_verified_blob(self.blobs_dir, urn, meta)
        _emit_vault_read_audit(
            self.policy,
            ctx,
            target_ref=urn,
            res_path=res_path,
            decision="ALLOW",
            matched_rule=_resolve_vault_allow_rule(
                recipient_grant=recipient_grant,
                explicit_grant=explicit_grant,
                rule_reason=rule_reason,
            ),
            reason="ok",
            commissioned_by=commissioned_by,
            run_id=run_id,
            at_us=at_us,
        )
        return raw, meta
