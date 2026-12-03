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
        allowed_p = set(meta.get("allowed_principals") or ())
        allowed_r = set(meta.get("allowed_roles") or ())
        allowed_g = set(meta.get("allowed_groups") or ())
        recipients = set(meta.get("recipients") or ())

        # Explicit policy DENY always overrides vault-level grants!
        for rule in self.policy.rules:
            if rule.target == "urn" and rule.matches(urn, normalized_path=res_path):
                denied, why = rule.explicitly_denies(ctx)
                if denied:
                    self.policy._emit_audit(
                        ctx,
                        target_kind="urn",
                        target_ref=_redacted_token("urn", urn),
                        target_path=res_path,
                        action="read",
                        decision="DENY",
                        matched_rule=rule.label,
                        reason=why,
                        commissioned_by=commissioned_by,
                        run_id=run_id,
                        at_us=at_us,
                    )
                    raise AccessDeniedError(f"principal '{ctx.principal}' explicitly denied access to URN '{urn}'")

        recipient_grant = bool(
            recipients
            and (
                ctx.principal in recipients
                or f"user:{ctx.principal}" in recipients
                or any(f"group:{g}" in recipients or g in recipients for g in ctx.groups)
                or any(f"role:{r}" in recipients or r in recipients for r in ctx.roles)
            )
        )
        explicit_grant = (
            (owner and ctx.principal == owner)
            or ctx.principal in allowed_p
            or bool(allowed_r and not allowed_r.isdisjoint(ctx.roles))
            or bool(allowed_g and not allowed_g.isdisjoint(ctx.groups))
            or recipient_grant
        )
        ok_policy, _, rule_reason = self.policy._evaluate(
            target="urn",
            raw_value=urn,
            normalized_path=res_path,
            sensitivity=sensitivity,
            ctx=ctx,
            owner_principal=owner,
        )
        has_narrow_acl = bool(allowed_p or allowed_r or allowed_g or recipients)
        allowed = explicit_grant or (ok_policy and not has_narrow_acl)
        if not allowed:
            self.policy._emit_audit(
                ctx,
                target_kind="urn",
                target_ref=_redacted_token("urn", urn),
                target_path=res_path,
                action="read",
                decision="DENY",
                matched_rule=rule_reason.split(":", 1)[0],
                reason="vault_acl_denied",
                commissioned_by=commissioned_by,
                run_id=run_id,
                at_us=at_us,
            )
            raise AccessDeniedError(f"principal '{ctx.principal}' denied access to URN '{urn}'")

        blob_path = self.blobs_dir / meta["sha256"]
        raw = blob_path.read_bytes()
        if compute_ni_sha256(raw) != meta["digest"]:
            raise ValueError(f"integrity mismatch for URN '{urn}'")

        self.policy._emit_audit(
            ctx,
            target_kind="urn",
            target_ref=urn,
            target_path=res_path,
            action="read",
            decision="ALLOW",
            matched_rule="vault:recipient" if recipient_grant else ("vault:explicit" if explicit_grant else rule_reason.split(":", 1)[0]),
            reason="ok",
            commissioned_by=commissioned_by,
            run_id=run_id,
            at_us=at_us,
        )
        return raw, meta
