"""Fail-closed URI/URN prefix-family access control, group policies (DENY > ALLOW), audit sink, and URN vault."""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import fnmatch
import hashlib
import json
from pathlib import Path
from typing import Any, Callable, Iterable

from .dsl import DataRef, OperationUri, UrtEventRecord, VALID_SENSITIVITIES, res_prefix_path, time_prefix_path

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
    groups: frozenset[str] = frozenset()
    max_sensitivity: str = "internal"

    def __post_init__(self) -> None:
        if not self.principal or not self.principal.strip():
            raise ValueError("principal must be a non-empty string")
        if self.max_sensitivity not in VALID_SENSITIVITIES:
            raise ValueError(f"invalid max_sensitivity: {self.max_sensitivity}")

    @property
    def clearance_rank(self) -> int:
        return SENSITIVITY_RANK[self.max_sensitivity]

    @property
    def all_memberships(self) -> frozenset[str]:
        return self.roles | self.groups | {self.principal, f"user:{self.principal}"}


@dataclass(frozen=True)
class AccessAuditEntry:
    """Non-recursive SOA/POA/URN access audit record (records every ALLOW, REDACT, and DENY)."""

    audit_id: str
    at_us: int
    time_path: str
    accessor: str
    accessor_groups: tuple[str, ...]
    accessor_roles: tuple[str, ...]
    target_kind: str  # "uri" | "urn" | "soa" | "poa"
    target_ref: str
    target_path: str
    action: str  # "read" | "execute" | "query"
    decision: str  # "ALLOW" | "REDACT" | "DENY"
    matched_rule: str
    reason: str
    commissioned_by: str | None = None
    run_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "uritime.urtlog.access-audit/v1",
            "audit_id": self.audit_id,
            "at_us": self.at_us,
            "time_path": self.time_path,
            "accessor": self.accessor,
            "accessor_groups": list(self.accessor_groups),
            "accessor_roles": list(self.accessor_roles),
            "target_kind": self.target_kind,
            "target_ref": self.target_ref,
            "target_path": self.target_path,
            "action": self.action,
            "decision": self.decision,
            "matched_rule": self.matched_rule,
            "reason": self.reason,
            "commissioned_by": self.commissioned_by,
            "run_id": self.run_id,
        }


@dataclass(frozen=True)
class AclRule:
    """Explicit allow/deny rule matching URI/URN globs or hierarchical prefix families (`op/...`, `res/...`)."""

    target: str  # "uri" | "urn"
    pattern: str = "*"
    path_prefix: str | None = None
    allowed_principals: frozenset[str] = frozenset()
    allowed_roles: frozenset[str] = frozenset()
    allowed_groups: frozenset[str] = frozenset()
    denied_principals: frozenset[str] = frozenset()
    denied_roles: frozenset[str] = frozenset()
    denied_groups: frozenset[str] = frozenset()
    allowed_log_types: frozenset[str] = frozenset()
    min_sensitivity: str = "restricted"
    on_deny: str = "redact"  # "redact" | "drop"
    rule_id: str = ""

    @property
    def label(self) -> str:
        return self.rule_id or f"{self.target}:{self.path_prefix or self.pattern}"

    def matches(self, raw_value: str, *, normalized_path: str | None = None) -> bool:
        if self.path_prefix:
            path = normalized_path or (res_prefix_path(raw_value) if self.target == "urn" else raw_value)
            if not path.startswith(self.path_prefix):
                return False
        if self.pattern and self.pattern != "*":
            return fnmatch.fnmatchcase(raw_value, self.pattern)
        return True

    def explicitly_denies(self, ctx: AccessContext, *, log_type: str | None = None) -> tuple[bool, str]:
        if ctx.principal in self.denied_principals:
            return True, "denied_principal"
        if self.denied_groups and not self.denied_groups.isdisjoint(ctx.groups):
            return True, "denied_group"
        if self.denied_roles and not self.denied_roles.isdisjoint(ctx.roles):
            return True, "denied_role"
        return False, ""

    def permits(self, ctx: AccessContext, *, owner_principal: str | None = None, log_type: str | None = None) -> bool:
        denied, _ = self.explicitly_denies(ctx, log_type=log_type)
        if denied:
            return False
        if owner_principal and ctx.principal == owner_principal:
            return True
        if ctx.principal in self.allowed_principals:
            return True
        if self.allowed_roles and not self.allowed_roles.isdisjoint(ctx.roles):
            return True
        if self.allowed_groups and not self.allowed_groups.isdisjoint(ctx.groups):
            return True
        if self.allowed_log_types and log_type and log_type in self.allowed_log_types:
            return True
        return False


def _redacted_token(prefix: str, value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
    return f"{prefix}:redacted:sha256:{digest}"


def _now_us() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1_000_000)


@dataclass
class SecurityPolicy:
    """Fail-closed authorization & redaction boundary with DENY > ALLOW precedence and optional audit sink."""

    rules: tuple[AclRule, ...] = ()
    default_on_deny: str = "redact"  # "redact" | "drop"
    audit_sink: Callable[[AccessAuditEntry], None] | None = None

    def _emit_audit(
        self,
        ctx: AccessContext,
        *,
        target_kind: str,
        target_ref: str,
        target_path: str,
        action: str,
        decision: str,
        matched_rule: str,
        reason: str,
        commissioned_by: str | None = None,
        run_id: str | None = None,
        at_us: int | None = None,
    ) -> None:
        if self.audit_sink is None:
            return
        ts = at_us if at_us is not None else _now_us()
        basis = f"{ts}|{ctx.principal}|{target_kind}|{target_path}|{action}|{decision}|{matched_rule}|{reason}"
        aid = f"aud-{hashlib.sha256(basis.encode('utf-8')).hexdigest()[:16]}"
        self.audit_sink(
            AccessAuditEntry(
                audit_id=aid,
                at_us=ts,
                time_path=time_prefix_path(ts),
                accessor=ctx.principal,
                accessor_groups=tuple(sorted(ctx.groups)),
                accessor_roles=tuple(sorted(ctx.roles)),
                target_kind=target_kind,
                target_ref=target_ref,
                target_path=target_path,
                action=action,
                decision=decision,
                matched_rule=matched_rule,
                reason=reason,
                commissioned_by=commissioned_by,
                run_id=run_id,
            )
        )

    def _evaluate(
        self,
        *,
        target: str,
        raw_value: str,
        normalized_path: str,
        sensitivity: str,
        ctx: AccessContext,
        owner_principal: str | None = None,
        log_type: str | None = None,
    ) -> tuple[bool, str, str]:
        # Pass 1: Explicit DENY rules always win (even over owner/clearance).
        for rule in self.rules:
            if rule.target == target and rule.matches(raw_value, normalized_path=normalized_path):
                denied, why = rule.explicitly_denies(ctx, log_type=log_type)
                if denied:
                    return False, rule.on_deny, f"{rule.label}:{why}"
        # Pass 2: Owner bypasses allow-list restrictions unless explicitly denied above.
        if owner_principal and ctx.principal == owner_principal:
            return True, "owner", "owner"
        # Pass 3: Matching allow-list rules must permit caller.
        for rule in self.rules:
            if rule.target == target and rule.matches(raw_value, normalized_path=normalized_path):
                if not rule.permits(ctx, owner_principal=owner_principal, log_type=log_type):
                    return False, rule.on_deny, f"{rule.label}:not_permitted"
        # Pass 4: Sensitivity clearance floor.
        if ctx.clearance_rank < SENSITIVITY_RANK[sensitivity]:
            return False, self.default_on_deny, f"clearance_below:{sensitivity}"
        return True, "allowed", "policy:default"

    def can_view_uri(
        self,
        uri: str,
        sensitivity: str,
        ctx: AccessContext,
        *,
        owner_principal: str | None = None,
        op_path: str | None = None,
        log_type: str | None = None,
    ) -> tuple[bool, str]:
        norm = op_path or OperationUri.parse(uri).op_path
        ok, action, _ = self._evaluate(
            target="uri",
            raw_value=uri,
            normalized_path=norm,
            sensitivity=sensitivity,
            ctx=ctx,
            owner_principal=owner_principal,
            log_type=log_type,
        )
        return ok, action

    def can_view_urn(
        self,
        urn: str,
        sensitivity: str,
        ctx: AccessContext,
        *,
        owner_principal: str | None = None,
        res_path: str | None = None,
        log_type: str | None = None,
    ) -> tuple[bool, str]:
        norm = res_path or res_prefix_path(urn)
        ok, action, _ = self._evaluate(
            target="urn",
            raw_value=urn,
            normalized_path=norm,
            sensitivity=sensitivity,
            ctx=ctx,
            owner_principal=owner_principal,
            log_type=log_type,
        )
        return ok, action

    def can_view_url(
        self,
        url: str,
        sensitivity: str,
        ctx: AccessContext,
        *,
        owner_principal: str | None = None,
        url_path: str | None = None,
        log_type: str | None = None,
    ) -> tuple[bool, str]:
        """Return visibility for a URL service entry.

        A URL entry publishes where a service lives, so it is subject to the same deny
        rules, owner bypass and clearance floor as URI and URN targets. Without this a
        `secret` endpoint was returned to any caller whose clearance only reached
        `internal`, because the registry ACL covered `uri` and `urn` kinds only.
        """
        ok, action, _ = self._evaluate(
            target="url",
            raw_value=url,
            normalized_path=url_path or url,
            sensitivity=sensitivity,
            ctx=ctx,
            owner_principal=owner_principal,
            log_type=log_type,
        )
        return ok, action

    def audit_operation_access(
        self,
        uri: str,
        sensitivity: str,
        ctx: AccessContext,
        *,
        owner_principal: str | None = None,
        action: str = "execute",
        target_kind: str = "soa",
        commissioned_by: str | None = None,
        run_id: str | None = None,
        at_us: int | None = None,
    ) -> tuple[bool, str]:
        norm = OperationUri.parse(uri).op_path
        ok, mode, rule_reason = self._evaluate(
            target="uri",
            raw_value=uri,
            normalized_path=norm,
            sensitivity=sensitivity,
            ctx=ctx,
            owner_principal=owner_principal,
        )
        self._emit_audit(
            ctx,
            target_kind=target_kind,
            target_ref=uri if ok else _redacted_token("uri", uri),
            target_path=norm,
            action=action,
            decision="ALLOW" if ok else "DENY",
            matched_rule=rule_reason.split(":", 1)[0],
            reason=rule_reason,
            commissioned_by=commissioned_by,
            run_id=run_id,
            at_us=at_us,
        )
        return ok, mode

    def check_event_row(
        self,
        ctx: AccessContext,
        *,
        uri_raw: str,
        uri_service: str,
        op_path: str,
        log_type: str,
        sensitivity: str,
        owner_principal: str | None,
        urn_refs: Iterable[tuple[str, str, str]],
    ) -> tuple[bool, bool, str, str]:
        """Evaluate row visibility and URI redaction without full record deserialization."""
        allowed_uri, uri_action = self.can_view_uri(
            uri_raw,
            sensitivity,
            ctx,
            owner_principal=owner_principal,
            op_path=op_path,
            log_type=log_type,
        )
        if not allowed_uri and uri_action == "drop":
            return False, False, "", ""

        event_rank = SENSITIVITY_RANK[sensitivity]
        for urn, res_path, ref_sens in urn_refs:
            eff_sens = ref_sens if SENSITIVITY_RANK[ref_sens] >= event_rank else sensitivity
            ok, action = self.can_view_urn(
                urn,
                eff_sens,
                ctx,
                owner_principal=owner_principal,
                res_path=res_path or None,
                log_type=log_type,
            )
            if not ok and action == "drop":
                return False, False, "", ""

        if allowed_uri:
            return True, True, uri_raw, uri_service
        return True, False, _redacted_token("uri", uri_raw), "[redacted]"

    def project_record(self, record: UrtEventRecord, ctx: AccessContext) -> dict[str, Any] | None:
        """Return a security-filtered dict for ``ctx``, or ``None`` if row must be dropped."""
        allowed_uri, uri_action = self.can_view_uri(
            record.uri.raw,
            record.sensitivity,
            ctx,
            owner_principal=record.owner_principal,
            op_path=record.op_path,
            log_type=record.log_type,
        )
        if not allowed_uri and uri_action == "drop":
            return None

        redacted_fields: list[str] = []
        if not allowed_uri:
            redacted_fields.append("uri")

        def filter_refs(refs: tuple[DataRef, ...], field_name: str) -> list[dict[str, Any]] | None:
            projected: list[dict[str, Any]] = []
            for ref in refs:
                eff_sens = (
                    ref.sensitivity
                    if SENSITIVITY_RANK[ref.sensitivity] >= SENSITIVITY_RANK[record.sensitivity]
                    else record.sensitivity
                )
                ok, action = self.can_view_urn(
                    ref.urn,
                    eff_sens,
                    ctx,
                    owner_principal=record.owner_principal,
                    res_path=ref.res_path,
                    log_type=record.log_type,
                )
                if ok:
                    projected.append(ref.to_dict())
                elif action == "drop":
                    return None
                else:
                    redacted_fields.append(field_name)
                    projected.append(
                        {
                            "urn": _redacted_token("urn", ref.urn),
                            "res_path": "res/redacted",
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

        # Skip ref serialization and raw DSL rendering when overridden below.
        data = record.to_dict(include_refs=False, include_dsl=not redacted_fields)
        if not allowed_uri:
            redacted_uri = _redacted_token("uri", record.uri.raw)
            data["uri"] = {
                "raw": redacted_uri,
                "op_path": "op/redacted",
                "scheme": record.uri.scheme,
                "service": "[redacted]",
                "process": "[redacted]",
                "action": "[redacted]",
                "params": {},
            }
            data["summary"] = "[redacted]"
            data["metadata"] = {}

        data["inputs"] = proj_in
        data["outputs"] = proj_out
        if redacted_fields:
            data["redacted_fields"] = sorted(set(redacted_fields))
            in_str = ", ".join(r["urn"] for r in proj_in) if proj_in else "none"
            out_str = ", ".join(r["urn"] for r in proj_out) if proj_out else "none"
            prefix = "PLAN" if record.kind == "intent" else "CONTRACT" if record.kind == "contract" else "LOG"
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
