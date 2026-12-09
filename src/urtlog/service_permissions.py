"""Fail-closed service, code-service, and device permission base shared across URTLog, UriBus, and TellMesh."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import fnmatch
import hashlib
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import urlsplit

from .dsl import OperationUri, VALID_SENSITIVITIES, time_prefix_path
from .mesh_comm import CommandEnvelope
from .security_acl import AccessAuditEntry, AccessContext, SENSITIVITY_RANK, SecurityPolicy, _redacted_token

SERVICE_PERMISSION_SCHEMA = "uritime.urtlog.service-permission/v1"
VALID_SUBJECT_KINDS = frozenset({"service", "code_service", "device"})
VALID_EFFECT_CLASSES = frozenset({"read", "write", "exec", "actuate", "deploy"})
MUTATING_EFFECTS = frozenset({"write", "exec", "actuate", "deploy"})
VALID_PLACEMENTS = frozenset({"local", "lan", "mesh", "cloud"})
VALID_PLACEMENT_MODES = frozenset({"any", "local-only"})
VALID_APPROVAL_MODES = frozenset({"optional", "required", "never"})
DEFAULT_DEVICE_SCHEMES = frozenset(
    {"device", "dev", "lan", "audio", "gpu", "ipp", "stepper", "kvm", "rdp", "him", "cam", "gpio", "serial", "usb", "tellmesh"}
)
DEFAULT_CODE_SERVICE_SCHEMES = frozenset({"code", "pack", "sandbox", "worker", "fn"})


def _now_us() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1_000_000)


def _as_number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _parse_uri_parts(uri: str) -> tuple[str, str]:
    text = uri.strip()
    if not text:
        raise ValueError("uri must be a non-empty string")
    try:
        parsed = OperationUri.parse(text)
        return parsed.scheme, parsed.op_path
    except ValueError:
        split = urlsplit(text)
        scheme = (split.scheme or "proc").lower()
        segs = [s for s in (split.netloc, *split.path.split("/")) if s]
        return scheme, "op/" + "/".join([scheme, *(s.lower().strip("-") or "_" for s in segs)])


def infer_subject_kind(uri: str) -> str:
    """Classify an operation URI by scheme into `device`, `code_service`, or `service`."""
    scheme, op_path = _parse_uri_parts(uri)
    if scheme in DEFAULT_DEVICE_SCHEMES or op_path.startswith("op/proc/device/"):
        return "device"
    if scheme in DEFAULT_CODE_SERVICE_SCHEMES or op_path.startswith("op/proc/code/"):
        return "code_service"
    return "service"


@dataclass(frozen=True)
class NumericLimit:
    """Inclusive numeric lower/upper bounds for an operation payload field."""

    min_value: float | None = None
    max_value: float | None = None

    def check(self, key: str, value: Any) -> str | None:
        num = _as_number(value)
        if num is None:
            return f"{key}={value!r} is not numeric"
        if self.min_value is not None and num < self.min_value:
            return f"{key}={num} is below min={self.min_value}"
        if self.max_value is not None and num > self.max_value:
            return f"{key}={num} exceeds max={self.max_value}"
        return None


def parse_uriguard_limits(operations_cfg: Mapping[str, Any] | None) -> tuple[tuple[str, NumericLimit], ...]:
    """Normalize TellMesh uriguard `max`/`min`, per-field `{min, max}`, or `min_`/`max_` dicts."""
    if not operations_cfg:
        return ()
    bounds: dict[str, list[float | None]] = {}

    def _set(field_name: str, kind: str, raw: Any) -> None:
        val = _as_number(raw)
        if val is not None and field_name:
            bounds.setdefault(field_name, [None, None])[0 if kind == "min" else 1] = val

    for key, val in operations_cfg.items():
        if key in {"min", "max"} and isinstance(val, Mapping):
            for fname, bval in val.items():
                _set(str(fname), key, bval)
        elif isinstance(val, Mapping):
            for kind in ("min", "max"):
                if kind in val:
                    _set(str(key), kind, val.get(kind))
        elif isinstance(key, str) and (key.startswith("min_") or key.startswith("max_")) and len(key) > 4:
            _set(key[4:], key[:3], val)
    return tuple((k, NumericLimit(min_value=v[0], max_value=v[1])) for k, v in sorted(bounds.items()))


@dataclass(frozen=True)
class ShellGuardPolicy:
    """Allowlist prefix + denylist substring guard for `code_service` shell execution."""

    allow_prefixes: tuple[str, ...] = ()
    deny_patterns: tuple[str, ...] = ()

    def check(self, command: Any) -> str | None:
        if not isinstance(command, str) or not command.strip():
            return "command must be a non-empty string"
        text = command.strip()
        lowered = text.lower()
        for pat in self.deny_patterns:
            if pat and pat.lower() in lowered:
                return f"command matches denied pattern {pat!r}"
        if self.allow_prefixes and not any(text.startswith(p) for p in self.allow_prefixes if p):
            return "command does not match any allowed prefix"
        return None


@dataclass(frozen=True)
class CapabilityGrant:
    """Declarative grant binding caller membership, effect classes, placement, and safety limits."""

    grant_id: str
    subject_kind: str
    uri_pattern: str
    allowed_effects: frozenset[str] = frozenset({"read"})
    allowed_principals: frozenset[str] = frozenset()
    allowed_roles: frozenset[str] = frozenset()
    allowed_groups: frozenset[str] = frozenset()
    allowed_schemes: frozenset[str] | None = None
    denied_schemes: frozenset[str] = frozenset()
    sensitivity: str = "internal"
    placement_mode: str | None = None
    allow_cloud: bool = False
    require_approval_for_mutating: bool | None = None
    require_lease_for_mutating: bool = False
    require_trusted_node: bool = False
    numeric_limits: tuple[tuple[str, NumericLimit], ...] = ()
    shell_policy: ShellGuardPolicy | None = None
    tenant: str | None = None
    approval: str = "optional"

    def __post_init__(self) -> None:
        if not self.grant_id or not self.grant_id.strip():
            raise ValueError("grant_id must be a non-empty string")
        if self.subject_kind not in VALID_SUBJECT_KINDS:
            raise ValueError(f"invalid subject_kind: {self.subject_kind}")
        if not self.uri_pattern or not self.uri_pattern.strip():
            raise ValueError("uri_pattern must be a non-empty string")
        unknown_effects = set(self.allowed_effects) - VALID_EFFECT_CLASSES
        if unknown_effects:
            raise ValueError(f"invalid allowed_effects: {sorted(unknown_effects)}")
        if self.sensitivity not in VALID_SENSITIVITIES:
            raise ValueError(f"invalid sensitivity: {self.sensitivity}")
        if self.placement_mode is not None and self.placement_mode not in VALID_PLACEMENT_MODES:
            raise ValueError(f"invalid placement_mode: {self.placement_mode}")
        if self.approval not in VALID_APPROVAL_MODES:
            raise ValueError(f"invalid approval mode: {self.approval}")
        if "*" in self.allowed_roles:
            # `permits_caller` used to treat "*" as "every caller passes", so a grant
            # nobody widened could authorize anyone (profile `forbidWildcardRoles`).
            raise ValueError("CapabilityGrant forbids the wildcard role '*' in allowed_roles")

    @property
    def effective_placement_mode(self) -> str:
        return self.placement_mode if self.placement_mode is not None else (
            "local-only" if self.subject_kind == "device" else "any"
        )

    @property
    def effective_require_approval_for_mutating(self) -> bool:
        return bool(self.require_approval_for_mutating) if self.require_approval_for_mutating is not None else (
            self.subject_kind in {"device", "code_service"}
        )

    def matches_uri(self, uri: str) -> bool:
        return fnmatch.fnmatchcase(uri, self.uri_pattern)

    def permits_caller(self, ctx: AccessContext, *, owner_principal: str | None = None) -> bool:
        if owner_principal and ctx.principal == owner_principal:
            return True
        return bool(
            ctx.principal in self.allowed_principals
            or (self.allowed_roles and not self.allowed_roles.isdisjoint(ctx.roles))
            or (self.allowed_groups and not self.allowed_groups.isdisjoint(ctx.groups))
        )


@dataclass(frozen=True)
class PermissionRequest:
    """Normalized execution permission request for a service, code-service, or device target."""

    uri: str
    subject_kind: str
    effect: str = "read"
    payload: Mapping[str, Any] = field(default_factory=dict)
    placement: str = "local"
    approved: bool = False
    approval_receipt: str | None = None
    lease_ref: str | None = None
    trusted_node: bool = False
    tenant: str = "default"
    sensitivity: str | None = None
    owner_principal: str | None = None
    run_id: str | None = None
    commissioned_by: str | None = None
    verify_payload_hash: bool = True

    def __post_init__(self) -> None:
        if not self.uri or not self.uri.strip():
            raise ValueError("uri must be a non-empty string")
        if self.subject_kind not in VALID_SUBJECT_KINDS:
            raise ValueError(f"invalid subject_kind: {self.subject_kind}")
        if self.effect not in VALID_EFFECT_CLASSES:
            raise ValueError(f"invalid effect: {self.effect}")
        if self.placement not in VALID_PLACEMENTS:
            raise ValueError(f"invalid placement: {self.placement}")
        if self.sensitivity is not None and self.sensitivity not in VALID_SENSITIVITIES:
            raise ValueError(f"invalid sensitivity: {self.sensitivity}")


@dataclass(frozen=True)
class PermissionDecision:
    """Deterministic authorization decision plus linked audit trail reference."""

    allowed: bool
    reason_code: str
    reason: str
    subject_kind: str
    effect: str
    uri: str
    matched_grant: str | None = None
    requires_approval: bool = False
    audit_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SERVICE_PERMISSION_SCHEMA,
            "allowed": self.allowed,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "subject_kind": self.subject_kind,
            "effect": self.effect,
            "uri": self.uri,
            "matched_grant": self.matched_grant,
            "requires_approval": self.requires_approval,
            "audit_id": self.audit_id,
        }


class ServicePermissionEngine:
    """Fail-closed authorization evaluator unifying SecurityPolicy ACLs, grants, limits, and audits."""

    def __init__(
        self,
        grants: Iterable[CapabilityGrant] = (),
        *,
        security_policy: SecurityPolicy | None = None,
        store: Any | None = None,
        audit_sink: Callable[[AccessAuditEntry], None] | None = None,
        receipt_verifier: Any | None = None,
    ) -> None:
        self.grants: tuple[CapabilityGrant, ...] = tuple(grants)
        self.security_policy = security_policy or SecurityPolicy()
        self.store = store
        self.audit_sink = audit_sink
        self.receipt_verifier = receipt_verifier

    def _check_approval(
        self, ctx: AccessContext, req: PermissionRequest, *, grant_id: str | None = None
    ) -> tuple[bool, str, str]:
        receipt_text = (req.approval_receipt or "").strip() if isinstance(req.approval_receipt, str) else req.approval_receipt
        if self.receipt_verifier is None:
            if req.approved or bool(receipt_text):
                return True, "allowed", "approval provided"
            return False, "approval_required", f"explicit approval required for {req.effect}"
        if not receipt_text:
            return (
                False,
                "approval_receipt_required",
                f"signed approval_receipt required for {req.effect} (bare approved=True rejected)",
            )
        from .uribus_domain_routes import verify_proc_device_receipt

        result = verify_proc_device_receipt(
            self.receipt_verifier,
            receipt_text,
            principal=ctx.principal,
            uri=req.uri,
            effect=req.effect,
            arguments=req.payload if req.verify_payload_hash else None,
            tenant=req.tenant,
            subject_kind=req.subject_kind,
            grant_id=grant_id,
            consume=False,
        )
        return result.valid, result.reason_code, result.reason

    def _record_audit(
        self, ctx: AccessContext, *, request: PermissionRequest, op_path: str, allowed: bool, matched_rule: str, reason: str
    ) -> str:
        ts = _now_us()
        decision_str = "ALLOW" if allowed else "DENY"
        basis = f"{ts}|{ctx.principal}|{request.subject_kind}|{op_path}|{request.effect}|{decision_str}|{matched_rule}|{reason}"
        audit_id = f"aud-{hashlib.sha256(basis.encode('utf-8')).hexdigest()[:16]}"
        entry = AccessAuditEntry(
            audit_id=audit_id, at_us=ts, time_path=time_prefix_path(ts),
            accessor=ctx.principal, accessor_groups=tuple(sorted(ctx.groups)), accessor_roles=tuple(sorted(ctx.roles)),
            target_kind=request.subject_kind, target_ref=request.uri if allowed else _redacted_token("uri", request.uri),
            target_path=op_path, action=request.effect, decision=decision_str, matched_rule=matched_rule,
            reason=reason, commissioned_by=request.commissioned_by, run_id=request.run_id,
        )
        sinks = (
            (self.audit_sink,)
            if self.audit_sink is self.security_policy.audit_sink
            else (self.audit_sink, self.security_policy.audit_sink)
        )
        for sink in sinks:
            if sink is not None:
                sink(entry)
        if self.store is not None and hasattr(self.store, "record_audit"):
            self.store.record_audit(entry)
        return audit_id

    def _deny(
        self, ctx: AccessContext, req: PermissionRequest, *, op_path: str, reason_code: str,
        reason: str, matched_grant: str | None = None, requires_approval: bool = False,
    ) -> PermissionDecision:
        audit_id = self._record_audit(
            ctx, request=req, op_path=op_path, allowed=False,
            matched_rule=matched_grant or reason_code, reason=f"{reason_code}:{reason}",
        )
        return PermissionDecision(
            allowed=False, reason_code=reason_code, reason=reason, subject_kind=req.subject_kind,
            effect=req.effect, uri=req.uri, matched_grant=matched_grant,
            requires_approval=requires_approval, audit_id=audit_id,
        )

    def _evaluate_grant(
        self, grant: CapabilityGrant, ctx: AccessContext, req: PermissionRequest, *, scheme: str, op_path: str
    ) -> tuple[bool, str, str, bool]:
        if grant.allowed_schemes is not None and scheme not in grant.allowed_schemes:
            return False, "scheme_denied", f"scheme {scheme!r} is not in allowed_schemes", False
        if grant.tenant and grant.tenant != req.tenant:
            return False, "tenant_mismatch", f"grant tenant {grant.tenant!r} != {req.tenant!r}", False
        if not grant.permits_caller(ctx, owner_principal=req.owner_principal):
            return False, "principal_not_permitted", f"caller {ctx.principal!r} lacks grant membership", False
        if req.effect not in grant.allowed_effects:
            return False, "effect_not_allowed", f"effect {req.effect!r} not allowed by {grant.grant_id}", False
        if grant.effective_placement_mode == "local-only" and req.placement == "cloud" and not grant.allow_cloud:
            return False, "placement_local_only", "cloud placement denied by local-only policy", False
        if grant.require_trusted_node and not req.trusted_node:
            return False, "untrusted_node", f"grant {grant.grant_id} requires a trusted node", False
        if req.effect in MUTATING_EFFECTS:
            needs_approval = grant.approval == "required" or grant.effective_require_approval_for_mutating
            if needs_approval:
                app_ok, app_code, app_reason = self._check_approval(ctx, req, grant_id=grant.grant_id)
                if not app_ok:
                    return False, app_code, app_reason, True
            if grant.require_lease_for_mutating and not (req.lease_ref or "").strip():
                return False, "lease_required", f"lease_ref required for mutating {req.subject_kind} effect", False
        for param_name, limit in grant.numeric_limits:
            if param_name in req.payload and (err := limit.check(param_name, req.payload[param_name])) is not None:
                return False, "param_limit_exceeded", err, False
        if grant.shell_policy is not None and ("command" in req.payload or "cmd" in req.payload or req.effect == "exec"):
            raw_cmd = req.payload["command"] if "command" in req.payload else req.payload.get("cmd")
            if (err := grant.shell_policy.check(raw_cmd)) is not None:
                return False, "shell_denied", err, False
        eff_sens = (
            req.sensitivity
            if req.sensitivity and SENSITIVITY_RANK[req.sensitivity] > SENSITIVITY_RANK[grant.sensitivity]
            else grant.sensitivity
        )
        sec_ok, _, sec_reason = self.security_policy._evaluate(
            target="uri", raw_value=req.uri, normalized_path=op_path, sensitivity=eff_sens, ctx=ctx,
            owner_principal=req.owner_principal,
        )
        if not sec_ok:
            return False, "security_policy_denied", sec_reason, False
        return True, "allowed", f"allowed by {grant.grant_id}", False

    def _evaluate_registered_receipt(
        self,
        ctx: AccessContext,
        request: PermissionRequest,
        *,
        op_path: str,
    ) -> PermissionDecision | None:
        if self.receipt_verifier is None:
            return None
        candidate: str | None = None
        if isinstance(request.approval_receipt, str) and request.approval_receipt.strip():
            candidate = request.approval_receipt.strip()
        elif hasattr(self.receipt_verifier, "find_matching_registered_token"):
            candidate = self.receipt_verifier.find_matching_registered_token(
                principal=ctx.principal,
                uri=request.uri,
                effect=request.effect,
                tenant=request.tenant,
                subject_kind=request.subject_kind,
                payload=request.payload,
            )
        if not candidate:
            return None
        sec_ok, _, _ = self.security_policy._evaluate(
            target="uri",
            raw_value=request.uri,
            normalized_path=op_path,
            sensitivity=request.sensitivity or "internal",
            ctx=ctx,
            owner_principal=request.owner_principal,
        )
        if not sec_ok:
            return None
        ver = self.receipt_verifier.verify_for_request(
            candidate,
            principal=ctx.principal,
            uri=request.uri,
            effect=request.effect,
            tenant=request.tenant,
            subject_kind=request.subject_kind,
            payload=request.payload,
            consume=False,
        )
        if not ver.valid or ver.receipt is None:
            return None
        grant_ref = f"receipt:{ver.receipt.receipt_id}"
        reason = f"allowed by registered receipt {ver.receipt.receipt_id}"
        audit_id = self._record_audit(
            ctx,
            request=request,
            op_path=op_path,
            allowed=True,
            matched_rule=grant_ref,
            reason=reason,
        )
        return PermissionDecision(
            allowed=True,
            reason_code="allowed",
            reason=reason,
            subject_kind=request.subject_kind,
            effect=request.effect,
            uri=request.uri,
            matched_grant=grant_ref,
            requires_approval=False,
            audit_id=audit_id,
        )

    def evaluate(self, ctx: AccessContext, request: PermissionRequest) -> PermissionDecision:
        """Evaluate a PermissionRequest against grants and SecurityPolicy (fail-closed)."""
        scheme, op_path = _parse_uri_parts(request.uri)
        matching = [g for g in self.grants if g.subject_kind == request.subject_kind and g.matches_uri(request.uri)]
        if not matching:
            receipt_dec = self._evaluate_registered_receipt(ctx, request, op_path=op_path)
            if receipt_dec is not None:
                return receipt_dec
            return self._deny(
                ctx, request, op_path=op_path, reason_code="no_matching_grant",
                reason=f"no capability grant matches {request.subject_kind} {request.uri!r}",
            )
        for grant in matching:
            if grant.approval == "never":
                return self._deny(
                    ctx, request, op_path=op_path, reason_code="approval_never",
                    reason=f"grant {grant.grant_id} marks approval=never", matched_grant=grant.grant_id,
                )
            if scheme in grant.denied_schemes:
                return self._deny(
                    ctx, request, op_path=op_path, reason_code="scheme_denied",
                    reason=f"scheme {scheme!r} denied by {grant.grant_id}", matched_grant=grant.grant_id,
                )
        sec_ok, _, sec_reason = self.security_policy._evaluate(
            target="uri", raw_value=request.uri, normalized_path=op_path,
            sensitivity=request.sensitivity or "public", ctx=ctx, owner_principal=request.owner_principal,
        )
        if not sec_ok:
            return self._deny(ctx, request, op_path=op_path, reason_code="security_policy_denied", reason=sec_reason)

        best_failure: tuple[str, str, str, bool] | None = None
        for grant in matching:
            ok, code, reason, req_approval = self._evaluate_grant(grant, ctx, request, scheme=scheme, op_path=op_path)
            if ok and code == "allowed":
                audit_id = self._record_audit(
                    ctx, request=request, op_path=op_path, allowed=True, matched_rule=grant.grant_id, reason=reason,
                )
                return PermissionDecision(
                    allowed=True, reason_code="allowed", reason=reason, subject_kind=request.subject_kind,
                    effect=request.effect, uri=request.uri, matched_grant=grant.grant_id,
                    requires_approval=False, audit_id=audit_id,
                )
            if best_failure is None or req_approval:
                best_failure = (code, reason, grant.grant_id, req_approval)

        code, reason, grant_id, req_approval = best_failure or ("no_matching_grant", "denied", "", False)
        if code in {"no_matching_grant", "principal_not_permitted", "approval_receipt_required"}:
            receipt_dec = self._evaluate_registered_receipt(ctx, request, op_path=op_path)
            if receipt_dec is not None:
                return receipt_dec
        return self._deny(
            ctx, request, op_path=op_path, reason_code=code, reason=reason,
            matched_grant=grant_id or None, requires_approval=req_approval,
        )

    def evaluate_tellmesh_envelope(
        self, ctx: AccessContext, *, uri: str, payload: Mapping[str, Any] | None = None,
        context: Mapping[str, Any] | None = None, side_effects: bool = False, approval: str = "optional",
        subject_kind: str | None = None, owner_principal: str | None = None,
    ) -> PermissionDecision:
        """Adapt TellMesh `uricontrol` route metadata + context dicts to ServicePermissionEngine."""
        ctx_map = dict(context or {})
        kind = subject_kind or infer_subject_kind(uri)
        effect = "read" if not side_effects else (
            "actuate" if kind == "device" else ("exec" if kind == "code_service" else "write")
        )
        env_name = str(ctx_map.get("environment") or "").strip().lower()
        placement = str(ctx_map.get("placement") or ("cloud" if env_name == "cloud" else "local")).strip().lower()
        approved = bool(ctx_map.get("approved"))
        receipt = str(ctx_map.get("approval_receipt") or "").strip() or None
        req = PermissionRequest(
            uri=uri, subject_kind=kind, effect=effect, payload=dict(payload or {}), placement=placement,
            approved=approved, approval_receipt=receipt,
            lease_ref=str(ctx_map.get("lease_ref") or "").strip() or None,
            trusted_node=bool(ctx_map.get("trusted_node", False)),
            tenant=str(ctx_map.get("tenant") or "default").strip() or "default",
            owner_principal=owner_principal, run_id=ctx_map.get("run_id"), commissioned_by=ctx_map.get("commissioned_by"),
        )
        _, op_path = _parse_uri_parts(uri)
        if approval == "never":
            return self._deny(ctx, req, op_path=op_path, reason_code="approval_never", reason="route marks approval=never")
        if approval == "required" and side_effects:
            app_ok, app_code, app_reason = self._check_approval(ctx, req)
            if not app_ok:
                return self._deny(
                    ctx, req, op_path=op_path, reason_code=app_code,
                    reason=app_reason, requires_approval=True,
                )
        return self.evaluate(ctx, req)


def register_service_permission_handler(
    bus: Any,
    engine: ServicePermissionEngine,
    *,
    uri: str = "proc://uribus/permissions/evaluate",
    allowed_roles: tuple[str, ...] = ("assistant", "ops", "admin", "node", "system"),
    ctx_resolver: Callable[[CommandEnvelope], AccessContext] | None = None,
) -> None:
    """Register a UriBus permission-evaluation handler (never trusting caller identity from args)."""

    def _default_ctx(env: CommandEnvelope) -> AccessContext:
        return AccessContext(
            principal=env.actor, roles=frozenset({"assistant"}), groups=frozenset(), max_sensitivity="internal",
        )

    resolver = ctx_resolver or _default_ctx

    def _handle(args: dict[str, Any], env: CommandEnvelope) -> dict[str, Any]:
        ctx = resolver(env)
        target_uri = str(args.get("uri") or "").strip()
        kind = str(args.get("subject_kind") or "").strip() or infer_subject_kind(target_uri)
        req = PermissionRequest(
            uri=target_uri, subject_kind=kind, effect=str(args.get("effect") or "read").strip(),
            payload=args.get("payload") if isinstance(args.get("payload"), Mapping) else {},
            placement=str(args.get("placement") or "local").strip(),
            approved=bool(args.get("approved", False)), approval_receipt=args.get("approval_receipt"),
            lease_ref=args.get("lease_ref"), trusted_node=bool(args.get("trusted_node", False)),
            tenant=str(args.get("tenant") or env.tenant or "default"), sensitivity=args.get("sensitivity"),
            owner_principal=args.get("owner_principal"),
            run_id=getattr(env, "correlation_id", None) or getattr(env, "command_id", None),
            commissioned_by=env.actor,
        )
        return engine.evaluate(ctx, req).to_dict()

    bus.register_handler(uri, _handle, allowed_roles=allowed_roles, sensitivity="internal")


__all__ = [
    "CapabilityGrant", "DEFAULT_CODE_SERVICE_SCHEMES", "DEFAULT_DEVICE_SCHEMES", "MUTATING_EFFECTS",
    "NumericLimit", "PermissionDecision", "PermissionRequest", "SERVICE_PERMISSION_SCHEMA",
    "ServicePermissionEngine", "ShellGuardPolicy", "VALID_APPROVAL_MODES", "VALID_EFFECT_CLASSES",
    "VALID_PLACEMENTS", "VALID_PLACEMENT_MODES", "VALID_SUBJECT_KINDS", "infer_subject_kind",
    "parse_uriguard_limits", "register_service_permission_handler",
]
