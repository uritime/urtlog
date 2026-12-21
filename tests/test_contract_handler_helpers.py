"""Unit coverage and AST CC checks for decomposed register_contract_handlers helpers."""

from __future__ import annotations

import ast
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from urtlog import (
    AccessContext,
    ApprovalReceipt,
    ApprovalReceiptRegistry,
    CONTRACT_MANDATE_SCHEMA,
    ServicePermissionEngine,
    UnifiedRegistry,
    UrtLogStore,
    UrtServiceFacade,
    UrnVault,
    compute_mandate_digest,
    sign_approval_receipt,
)
from urtlog.contracts import (
    _clean_str,
    _handle_contract_list,
    _handle_contract_propose,
    _handle_contract_ratify,
    _handle_contract_resolve,
    _handle_contract_revoke,
    _handle_contract_usage,
    _handle_contract_verify,
    _verify_ratify_receipt,
)
from urtlog.dsl import format_utc_us, parse_utc_us


def _cc_func(node: ast.AST) -> int:
    score = 1
    for child in ast.walk(node):
        if isinstance(
            child,
            (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.IfExp, ast.Assert),
        ):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += len(child.values) - 1
        elif isinstance(child, ast.comprehension):
            score += 1 + len(child.ifs)
        elif isinstance(child, ast.match_case):
            score += 1
    return score


def _mandate(contract_id: str, eff_s: str, exp_s: str, *, grantees=("ops:runner",)) -> dict:
    return {
        "schema": CONTRACT_MANDATE_SCHEMA,
        "contract_id": contract_id,
        "scope_uri": "scope://personauth/tom/twinerd",
        "grantor": {
            "principal": "human:pa:" + ("a" * 64),
            "issuer": "https://personauth.com",
            "auth_strength": ["personauth_oidc"],
        },
        "grantees": list(grantees),
        "time_window": {"effective": eff_s, "expires": exp_s, "max_step_ttl_s": 300},
        "resources": {
            "allowed_uri_patterns": ["proc://device/twinerd-vm/docker/*"],
            "forbidden_uri_patterns": [],
            "allowed_effects": ["read", "exec"],
            "allowed_placements": ["local"],
        },
        "credentials": {"allowed_credential_refs": [], "require_operation_lease": False, "lease_ttl_s": 120},
        "rules": {
            "max_risk_class": "reversible",
            "max_calls": 4,
            "max_mutations": 1,
            "rate_limit_per_min": 4,
            "max_delegation_depth": 1,
            "allow_subdelegation": False,
            "require_plan_log_pair": True,
            "on_out_of_scope": "awaiting_human",
        },
    }


def test_contract_handler_helpers_cyclomatic_complexity_budget():
    path = Path(__file__).resolve().parents[1] / "src" / "urtlog" / "contracts.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    fns = {
        node.name: _cc_func(node)
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert fns["register_contract_handlers"] <= 3
    for name in (
        "_clean_str",
        "_handle_contract_propose",
        "_verify_ratify_receipt",
        "_handle_contract_ratify",
        "_handle_contract_resolve",
        "_handle_contract_verify",
        "_handle_contract_revoke",
        "_handle_contract_list",
        "_handle_contract_usage",
    ):
        assert fns[name] <= 10


def test_clean_str_and_contract_handler_error_and_success_paths(tmp_path: Path):
    assert _clean_str(None, "  ", " ok ") == "ok"
    assert _clean_str(None, "", default="fallback") == "fallback"

    now_us = int(datetime.now(timezone.utc).timestamp() * 1_000_000)
    eff_s = format_utc_us(now_us - 600_000_000)
    exp_s = format_utc_us(now_us + 3_600_000_000)
    mandate = _mandate("ctr_helper_1", eff_s, exp_s)
    digest = compute_mandate_digest(mandate)
    hmac_key = "example-urtlog-contract-helper-key"
    reg = ApprovalReceiptRegistry({"tellmesh-permissions": hmac_key})
    rcpt = sign_approval_receipt(
        ApprovalReceipt(
            receipt_id="rcpt_helper_01",
            issuer="tellmesh-permissions",
            principal="ops:runner",
            uri_pattern="proc://device/twinerd-vm/docker/*",
            effects=("read", "exec"),
            issued_at=eff_s,
            expires_at=exp_s,
            tenant="default",
            approved_by="human:pa:" + ("a" * 64),
            contract_id="ctr_helper_1",
            contract_digest=digest,
            scope_uri="scope://personauth/tom/twinerd",
        ),
        hmac_key,
    )

    ops_ctx = AccessContext(principal="ops:runner", roles=frozenset({"ops"}), groups=frozenset(), max_sensitivity="internal")
    stranger_ctx = AccessContext(principal="user:other", roles=frozenset({"assistant"}), groups=frozenset(), max_sensitivity="internal")
    admin_ctx = AccessContext(principal="admin:root", roles=frozenset({"admin"}), groups=frozenset(), max_sensitivity="internal")
    env = SimpleNamespace(tenant="default")

    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as ureg:
        no_ver_facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault0"), ureg)
        with pytest.raises(PermissionError, match="receipt_verifier"):
            _verify_ratify_receipt(no_ver_facade, ops_ctx, "ctr_helper_1", mandate, digest, {}, env)

        facade = UrtServiceFacade(
            store,
            UrnVault(tmp_path / "vault1"),
            ureg,
            permission_engine=ServicePermissionEngine((), store=store, receipt_verifier=reg),
            receipt_verifier=reg,
        )
        prop = _handle_contract_propose(facade, lambda _e: ops_ctx, {"mandate": mandate}, env)
        assert prop["status"] == "proposed"
        with pytest.raises(ValueError, match="already exists"):
            _handle_contract_propose(facade, lambda _e: ops_ctx, {"mandate": mandate}, env)

        with pytest.raises(ValueError, match="contract_id"):
            _handle_contract_ratify(facade, lambda _e: ops_ctx, {}, env)
        with pytest.raises(ValueError, match="not found"):
            _handle_contract_ratify(facade, lambda _e: ops_ctx, {"contract_id": "missing"}, env)
        with pytest.raises(PermissionError):
            _handle_contract_ratify(facade, lambda _e: ops_ctx, {"contract_id": "ctr_helper_1"}, env)

        rat = _handle_contract_ratify(facade, lambda _e: ops_ctx, {"contract_id": "ctr_helper_1", "approval_receipt": rcpt}, env)
        assert rat["status"] == "active"

        assert _handle_contract_resolve(facade, {"contract_id": "missing"})["found"] is False
        assert _handle_contract_resolve(facade, {"contract_id": "ctr_helper_1"})["found"] is True

        verified = _handle_contract_verify(
            facade,
            lambda _e: admin_ctx,
            {
                "contract_id": "ctr_helper_1",
                "actor": "ops:runner",
                "uri": "proc://device/twinerd-vm/docker/ps",
                "effect": "read",
                "approval_receipt": rcpt,
                "consume": True,
            },
            env,
        )
        assert verified["allowed"] is True
        assert _handle_contract_usage(facade, {"contract_id": "missing"})["found"] is False
        usage = _handle_contract_usage(facade, {"contract_id": "ctr_helper_1"})
        assert usage["remaining_calls"] == 3 and usage["remaining_mutations"] == 1
        assert _handle_contract_list(facade, {"status": "active"})["count"] == 1

        with pytest.raises(ValueError, match="not found"):
            _handle_contract_revoke(facade, lambda _e: ops_ctx, {"contract_id": "missing"}, env)
        with pytest.raises(PermissionError, match="only grantor"):
            _handle_contract_revoke(facade, lambda _e: stranger_ctx, {"contract_id": "ctr_helper_1"}, env)

        rev = _handle_contract_revoke(facade, lambda _e: ops_ctx, {"contract_id": "ctr_helper_1", "reason": "done"}, env)
        assert rev["status"] == "revoked"
        assert reg.is_revoked("rcpt_helper_01") is True
