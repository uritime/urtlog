"""Unit coverage and AST CC checks for grants_from_approved_decisions helpers."""

from __future__ import annotations

import ast
from pathlib import Path
import time

from urtlog import ApprovalReceipt, ApprovalReceiptRegistry, sign_approval_receipt
from urtlog.dsl import format_utc_us
from urtlog.tellmesh_decisions import (
    _effective_grant_expiry,
    _extract_approved_route,
    _parse_approved_candidate,
    _resolve_grant_effect,
    _resolve_grant_principal,
    _verify_decision_receipt,
    grants_from_approved_decisions,
)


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


def _signed_token(now: float, key_material: str, *, principal: str = "heyasa", uri: str = "proc://heyasa/deploy/cutover") -> str:
    unsigned = ApprovalReceipt(
        receipt_id="rcpt-helper-1",
        issuer="tellmesh.com",
        principal=principal,
        grant_id="grant-1",
        uri_pattern=uri,
        effects=("deploy",),
        issued_at=format_utc_us(int((now - 10) * 1_000_000)),
        expires_at=format_utc_us(int((now + 1200) * 1_000_000)),
        risk_class="boundary",
        jti="rcpt-helper-1",
    )
    return sign_approval_receipt(unsigned, key_material).encode_token()


def test_tellmesh_decision_grant_helpers_cyclomatic_complexity_budget():
    path = Path(__file__).resolve().parents[1] / "src" / "urtlog" / "tellmesh_decisions.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    fns = {
        node.name: _cc_func(node)
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert fns["grants_from_approved_decisions"] <= 6
    for name in (
        "_first_text",
        "_effective_grant_expiry",
        "_parse_valid_route",
        "_parse_approved_candidate",
        "_resolve_grant_principal",
        "_resolve_grant_effect",
        "_verify_decision_receipt",
        "_extract_approved_route",
    ):
        assert fns[name] <= 10


def test_grant_expiry_candidate_principal_and_effect_helpers():
    now = 1_700_000_000.0
    assert _effective_grant_expiry({}, {}) is None
    assert _effective_grant_expiry({"grant_expires_at": now + 50}, {"expires_at": now + 20}) == now + 20

    assert _parse_approved_candidate("bad", now) is None
    assert _parse_approved_candidate({"status": "pending", "request_id": "r1", "approval_receipt": "rcpt_tm_1"}, now) is None
    assert _parse_approved_candidate(
        {
            "status": "approved",
            "request_id": "r1",
            "approval_receipt": "rcpt_tm_1",
            "grant_expires_at": now - 1,
            "route_grant": {"uri_pattern": "proc://a/b"},
        },
        now,
    ) is None
    assert _parse_approved_candidate(
        {
            "status": "approved",
            "request_id": "r1",
            "approval_receipt": "rcpt_tm_1",
            "plan_hash": "a" * 64,
            "grant_expires_at": now + 100,
            "route_grant": {"uri_pattern": "proc://a/b"},
        },
        now,
    ) is None

    parsed = _parse_approved_candidate(
        {
            "status": "approved",
            "request_id": "r1",
            "approval_receipt": "rcpt_tm_1",
            "grant_expires_at": now + 100,
            "route_grant": {"uri_pattern": "proc://a/b", "approval": "verified_signed_grant"},
        },
        now,
    )
    assert parsed is not None and parsed[0] == "r1" and parsed[4] == "verified_signed_grant"

    assert _resolve_grant_principal({"principal": "p2"}, {"allowed_principals": ["p1"]}, "rcpt_tm_1") == "p1"
    assert _resolve_grant_principal({"principal": "p2", "requested_by": "p3"}, {}, "rcpt_tm_1") == "p2"
    assert _resolve_grant_principal({"requested_by": "p3"}, {}, "rcpt_tm_1") == "p3"

    assert _resolve_grant_effect({"effect": "read"}, {"allowed_effects": ["deploy"]}) == "read"
    assert _resolve_grant_effect({"effect": "unknown"}, {"allowed_effects": ["read", "deploy"]}) == "deploy"
    assert _resolve_grant_effect({}, {}) == "mutating"


def test_verify_decision_receipt_and_extract_approved_route():
    now = time.time()
    key_material = "example-tellmesh-issuer-fixture-key"
    verifier = ApprovalReceiptRegistry({"tellmesh.com": key_material})
    token = _signed_token(now, key_material)
    route = {
        "grant_id": "grant-1",
        "uri_pattern": "proc://heyasa/deploy/cutover",
        "allowed_principals": ["heyasa"],
        "allowed_effects": ["deploy"],
        "approval": "verified_signed_grant",
        "expires_at": now + 600,
    }
    item = {
        "status": "approved",
        "request_id": "req-1",
        "effect": "deploy",
        "approval_receipt": token,
        "route_grant": route,
        "grant_expires_at": now + 600,
    }

    assert (
        _extract_approved_route(
            item,
            now=now,
            now_us=int(now * 1_000_000),
            default_tenant="default",
            receipt_verifier=None,
            register_receipts=False,
        )
        is None
    )
    assert not _verify_decision_receipt(
        item,
        route,
        "rcpt_tm_unsigned",
        "proc://heyasa/deploy/cutover",
        default_tenant="default",
        now_us=int(now * 1_000_000),
        receipt_verifier=verifier,
        register_receipts=False,
    )

    grants, receipts = grants_from_approved_decisions(
        [item],
        now_epoch=now,
        receipt_verifier=verifier,
        register_receipts=True,
    )
    assert receipts == {"req-1": token}
    assert len(grants) == 1
