"""Tests for proc://uribus/scope/standards/propose, auto-apply gate, and org conformal inheritance."""
from __future__ import annotations

from contextlib import closing
from pathlib import Path

from tests.support import access_context
from urtlog import ServicePermissionEngine, UnifiedRegistry, UrtLogStore, UrtServiceFacade, UrnVault
from urtlog.uribus_scope_standards import (
    SCOPE_STANDARDS_PROPOSAL_SCHEMA,
    propose_scope_standard_adaptation,
    resolve_conformal_calibration,
    resolve_effective_scope_standards,
    scope_tier,
    upsert_scope_standards,
)
from urtlog.uribus_ticket_preprocess import (
    SCOPE_PREPROCESS_URIBUS_HANDLERS,
    SCOPE_STANDARDS_GET,
    SCOPE_STANDARDS_PROPOSE,
)


def _facade(tmp_path: Path, store: UrtLogStore, reg: UnifiedRegistry) -> UrtServiceFacade:
    return UrtServiceFacade(
        store,
        UrnVault(tmp_path / "vault"),
        reg,
        permission_engine=ServicePermissionEngine([], store=store),
    )


def test_workspace_and_user_auto_apply_requires_five_occurrences_and_singleton(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = access_context()
        assert SCOPE_STANDARDS_PROPOSE in SCOPE_PREPROCESS_URIBUS_HANDLERS
        assert SCOPE_STANDARDS_PROPOSE in set(facade.uribus_status(ctx)["handlers"])

        ws_scope = "scope://github/acme/foreign-repo/ws-1"
        patch = {"field_aliases": {"issue_key": "ticket_id"}}

        # 4 singleton occurrences must remain pending_ratification without mutating effective standards.
        last_res = None
        for idx in range(4):
            reply = facade.uribus_call(
                ctx,
                {
                    "uri": SCOPE_STANDARDS_PROPOSE,
                    "arguments": {
                        "scope_uri": ws_scope,
                        "patch": patch,
                        "conformal_set": {"set_size": 1, "escalate": False},
                        "rationale": f"hit {idx + 1}",
                    },
                },
            )
            assert reply["ok"] is True
            last_res = reply["result"]
            assert last_res["schema"] == SCOPE_STANDARDS_PROPOSAL_SCHEMA
            assert last_res["tier"] == "workspace"
            assert last_res["status"] == "pending_ratification"
            assert last_res["auto_applied"] is False
            assert last_res["occurrences"] == idx + 1
            assert last_res["grants_authority"] is False
            assert last_res["grants_merge_authority"] is False
            assert last_res["grants_lease_authority"] is False

        eff_before = facade.uribus_call(ctx, {"uri": SCOPE_STANDARDS_GET, "arguments": {"scope_uri": ws_scope}})["result"]
        assert eff_before["field_aliases"] == {}

        # Non-singleton / escalated 5th hit must still stay pending_ratification.
        escalated = facade.uribus_call(
            ctx,
            {
                "uri": SCOPE_STANDARDS_PROPOSE,
                "arguments": {
                    "scope_uri": ws_scope,
                    "patch": patch,
                    "conformal_set": {"set_size": 2, "escalate": True},
                },
            },
        )["result"]
        assert escalated["occurrences"] == 5
        assert escalated["d1_singleton"] is False
        assert escalated["status"] == "pending_ratification"
        assert escalated["auto_applied"] is False

        # Singleton 6th hit meets occurrences >= 5 and d1_singleton -> auto-applies on workspace.
        applied = facade.uribus_call(
            ctx,
            {
                "uri": SCOPE_STANDARDS_PROPOSE,
                "arguments": {
                    "scope_uri": ws_scope,
                    "patch": patch,
                    "conformal_set": {"set_size": 1, "escalate": False},
                },
            },
        )["result"]
        assert applied["status"] == "auto_applied"
        assert applied["auto_applied"] is True
        assert applied["occurrences"] == 6
        assert applied["applied_sha256"]
        assert applied["advisory_only"] is True
        assert applied["grants_authority"] is False

        eff_after = resolve_effective_scope_standards(store.conn, ws_scope)
        assert eff_after["field_aliases"]["issue_key"] == "ticket_id"
        assert ws_scope in eff_after["applied_layers"]


def test_user_tier_auto_applies_at_five_and_org_project_never_auto_apply(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store:
        user_scope = "scope://github/acme/foreign-repo/ws-1/alice"
        assert scope_tier(user_scope) == "user"
        user_res = propose_scope_standard_adaptation(
            store.conn,
            {
                "scope_uri": user_scope,
                "patch": {"state_aliases": {"triage": "open"}},
                "occurrences": 5,
                "d1_singleton": True,
            },
        )
        assert user_res["tier"] == "user"
        assert user_res["status"] == "auto_applied"
        assert user_res["auto_applied"] is True
        assert resolve_effective_scope_standards(store.conn, user_scope)["state_aliases"]["triage"] == "open"

        for parent_scope, expected_tier in (
            ("scope://github/acme", "org"),
            ("scope://github/acme/foreign-repo", "project"),
        ):
            assert scope_tier(parent_scope) == expected_tier
            res = propose_scope_standard_adaptation(
                store.conn,
                {
                    "scope_uri": parent_scope,
                    "patch": {"field_aliases": {"foreign_key": "ticket_id"}},
                    "occurrences": 12,
                    "d1_singleton": True,
                },
            )
            assert res["tier"] == expected_tier
            assert res["status"] == "pending_ratification"
            assert res["auto_applied"] is False
            assert res["applied_sha256"] == ""
            assert resolve_effective_scope_standards(store.conn, parent_scope)["field_aliases"] == {}


def test_proposal_rejects_secrets_and_safety_floor_tampering(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "reg")) as reg:
        facade = _facade(tmp_path, store, reg)
        ctx = access_context()
        ws_scope = "scope://github/acme/repo/ws"

        bad_auth = facade.uribus_call(
            ctx,
            {
                "uri": SCOPE_STANDARDS_PROPOSE,
                "arguments": {
                    "scope_uri": ws_scope,
                    "patch": {"field_aliases": {"k": "v"}},
                    "grants_merge_authority": True,
                },
            },
        )
        assert bad_auth["ok"] is False

        bad_floor = facade.uribus_call(
            ctx,
            {
                "uri": SCOPE_STANDARDS_PROPOSE,
                "arguments": {
                    "scope_uri": ws_scope,
                    "patch": {"field_aliases": {"k": "v"}},
                    "safety_floor": {"forbidden_uri_patterns": []},
                },
            },
        )
        assert bad_floor["ok"] is False

        bad_secret = facade.uribus_call(
            ctx,
            {
                "uri": SCOPE_STANDARDS_PROPOSE,
                "arguments": {
                    "scope_uri": ws_scope,
                    "patch": {"field_aliases": {"api_key": "ext_key"}},
                },
            },
        )
        assert bad_secret["ok"] is False


def test_org_conformal_cold_start_inheritance_and_alpha_tiers(tmp_path: Path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store:
        org_scope = "scope://github/acme"
        proj_scope = "scope://github/acme/new-repo"
        ws_scope = "scope://github/acme/new-repo/ws-1"

        eff_default = resolve_effective_scope_standards(store.conn, proj_scope)
        assert eff_default["conformal_policy"]["default_alpha"] == 0.10
        assert eff_default["conformal_policy"]["contract_alpha"] == 0.05
        assert eff_default["conformal_policy"]["min_calibration_samples"] == 30
        assert eff_default["conformal_policy"]["cold_start_q_hat"] == 0.35

        # No scope reaches min_calibration_samples=30 -> conservative cold_start fallback 0.35.
        cold = resolve_conformal_calibration(
            store.conn,
            ws_scope,
            calibration_scores_by_scope={org_scope: [0.1, 0.2]},
        )
        assert cold["cold_start"] is True
        assert cold["inherited_from_org"] is False
        assert cold["q_hat"] == 0.35
        assert cold["alpha"] == 0.10

        # Org has >= 30 samples; workspace inherits org quantile rather than staying at 0.35.
        org_scores = [round(0.05 + (i % 10) * 0.02, 4) for i in range(35)]
        inherited = resolve_conformal_calibration(
            store.conn,
            ws_scope,
            calibration_scores_by_scope={org_scope: org_scores, ws_scope: [0.1, 0.2]},
        )
        assert inherited["cold_start"] is False
        assert inherited["inherited_from_org"] is True
        assert inherited["source_scope_uri"] == org_scope
        assert inherited["alpha"] == 0.10
        assert inherited["sample_count"] == 35
        assert 0.0 < inherited["q_hat"] <= 0.25

        # High-stakes selects tighter contract_alpha=0.05 -> strictly >= standard quantile.
        high_stakes = resolve_conformal_calibration(
            store.conn,
            ws_scope,
            calibration_scores_by_scope={org_scope: org_scores},
            high_stakes=True,
        )
        assert high_stakes["alpha"] == 0.05
        assert high_stakes["q_hat"] >= inherited["q_hat"]

        # Disabling org inheritance forces cold-start fallback when local scope lacks 30 samples.
        upsert_scope_standards(
            store.conn,
            {
                "scope_uri": proj_scope,
                "conformal_policy": {"inherit_org_calibration": False},
            },
        )
        no_inherit = resolve_conformal_calibration(
            store.conn,
            ws_scope,
            calibration_scores_by_scope={org_scope: org_scores},
        )
        assert no_inherit["cold_start"] is True
        assert no_inherit["inherited_from_org"] is False
        assert no_inherit["q_hat"] == 0.35
