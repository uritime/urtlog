"""Isolated end-to-end canary tests for controlled URI selection and execution (PLF-29700)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
from unittest import mock

import pytest

from urtlog.adapters import PolyglotUriCatalog
from urtlog.decision import UrtDecisionAdvisor
from urtlog.dsl import Custody, DataRef, OperationUri, UrtEventRecord, UrtTime, parse_utc_us
from urtlog.executor import UrtExecutor
from urtlog.poa_catalog import ISSUER, SCHEMA
from urtlog.sdk import UrtClient
from urtlog.security import AccessContext, AclRule, SecurityPolicy, UrnVault


def _signed_snapshot(
    declarations: list[dict[str, object]],
    *,
    offset_start_s: int = -10,
    offset_end_s: int = 180,
) -> dict[str, object]:
    now = datetime.now(timezone.utc)
    contract = {"schema": SCHEMA, "issuer": ISSUER, "declarations": declarations}
    body = json.dumps(contract, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return {
        **contract,
        "revision": "sha256:" + sha256(body.encode("utf-8")).hexdigest(),
        "issued_at": (now + timedelta(seconds=offset_start_s)).isoformat(),
        "expires_at": (now + timedelta(seconds=offset_end_s)).isoformat(),
    }


def _seed_snapshot(client: UrtClient, declarations: list[dict[str, object]], **window: int) -> str:
    payload = _signed_snapshot(declarations, **window)
    with mock.patch("urtlog.registry.fetch_poa_catalog", return_value=payload):
        return client.registry.refresh_poa_catalog()


def _write_descriptor(tmp_path: Path, entry_name: str, operations: list[dict[str, object]]) -> Path:
    entry = tmp_path / entry_name
    entry.write_text("def run():\n    return {'ok': True}\n", encoding="utf-8")
    desc = tmp_path / f"{entry_name}.json"
    desc.write_text(
        json.dumps(
            {
                "schema": "uritime.urtlog.advisory-bindings/v1",
                "operations": [{**op, "entry": entry.name} if "entry" not in op else op for op in operations],
            }
        ),
        encoding="utf-8",
    )
    return desc


def test_canary_happy_path_advisory_admission_execute_once_and_restart_idempotency(tmp_path: Path) -> None:
    calls: list[dict[str, object]] = []
    op_uri = "proc://heyasa/backlog/observe/v1"
    decls = [
        {
            "uri": op_uri,
            "system": "heyasa",
            "kind": "query",
            "desc": "Read-only queue observation",
            "effects": ["read"],
            "urn": None,
            "aliases": [],
            "canonical": True,
        }
    ]
    def _observe_handler(payload_ctx: dict[str, object], raw_inputs: dict[str, bytes]) -> dict[str, object]:
        calls.append({"uri": payload_ctx["uri"], "run_id": payload_ctx["run_id"], "in_keys": sorted(raw_inputs)})
        return {"ok": True, "queue_depth": 2}

    catalog = PolyglotUriCatalog()
    catalog.register_python(op_uri, _observe_handler, effects=("read",), required_permissions=("assistant",))

    ctx = AccessContext("heyasa", roles=frozenset({"assistant"}), groups=frozenset({"ops"}), max_sensitivity="internal")
    state_dir = tmp_path / "state"
    now_us = parse_utc_us("2026-11-22T20:00:00Z")

    def _fake_decide(_origin: str, _path: str, payload: dict[str, object], _timeout: float) -> dict[str, object]:
        opts = list(payload["questions"][0]["options"])
        chosen = next(k for k in opts if k.startswith("op_"))
        rest = [k for k in opts if k != chosen]
        probs = {chosen: 0.91, **{k: round(0.09 / len(rest), 6) for k in rest}}
        probs[rest[0]] += round(1.0 - sum(probs.values()), 6)
        return {"model": "d1:3b", "probabilities": {"selected_operation": probs}}

    with UrtClient(state_dir, source="heyasa", repository="heyasa/heyasa") as client:
        rev = _seed_snapshot(client, decls)
        client.vault.put("urn:uritime:heyasa:queue:ready", {"pending": 2}, owner_principal="heyasa")

        advisor = UrtDecisionAdvisor(
            client.store,
            client.registry,
            catalog=catalog,
            allowed_effects=frozenset({"pure", "read"}),
            include_mutating_proposals=False,
            post_json=_fake_decide,
        )
        verdict = advisor.decide_next_operation(ctx, "Observe ready backlog queue", now_us=now_us, repository="heyasa/heyasa")
        assert verdict["status"] == "proposed"
        assert verdict["selected_uri"] == op_uri
        assert verdict["selected_catalog_revision"] == rev
        assert verdict["advisory_only"] is True
        assert verdict["execution_allowed"] is False
        assert verdict["executed"] is False
        assert len(calls) == 0

        # Separate authoritative controller gate validates verified snapshot + ACL + read-only effects before creating PLAN.
        qualified = {
            row["address"]: row
            for row in client.registry.decision_candidates(ctx, catalog, allowed_effects=frozenset({"pure", "read"}))
        }
        chosen_row = qualified.get(str(verdict["selected_uri"]))
        assert chosen_row is not None and chosen_row["revision"] == rev
        assert set(chosen_row["effects"]).issubset({"pure", "read"})

        plan = UrtEventRecord(
            event_id="plan-canary-001",
            kind="intent",
            source="willman",
            urt=UrtTime(at_us=now_us),
            uri=OperationUri.parse(chosen_row["address"]),
            inputs=(DataRef(urn="urn:uritime:heyasa:queue:ready", role="queue_input"),),
            outputs=(DataRef(urn="urn:uritime:heyasa:queue:snapshot", role="observation_out"),),
            status="planned",
            repository="heyasa/heyasa",
            actor="controller:willman",
            owner_principal="heyasa",
            stage="commissioned",
            summary="Governed PLAN admitted after independent qualification",
            metadata={"catalog_revision": rev},
            custody=Custody(commissioned_by="tom", executed_by="heyasa", recipients=("heyasa",)),
        )
        client.store.append(plan)

        executor = UrtExecutor(client.store, client.vault, catalog, allowed_effects=frozenset({"pure", "read"}))
        first = executor.run_due(ctx, now_us=now_us + 1_000, repository="heyasa/heyasa")
        assert first["ok"] is True
        assert len(first["executed"]) == 1
        assert len(calls) == 1

        out_bytes, out_meta = client.vault.get("urn:uritime:heyasa:queue:snapshot", ctx)
        assert json.loads(out_bytes) == {"ok": True, "queue_depth": 2}
        assert out_meta["digest"].startswith("ni:///sha-256;")
        logs = [
            rec for rec in client.store.query(ctx, kind="log", status="succeeded", repository="heyasa/heyasa")
            if rec.get("causation_id") == "plan-canary-001"
        ]
        assert len(logs) == 1 and logs[0]["causation_id"] == "plan-canary-001"

    # Simulated process restart: fresh SQLite UrtClient + UrtExecutor must cause zero re-execution.
    with UrtClient(state_dir, source="heyasa", repository="heyasa/heyasa") as reopened:
        executor2 = UrtExecutor(reopened.store, reopened.vault, catalog, allowed_effects=frozenset({"pure", "read"}))
        replay = executor2.run_due(ctx, now_us=now_us + 60_000_000, repository="heyasa/heyasa")
        assert replay["ok"] is True
        assert replay["executed"] == []
        assert len(calls) == 1


def test_canary_blocks_missing_expired_and_conflicting_catalogs(tmp_path: Path) -> None:
    op_uri = "proc://willman/projects/doctor/v1"
    write_uri = "proc://willman/projects/release/v1"
    desc = _write_descriptor(
        tmp_path,
        "conflict_ops.py",
        [
            {"uri": op_uri, "effects": ["pure"], "advisory_permissions": ["assistant"]},
            {"uri": write_uri, "effects": ["write"], "advisory_permissions": ["assistant"], "proposal_only": True, "admission_owner": "willman"},
        ],
    )
    catalog = PolyglotUriCatalog()
    catalog.load_dockuri_registry(desc)
    catalog.register_python(op_uri, lambda *_a: {"ok": True}, effects=("pure",), required_permissions=("assistant",))
    catalog.register_python(write_uri, lambda *_a: {"mutated": True}, effects=("write",), required_permissions=("assistant",))
    ctx = AccessContext("heyasa", roles=frozenset({"assistant"}), groups=frozenset({"ops"}))
    now_us = parse_utc_us("2026-11-22T20:05:00Z")

    # 1. Missing/unrefreshed catalog
    with UrtClient(tmp_path / "empty", source="heyasa", repository="uritime/urtlog") as client:
        advisor = UrtDecisionAdvisor(client.store, client.registry, catalog=catalog)
        verdict = advisor.decide_next_operation(ctx, "Diagnose fleet", now_us=now_us)
        assert verdict["status"] == "blocked"
        assert verdict["reason"] == "empty_registry_candidates"
        assert verdict["execution_allowed"] is False

    # 2. Expired catalog
    with UrtClient(tmp_path / "expired", source="heyasa", repository="uritime/urtlog") as client:
        decls = [{"uri": op_uri, "system": "willman", "kind": "query", "desc": "Doctor", "effects": ["pure"], "urn": None, "aliases": [], "canonical": True}]
        with pytest.raises(ValueError, match="validity window"):
            _seed_snapshot(client, decls, offset_start_s=-300, offset_end_s=-10)
        advisor = UrtDecisionAdvisor(client.store, client.registry, catalog=catalog)
        verdict = advisor.decide_next_operation(ctx, "Diagnose fleet", now_us=now_us)
        assert verdict["status"] == "blocked"
        assert verdict["reason"] == "empty_registry_candidates"

    # 3. Conflicting/mutating operation refused both by decision_candidates and by UrtExecutor
    with UrtClient(tmp_path / "conflict", source="heyasa", repository="uritime/urtlog") as client:
        decls = [
            {"uri": write_uri, "system": "willman", "kind": "proc", "desc": "Release lock", "effects": ["write"], "urn": None, "aliases": [], "canonical": True},
        ]
        _seed_snapshot(client, decls)
        assert client.registry.decision_candidates(ctx, catalog, allowed_effects=frozenset({"pure", "read"})) == []
        plan = UrtEventRecord(
            event_id="plan-conflict-write",
            kind="intent",
            source="willman",
            urt=UrtTime(at_us=now_us),
            uri=OperationUri.parse(write_uri),
            status="planned",
            owner_principal="heyasa",
        )
        client.store.append(plan)
        executor = UrtExecutor(client.store, client.vault, catalog, allowed_effects=frozenset({"pure", "read"}))
        report = executor.run_due(ctx, now_us=now_us + 100)
        assert report["executed"] == []
        assert report["failed"][0]["reason"] == "effect_not_allowed"


def test_canary_acl_denial_bad_model_timeout_and_secret_redaction(tmp_path: Path) -> None:
    op_uri = "proc://subactor/coding-agent/observe/v1"
    policy = SecurityPolicy(
        rules=(
            AclRule(target="urn", pattern="urn:uritime:secret:*", allowed_roles=frozenset({"admin"}), min_sensitivity="secret", on_deny="redact"),
            AclRule(target="uri", pattern="proc://subactor/coding-agent/*", allowed_roles=frozenset({"assistant"}), on_deny="deny"),
        )
    )
    decls = [{"uri": op_uri, "system": "coding-agent", "kind": "query", "desc": "Observe", "effects": ["pure"], "urn": None, "aliases": [], "canonical": True}]

    catalog = PolyglotUriCatalog()
    catalog.register_python(op_uri, lambda *_a: {"ok": True}, effects=("pure",), required_permissions=("assistant",))

    ops_ctx = AccessContext("heyasa", roles=frozenset({"assistant"}), groups=frozenset({"ops"}), max_sensitivity="internal")
    guest_ctx = AccessContext("guest", roles=frozenset(), groups=frozenset(), max_sensitivity="public")
    now_us = parse_utc_us("2026-11-22T20:10:00Z")

    with UrtClient(tmp_path / "sec", policy=policy, source="heyasa", repository="uritime/urtlog") as client:
        vault = client.vault
        secret_marker = "canary-restricted-fixture-value"
        vault.put("urn:uritime:secret:cred", {"payload": secret_marker}, sensitivity="secret", owner_principal="tom", allowed_roles=frozenset({"admin"}))
        _seed_snapshot(client, decls)

        # 1. Guest receives 0 candidates and executor refuses URI
        assert client.registry.decision_candidates(guest_ctx, catalog) == []
        p_guest = UrtEventRecord(event_id="plan-guest", kind="intent", source="willman", urt=UrtTime(at_us=now_us), uri=OperationUri.parse(op_uri), status="planned", owner_principal="heyasa")
        client.store.append(p_guest)
        rep_guest = UrtExecutor(client.store, vault, catalog).run_due(guest_ctx, now_us=now_us + 10)
        assert rep_guest["executed"] == [] and rep_guest["failed"][0]["reason"] == "access_denied_uri"

        # 2. Malformed probabilities (sum != 1.0) & gateway TimeoutError fail closed
        bad_advisor = UrtDecisionAdvisor(client.store, client.registry, catalog=catalog, post_json=lambda *_a: {"probabilities": {"selected_operation": {"NO_MATCH": 0.2}}})
        bad_res = bad_advisor.decide_next_operation(ops_ctx, "Observe job", now_us=now_us)
        assert bad_res["status"] == "blocked" and bad_res["execution_allowed"] is False

        def _timeout(*_a: object) -> dict[str, object]:
            raise TimeoutError("gateway timed out")

        timeout_advisor = UrtDecisionAdvisor(client.store, client.registry, catalog=catalog, post_json=_timeout)
        to_res = timeout_advisor.decide_next_operation(ops_ctx, "Observe job", now_us=now_us + 5)
        assert to_res["status"] == "blocked" and to_res["reason"] == "decision_unavailable:TimeoutError" and to_res["execution_allowed"] is False

        # 3. Unauthorized restricted URN_IN fails cleanly with zero payload string leakage in store
        p_sec = UrtEventRecord(
            event_id="plan-sec-urn", kind="intent", source="willman", urt=UrtTime(at_us=now_us),
            uri=OperationUri.parse(op_uri), inputs=(DataRef(urn="urn:uritime:secret:cred", role="restricted_in", sensitivity="secret"),),
            status="planned", owner_principal="heyasa",
        )
        client.store.append(p_sec)
        rep_sec = UrtExecutor(client.store, vault, catalog).run_due(ops_ctx, now_us=now_us + 20)
        assert rep_sec["executed"] == [] and rep_sec["failed"][0]["reason"] == "access_denied_urn_in"
        raw_store = (tmp_path / "sec" / "events.jsonl").read_text(encoding="utf-8", errors="ignore")
        assert secret_marker not in raw_store
